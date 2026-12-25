//! The witness of a restore: the read before the mark, the open of the merge, the copy of an
//! archive and the scratch part of a preview.

use super::*;
use crate::witness::tests::RESTORE;
use crate::witness::tests::{by_hand, served};
use crate::witness::{MergeKind, WitnessState, WitnessWrite};
use sqlite_base::part;

const NOW: i64 = 1_791_374_400;

fn control(dir: &tempfile::TempDir) -> ControlStore {
    crate::state_file::testing::control(dir.path()).unwrap()
}

/// A part under `dir` with one row of `home.arpa` at W 40, closed again.
fn with_a_row(dir: &tempfile::TempDir) {
    let store = crate::state_file::testing::witness(dir.path()).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
}

/// The names under `dir` that start with the name of the state file.
fn names_of_the_file(dir: &tempfile::TempDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(part::FILE))
        .collect();
    names.sort();
    names
}

/// The copy of the witness of `dir` that a backup carries, as the file of the part alone, under a
/// new folder of `under`.
fn archived(dir: &tempfile::TempDir, under: &tempfile::TempDir) -> std::path::PathBuf {
    let folder = under.path().join("archived");
    match crate::state_file::witness_snapshot(dir.path(), &folder).unwrap() {
        crate::state_file::WitnessSnapshot::Copied(file) => file,
        other => panic!("{other:?}"),
    }
}

/// The read before the mark of a restore makes nothing and moves nothing, whatever stands: no file,
/// the mark and no file, a lone side file, a part that does not read, and a part that reads. A lone
/// side file is a lost witness, and never an absent one.
#[test]
fn the_read_before_the_mark_moves_nothing_and_makes_nothing() {
    // Where the root holds no state file, the mark that the restore goes by comes from a ledger of
    // a state file of its own, as the scratch ledger of a preflight is.
    let ledger = tempfile::tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&ledger)).unwrap();
    assert!(matches!(here, WitnessHere::Absent), "{here:?}");
    assert_eq!(names_of_the_file(&dir), Vec::<String>::new());

    control(&ledger)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&ledger)).unwrap();
    assert!(matches!(here, WitnessHere::Lost { .. }), "{here:?}");
    assert_eq!(names_of_the_file(&dir), Vec::<String>::new());

    for suffix in ["-wal", "-shm", "-journal"] {
        let ledger = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let name = format!("{}{suffix}", part::FILE);
        std::fs::write(dir.path().join(&name), b"a side file of a file that went").unwrap();
        let here = SerialWitness::read_at_restore(dir.path(), &control(&ledger)).unwrap();
        assert!(
            matches!(here, WitnessHere::Lost { .. }),
            "{suffix}: {here:?}"
        );
        assert_eq!(names_of_the_file(&dir), [name], "{suffix}");
        assert_eq!(control(&ledger).witness_since().unwrap(), None, "{suffix}");
    }

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir).execute_batch("DELETE FROM store").unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    assert!(matches!(here, WitnessHere::Lost { .. }), "{here:?}");

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    let WitnessHere::Store { rows, .. } = here else {
        panic!("{here:?}");
    };
    assert_eq!(rows.rows, [served("home.arpa", 40, 40)]);
}

/// The open of the merge makes no part: none where the state file holds none, and the part as it
/// stands where it reads. A lone side file, which no restore leaves, refuses. Break: make the part
/// where the look says `Absent`.
#[test]
fn the_open_of_the_merge_makes_no_part() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        SerialWitness::open_at_restore(dir.path())
            .unwrap()
            .is_none()
    );
    assert_eq!(names_of_the_file(&dir), Vec::<String>::new());

    with_a_row(&dir);
    let opened = SerialWitness::open_at_restore(dir.path()).unwrap().unwrap();
    assert_eq!(
        opened.read_all().unwrap().rows,
        [served("home.arpa", 40, 40)]
    );
    drop(opened);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(format!("{}-wal", part::FILE)), b"a log").unwrap();
    assert!(matches!(
        SerialWitness::open_at_restore(dir.path()),
        Err(StoreError::Refused { .. })
    ));
}

/// The copy of an archive opens with its rows, in a state file of its own. A copy that is no
/// database of the part, that is empty, or that breaks a check of a table, is damaged, and names
/// another archive. A copy of a part past the build refuses as a part of a newer build.
#[test]
fn a_copy_opens_with_the_checks_of_a_start() {
    let node = tempfile::tempdir().unwrap();
    with_a_row(&node);
    let staging = tempfile::tempdir().unwrap();
    let file = archived(&node, &staging);
    let opened = tempfile::tempdir().unwrap();
    let copy = SerialWitness::open_copy(&file, opened.path()).unwrap();
    assert_eq!(copy.read_all().unwrap().rows, [served("home.arpa", 40, 40)]);
    drop(copy);

    let refused = |file: &std::path::Path| {
        let into = tempfile::tempdir().unwrap();
        let error = SerialWitness::open_copy(file, into.path()).unwrap_err();
        assert!(
            matches!(error, StoreError::WitnessCopyDamaged { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("another archive"), "{error}");
    };
    let empty = staging.path().join("empty.sqlite");
    std::fs::write(&empty, b"").unwrap();
    refused(&empty);
    let garbage = staging.path().join("garbage.sqlite");
    std::fs::write(&garbage, vec![0x5a_u8; 8192]).unwrap();
    refused(&garbage);

    let staging = tempfile::tempdir().unwrap();
    let file = archived(&node, &staging);
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE witness SET state = 'served, maybe'",
        )
        .unwrap();
    refused(&file);

    let staging = tempfile::tempdir().unwrap();
    let file = archived(&node, &staging);
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute_batch("UPDATE schema_parts SET version = 99 WHERE part = 'serials'")
        .unwrap();
    let into = tempfile::tempdir().unwrap();
    let error = SerialWitness::open_copy(&file, into.path()).unwrap_err();
    assert!(
        matches!(error, StoreError::PartFromTheFuture { .. }),
        "{error}"
    );
}

/// A copy of an older build of the part opens at this build: the open of the copy runs the steps
/// on its own state file, so a copy from before migration 3 reads with its rows.
#[test]
fn a_copy_of_an_older_part_opens_at_the_build() {
    let staging = tempfile::tempdir().unwrap();
    let file = staging.path().join(crate::state_file::WITNESS_ENTRY_NAME);
    let hand = crate::state_file::testing::witness_part_at(&file, 2).unwrap();
    hand.execute(
        "INSERT INTO witness (apex, name, first, serial, digest, digest_version, state,
           zone_id, served_at)
         VALUES (?1, 'home.arpa.', 40, 40, zeroblob(32), 1, 'served', NULL, 0)",
        rusqlite::params![crate::witness::tests::apex("home.arpa")],
    )
    .unwrap();
    drop(hand);
    let opened = tempfile::tempdir().unwrap();
    let copy = SerialWitness::open_copy(&file, opened.path()).unwrap();
    assert_eq!(copy.read_all().unwrap().rows.len(), 1);
    copy.check_schema().unwrap();
}

/// The preview of a merge against a scratch part with a lost history gives the rows that the merge
/// gives into a part that a restore made with the mark, for a node with no witness of its own: each
/// row of the copy comes in fenced. The control: against the part of the node of the archive, the
/// row comes in as it was.
#[test]
fn a_scratch_part_previews_the_merge_into_a_part_made_with_the_mark() {
    let there = tempfile::tempdir().unwrap();
    with_a_row(&there);
    let staging = tempfile::tempdir().unwrap();
    let file = archived(&there, &staging);
    let opened = tempfile::tempdir().unwrap();
    let copy = SerialWitness::open_copy(&file, opened.path()).unwrap();
    let ledger_dir = tempfile::tempdir().unwrap();
    let ledger = control(&ledger_dir);

    let scratch_dir = tempfile::tempdir().unwrap();
    let scratch =
        SerialWitness::lost_scratch(scratch_dir.path(), UnixSeconds::new(NOW), true).unwrap();
    let previewed = scratch
        .preview_merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();

    let made_dir = tempfile::tempdir().unwrap();
    let made = SerialWitness::lost_scratch(made_dir.path(), UnixSeconds::new(NOW), true).unwrap();
    let merged = made
        .merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(previewed.rows, merged.rows);
    let [row] = merged.rows.as_slice() else {
        panic!("{:?}", merged.rows);
    };
    assert_eq!(row.kind, MergeKind::New);
    assert_eq!(row.merged.state, WitnessState::Fenced);
    assert_eq!(scratch.read_all().unwrap().rows, []);
    assert!(scratch.file().unwrap().history_lost.is_some());

    let own = crate::state_file::testing::witness(there.path()).unwrap();
    let again = own
        .preview_merge(&copy, &ledger, &RESTORE, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(again.rows[0].merged.state, WitnessState::Served);
}
