use std::path::PathBuf;

use super::*;
use crate::witness::start::{STOP_AFTER, Step};
use crate::witness::tests::{NOW, by_hand, served};
use crate::witness::{
    ASIDE_FILE, DAMAGED_FILE, MergeKind, NEW_FILE, WitnessFound, WitnessState, WitnessWrite,
};

fn control(dir: &tempfile::TempDir) -> ControlStore {
    ControlStore::open(dir.path()).unwrap()
}

/// A store under `dir` with one row of `home.arpa` at W 40, closed again, and its lineage.
fn with_a_row(dir: &tempfile::TempDir) -> [u8; 16] {
    let (store, _) = SerialWitness::open(dir.path()).unwrap();
    store
        .record(&[WitnessWrite::Serve(served("home.arpa", 40, 40))])
        .unwrap();
    store.file().unwrap().lineage
}

/// Each name under `dir` that starts with the name of the store, sorted.
fn names_of_the_store(dir: &tempfile::TempDir) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(FILE))
        .collect();
    names.sort();
    names
}

fn side(dir: &tempfile::TempDir, suffix: &str) -> PathBuf {
    dir.path().join(format!("{FILE}{suffix}"))
}

/// Each name of the store that holds a link, a file of another kind or a file of two names refuses
/// the read and the open of a restore, and the file outside keeps its octets. The control: a
/// regular file of one name at each name reads.
#[test]
fn each_name_of_the_store_is_a_regular_file_of_one_name() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    for suffix in ["", "-wal", "-shm"] {
        for kind in ["hard link", "link", "directory"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(&elsewhere, b"not the state root's").unwrap();
            let at = side(&dir, suffix);
            match kind {
                "hard link" => std::fs::hard_link(&elsewhere, &at).unwrap(),
                "link" => std::os::unix::fs::symlink(&elsewhere, &at).unwrap(),
                _ => std::fs::create_dir(&at).unwrap(),
            }
            let read = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap_err();
            let opened = SerialWitness::open_at_restore(
                dir.path(),
                &control(&dir),
                UnixSeconds::new(NOW),
                true,
            )
            .unwrap_err();
            for error in [read, opened] {
                let StoreError::WitnessNotPlain { path, .. } = &error else {
                    panic!("{kind} at {suffix:?}: {error}");
                };
                assert_eq!(path, &at, "{kind} at {suffix:?}");
            }
            assert_eq!(
                std::fs::read(&elsewhere).unwrap(),
                b"not the state root's",
                "{kind} at {suffix:?}"
            );
            assert_eq!(control(&dir).witness_since().unwrap(), None);
        }
        // The control: the same name holds a regular file of its own.
        let dir = tempfile::tempdir().unwrap();
        with_a_row(&dir);
        if !suffix.is_empty() && !side(&dir, suffix).exists() {
            std::fs::write(side(&dir, suffix), b"").unwrap();
        }
        SerialWitness::check_names(dir.path()).unwrap();
    }
}

/// The read before the mark of a restore moves nothing and makes nothing, whatever stands: no
/// store, the mark and no store, a lone `-wal` or `-shm`, a damaged file, and a store that reads. A
/// lone log is a lost witness, and never an absent one.
#[test]
fn the_read_before_the_mark_moves_nothing_and_makes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    assert!(matches!(here, WitnessHere::Absent), "{here:?}");
    assert_eq!(names_of_the_store(&dir), Vec::<String>::new());

    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    assert!(matches!(here, WitnessHere::Lost { .. }), "{here:?}");
    assert_eq!(names_of_the_store(&dir), Vec::<String>::new());

    for suffix in ["-wal", "-shm"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(side(&dir, suffix), b"a log of a store that went").unwrap();
        let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
        assert!(
            matches!(here, WitnessHere::Lost { .. }),
            "{suffix}: {here:?}"
        );
        assert_eq!(names_of_the_store(&dir), [format!("{FILE}{suffix}")]);
        assert_eq!(control(&dir).witness_since().unwrap(), None, "{suffix}");
    }

    let dir = tempfile::tempdir().unwrap();
    let garbage = vec![0x5a_u8; 8192];
    std::fs::write(side(&dir, ""), &garbage).unwrap();
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    assert!(matches!(here, WitnessHere::Lost { .. }), "{here:?}");
    assert_eq!(std::fs::read(side(&dir, "")).unwrap(), garbage);
    assert_eq!(names_of_the_store(&dir), [FILE]);

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    let here = SerialWitness::read_at_restore(dir.path(), &control(&dir)).unwrap();
    let WitnessHere::Store { rows, .. } = here else {
        panic!("{here:?}");
    };
    assert_eq!(rows.rows, [served("home.arpa", 40, 40)]);
}

/// The open of the merge of a restore makes no store where neither the mark nor a store stands and
/// the archive carries no copy. With a copy, it writes the mark first and makes a store with the
/// mark of a lost history and a new lineage. A lone log is a loss with or without a copy, so it
/// moves aside and the store is made again. A store that reads opens as it stands.
#[test]
fn the_open_of_a_restore_makes_a_store_only_where_a_copy_or_a_loss_asks_for_one() {
    let dir = tempfile::tempdir().unwrap();
    let none =
        SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), false)
            .unwrap();
    assert!(none.is_none());
    assert_eq!(names_of_the_store(&dir), Vec::<String>::new());
    assert_eq!(control(&dir).witness_since().unwrap(), None);

    let lineage = with_a_row(&tempfile::tempdir().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let unowned =
        SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), true)
            .unwrap()
            .unwrap();
    assert_eq!(unowned.found, WitnessFound::Unowned { moved: Vec::new() });
    let file = unowned.store.file().unwrap();
    assert_eq!(file.history_lost, Some(UnixSeconds::new(NOW)));
    assert_ne!(file.lineage, lineage);
    assert_eq!(unowned.rows.rows, []);
    assert_eq!(
        control(&dir).witness_since().unwrap(),
        Some(UnixSeconds::new(NOW))
    );

    // An empty file, a database with no schema, is no store: it moves aside.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(side(&dir, ""), b"").unwrap();
    let unowned =
        SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), true)
            .unwrap()
            .unwrap();
    let aside = dir.path().join(DAMAGED_FILE);
    assert_eq!(
        unowned.found,
        WitnessFound::Unowned {
            moved: vec![aside.clone()]
        }
    );
    assert_eq!(std::fs::read(&aside).unwrap(), b"");

    for (suffix, copy) in [("-wal", false), ("-shm", false), ("-wal", true)] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(side(&dir, suffix), b"a log of a store that went").unwrap();
        let lost =
            SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), copy)
                .unwrap()
                .unwrap();
        let moved = dir.path().join(format!("{DAMAGED_FILE}{suffix}"));
        assert_eq!(
            lost.found,
            WitnessFound::Lost {
                moved: vec![moved.clone()]
            },
            "{suffix}"
        );
        assert_eq!(
            std::fs::read(&moved).unwrap(),
            b"a log of a store that went"
        );
        assert_eq!(
            lost.store.file().unwrap().history_lost,
            Some(UnixSeconds::new(NOW))
        );
        assert_eq!(
            control(&dir).witness_since().unwrap(),
            Some(UnixSeconds::new(NOW))
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let kept = with_a_row(&dir);
    let unmarked =
        SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), true)
            .unwrap()
            .unwrap();
    assert_eq!(unmarked.found, WitnessFound::Unmarked);
    assert_eq!(unmarked.store.file().unwrap().lineage, kept);
    assert_eq!(unmarked.rows.rows, [served("home.arpa", 40, 40)]);
    drop(unmarked);
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    let marked =
        SerialWitness::open_at_restore(dir.path(), &control(&dir), UnixSeconds::new(NOW), false)
            .unwrap()
            .unwrap();
    assert_eq!(marked.found, WitnessFound::Marked);
    assert_eq!(marked.store.file().unwrap().history_lost, None);
}

/// A stop between the moves of a lone `-wal` and `-shm`, then the open again: the group stays
/// under one name aside, and the store is made with the mark of a lost history. The mark of the
/// witness stands from the first open, so the second reads the same loss. The control: a stop
/// before the first move leaves both logs in place, and the second open moves both.
#[test]
fn a_stop_between_the_moves_of_lone_logs_ends_at_the_next_open() {
    for step in [Step::Chosen, Step::Wal, Step::Shm, Step::Built] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(side(&dir, "-wal"), b"its log").unwrap();
        std::fs::write(side(&dir, "-shm"), b"its index").unwrap();
        STOP_AFTER.with(|stop| stop.set(Some(step)));
        let error = SerialWitness::open_at_restore(
            dir.path(),
            &control(&dir),
            UnixSeconds::new(NOW),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(error, StoreError::WitnessRemake { step: label, .. } if label == step.label()),
            "{step:?}: {error}"
        );
        assert_eq!(
            control(&dir).witness_since().unwrap(),
            Some(UnixSeconds::new(NOW)),
            "{step:?}"
        );

        let ended = SerialWitness::open_at_restore(
            dir.path(),
            &control(&dir),
            UnixSeconds::new(NOW + 1),
            false,
        )
        .unwrap()
        .unwrap();
        let aside = dir.path().join(DAMAGED_FILE);
        let WitnessFound::Lost { moved } = &ended.found else {
            panic!("{step:?}: {:?}", ended.found);
        };
        assert_eq!(
            moved,
            &[
                PathBuf::from(format!("{}-wal", aside.display())),
                PathBuf::from(format!("{}-shm", aside.display()))
            ],
            "{step:?}"
        );
        assert!(ended.store.file().unwrap().history_lost.is_some());
        assert!(!dir.path().join(ASIDE_FILE).exists(), "{step:?}");
        assert!(!dir.path().join(NEW_FILE).exists(), "{step:?}");
    }
}

/// The copy of an archive opens with its rows. A copy that is no store, that is empty, whose pages
/// are overwritten, or that is past the size of its rows, is damaged, and names another archive.
#[test]
fn a_copy_opens_with_the_checks_of_a_start() {
    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    let copy = SerialWitness::open_copy(dir.path()).unwrap();
    assert_eq!(copy.read_all().unwrap().rows, [served("home.arpa", 40, 40)]);
    drop(copy);

    let refused = |dir: &tempfile::TempDir| {
        let error = SerialWitness::open_copy(dir.path()).unwrap_err();
        assert!(
            matches!(error, StoreError::WitnessCopyDamaged { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("another archive"), "{error}");
    };
    refused(&tempfile::tempdir().unwrap());
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(side(&dir, ""), b"").unwrap();
    refused(&dir);

    let dir = tempfile::tempdir().unwrap();
    {
        let (store, _) = SerialWitness::open(dir.path()).unwrap();
        let writes: Vec<WitnessWrite> = (0..2000)
            .map(|n| WitnessWrite::Serve(served(&format!("zone{n}.home.arpa"), 40, 40)))
            .collect();
        store.record(&writes).unwrap();
    }
    let mut octets = std::fs::read(side(&dir, "")).unwrap();
    octets[5 * 4096..9 * 4096].fill(0x77);
    std::fs::write(side(&dir, ""), &octets).unwrap();
    refused(&dir);

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    std::fs::OpenOptions::new()
        .write(true)
        .open(side(&dir, ""))
        .unwrap()
        .set_len(crate::witness::MAX_FILE_BYTES + 1)
        .unwrap();
    refused(&dir);

    let dir = tempfile::tempdir().unwrap();
    with_a_row(&dir);
    by_hand(&dir)
        .execute_batch(
            "PRAGMA ignore_check_constraints = ON;
             UPDATE witness SET state = 'served, maybe'",
        )
        .unwrap();
    refused(&dir);
}

/// The preview of a merge against a scratch store with a lost history gives the rows that the
/// merge gives into a store that a restore made for a node with no witness of its own: each row of
/// the copy comes in fenced. The control: against a store of the same lineage as the copy, the
/// row comes in as it was.
#[test]
fn a_scratch_store_previews_the_merge_into_a_store_made_for_a_restore() {
    let copy_dir = tempfile::tempdir().unwrap();
    with_a_row(&copy_dir);
    let copy = SerialWitness::open_copy(copy_dir.path()).unwrap();
    let ledger_dir = tempfile::tempdir().unwrap();
    let ledger = control(&ledger_dir);

    let scratch_dir = tempfile::tempdir().unwrap();
    let scratch = SerialWitness::lost_scratch(scratch_dir.path(), UnixSeconds::new(NOW)).unwrap();
    let previewed = scratch
        .preview_merge(&copy, &ledger, UnixSeconds::new(NOW))
        .unwrap();

    let node = tempfile::tempdir().unwrap();
    let made =
        SerialWitness::open_at_restore(node.path(), &control(&node), UnixSeconds::new(NOW), true)
            .unwrap()
            .unwrap();
    let merged = made
        .store
        .merge(&copy, &ledger, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(previewed.rows, merged.rows);
    let [row] = merged.rows.as_slice() else {
        panic!("{:?}", merged.rows);
    };
    assert_eq!(row.kind, MergeKind::New);
    assert_eq!(row.merged.state, WitnessState::Fenced);
    assert_eq!(scratch.read_all().unwrap().rows, []);

    // The control: the node of the archive itself.
    let own = SerialWitness::open_copy(copy_dir.path()).unwrap();
    let again = own
        .preview_merge(&copy, &ledger, UnixSeconds::new(NOW))
        .unwrap();
    assert_eq!(again.rows[0].merged.state, WitnessState::Served);
}

/// The record of the name aside is held to a regular file of one name before the open of a restore
/// changes anything, and the remake of a loss writes it with no link followed, so a link or a
/// second name at it changes no file outside. The control: a regular record that a stopped start
/// left serves the open as before.
#[test]
fn the_record_of_the_name_aside_reaches_no_file_outside() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    for kind in ["link", "hard link", "regular"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(&elsewhere, b"not the state root's").unwrap();
        std::fs::write(side(&dir, ""), vec![0x5a_u8; 8192]).unwrap();
        control(&dir)
            .mark_witness_since(UnixSeconds::new(NOW - 10))
            .unwrap();
        let record = dir.path().join(ASIDE_FILE);
        match kind {
            "link" => std::os::unix::fs::symlink(&elsewhere, &record).unwrap(),
            "hard link" => std::fs::hard_link(&elsewhere, &record).unwrap(),
            _ => std::fs::write(&record, DAMAGED_FILE).unwrap(),
        }
        let opened = SerialWitness::open_at_restore(
            dir.path(),
            &control(&dir),
            UnixSeconds::new(NOW),
            false,
        );
        match kind {
            "regular" => {
                let found = opened.unwrap().unwrap().found;
                assert!(matches!(found, WitnessFound::Damaged { .. }), "{found:?}");
            }
            _ => {
                let error = opened.unwrap_err();
                assert!(
                    matches!(&error, StoreError::WitnessNotPlain { path, .. } if *path == record),
                    "{kind}: {error}"
                );
            }
        }
        assert_eq!(
            std::fs::read(&elsewhere).unwrap(),
            b"not the state root's",
            "{kind}"
        );
    }
}

/// The start makes the record of the name aside new: a link there is removed, and the file it
/// names keeps its octets. Break: write the record with `File::create`, which follows the link.
#[test]
fn a_start_writes_the_record_of_the_name_aside_with_no_link_followed() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    std::fs::write(&elsewhere, b"not the state root's").unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(side(&dir, ""), vec![0x5a_u8; 8192]).unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join(ASIDE_FILE)).unwrap();
    let started =
        SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW)).unwrap();
    assert!(
        matches!(started.found, WitnessFound::Damaged { .. }),
        "{:?}",
        started.found
    );
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"not the state root's");
}

/// Each name of a copy holds a regular file of one name, and the copy is a directory of its own: a
/// hard link, a link or a directory at the file, its `-wal` or its `-shm`, and a directory of the
/// copy that is a link or a file, are damage of the copy that names another archive, and the file
/// outside keeps its octets. The control: a copy of one name opens.
#[test]
fn a_copy_is_held_to_regular_files_of_one_name() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    for suffix in ["", "-wal", "-shm"] {
        for kind in ["hard link", "link", "directory"] {
            let dir = tempfile::tempdir().unwrap();
            with_a_row(&dir);
            std::fs::write(&elsewhere, b"not the archive's").unwrap();
            let at = side(&dir, suffix);
            let _ = std::fs::remove_file(&at);
            match kind {
                "hard link" if suffix.is_empty() => {
                    std::fs::rename(&at, &elsewhere).ok();
                    std::fs::hard_link(&elsewhere, &at).unwrap();
                }
                "hard link" => std::fs::hard_link(&elsewhere, &at).unwrap(),
                "link" => std::os::unix::fs::symlink(&elsewhere, &at).unwrap(),
                _ => std::fs::create_dir(&at).unwrap(),
            }
            let before = std::fs::read(&elsewhere).unwrap();
            let error = SerialWitness::open_copy(dir.path()).unwrap_err();
            assert!(
                matches!(error, StoreError::WitnessCopyDamaged { .. }),
                "{kind} at {suffix:?}: {error}"
            );
            let text = error.to_string();
            assert!(text.contains("another archive"), "{text}");
            assert!(!text.contains("Put the file itself there"), "{text}");
            assert_eq!(
                std::fs::read(&elsewhere).unwrap(),
                before,
                "{kind} {suffix:?}"
            );
        }
    }
    let real = tempfile::tempdir().unwrap();
    with_a_row(&real);
    let holder = tempfile::tempdir().unwrap();
    let linked = holder.path().join("witness-copy");
    std::os::unix::fs::symlink(real.path(), &linked).unwrap();
    let error = SerialWitness::open_copy(&linked).unwrap_err();
    assert!(
        matches!(error, StoreError::WitnessCopyDamaged { .. }),
        "{error}"
    );
    let file = holder.path().join("a-file");
    std::fs::write(&file, b"").unwrap();
    let error = SerialWitness::open_copy(&file).unwrap_err();
    assert!(
        matches!(error, StoreError::WitnessCopyDamaged { .. }),
        "{error}"
    );
    SerialWitness::open_copy(real.path()).unwrap();
}

/// A record of the name aside that is a link is no record: its target is not read, so a name in
/// a file outside chooses nothing. Break: read the record through the link, and the files move to
/// the name that the outside file holds.
#[test]
fn a_linked_record_of_the_name_aside_is_no_record() {
    let outside = tempfile::tempdir().unwrap();
    let elsewhere = outside.path().join("elsewhere");
    std::fs::write(&elsewhere, format!("{DAMAGED_FILE}.7")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(side(&dir, ""), vec![0x5a_u8; 8192]).unwrap();
    control(&dir)
        .mark_witness_since(UnixSeconds::new(NOW - 10))
        .unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.path().join(ASIDE_FILE)).unwrap();
    let started =
        SerialWitness::open_at_start(dir.path(), &control(&dir), UnixSeconds::new(NOW)).unwrap();
    let WitnessFound::Damaged { moved, .. } = &started.found else {
        panic!("{:?}", started.found);
    };
    assert_eq!(moved, &[dir.path().join(DAMAGED_FILE)]);
}
