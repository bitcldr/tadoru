use super::*;
use crate::witness::WitnessWrite;
use crate::witness::tests::served;

const NOW: i64 = 1_791_374_400;

fn control(dir: &tempfile::TempDir) -> ControlStore {
    ControlStore::open(dir.path()).unwrap()
}

fn start(dir: &tempfile::TempDir) -> WitnessStart {
    SerialWitness::open_at_start(dir.path(), &control(dir), NOW).unwrap()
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
    control(&dir).mark_witness_since(NOW - 10).unwrap();
    let marked = start(&dir);
    assert_eq!(marked.found, WitnessFound::Marked);
    assert_eq!(marked.rows.rows, [served("home.arpa", 40, 40)]);
    let file = marked.store.file().unwrap();
    assert_eq!((file.lineage, file.history_lost), (lineage, None));
    assert_eq!(control(&dir).witness_since().unwrap(), Some(NOW - 10));
}

/// The mark with no store is a lost witness: a new store with a new lineage and the mark of a
/// lost history at the time of the start, and no row. Its control is the same start with the file
/// in place.
#[test]
fn the_mark_with_no_store_makes_a_new_store_with_a_lost_history() {
    let dir = tempfile::tempdir().unwrap();
    let lineage = with_a_row(&dir);
    control(&dir).mark_witness_since(NOW - 10).unwrap();
    let kept = start(&dir);
    assert_eq!(kept.found, WitnessFound::Marked);
    drop(kept);
    std::fs::remove_file(dir.path().join(FILE)).unwrap();
    let lost = start(&dir);
    assert_eq!(lost.found, WitnessFound::Lost { moved: vec![] });
    assert_eq!(lost.rows, WitnessRows::default());
    let file = lost.store.file().unwrap();
    assert_ne!(file.lineage, lineage);
    assert_eq!(file.history_lost, Some(NOW));
    assert!(!dir.path().join(NEW_FILE).exists());
    drop(lost);
    // The mark of a lost history stays at the next start, which finds the store marked.
    let again = SerialWitness::open_at_start(dir.path(), &control(&dir), NOW + 50).unwrap();
    assert_eq!(again.found, WitnessFound::Marked);
    assert_eq!(again.store.file().unwrap().history_lost, Some(NOW));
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
    assert_eq!(damaged.store.file().unwrap().history_lost, Some(NOW));
    assert_eq!(damaged.rows, WitnessRows::default());
    assert_eq!(control(&dir).witness_since().unwrap(), Some(NOW));
    drop(damaged);
    std::fs::write(&path, &garbage).unwrap();
    let second = SerialWitness::open_at_start(dir.path(), &control(&dir), NOW + 1).unwrap();
    assert!(matches!(
        &second.found,
        WitnessFound::Damaged { moved, .. } if moved == &[dir.path().join(format!("{DAMAGED_FILE}.2"))]
    ));
    assert_eq!(control(&dir).witness_since().unwrap(), Some(NOW));
    drop(second);

    // A database with no schema: a first start without the mark.
    let empty = tempfile::tempdir().unwrap();
    std::fs::write(empty.path().join(FILE), b"").unwrap();
    assert_eq!(start(&empty).found, WitnessFound::First);
    // And a loss with it.
    let marked = tempfile::tempdir().unwrap();
    std::fs::write(marked.path().join(FILE), b"").unwrap();
    control(&marked).mark_witness_since(NOW - 10).unwrap();
    let lost = start(&marked);
    assert_eq!(
        lost.found,
        WitnessFound::Lost {
            moved: vec![marked.path().join(DAMAGED_FILE)]
        }
    );
    assert_eq!(lost.store.file().unwrap().history_lost, Some(NOW));
}
