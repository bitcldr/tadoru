//! A restore takes the query log of an archive only into the state root (task 18c of
//! `11-console-parity/04-logs-and-stats.md`, decisions 717 and 720, ADR-368).

use super::*;

/// `telemetry.place` naming `root` with the id `0x42…`, and for the runtime root the directory of
/// that id made in the runtime root, with a file of a store in it.
fn place_naming(roots: &Roots, root: state::telemetry::Root) {
    use std::os::unix::fs::MetadataExt as _;
    let id = state::telemetry::StoreId::from_bytes([0x42; 16]);
    let directory = match root {
        state::telemetry::Root::State => roots.state.path.clone(),
        state::telemetry::Root::Runtime => {
            let memory = roots.runtime.path.join(id.directory_name());
            std::fs::create_dir_all(&memory).unwrap();
            // A store in memory with a file, so the restore that moves the place finds an old
            // copy to name.
            std::fs::write(memory.join(state::telemetry::FILE), b"rows of memory").unwrap();
            memory
        }
    };
    let metadata = std::fs::metadata(&directory).unwrap();
    state::telemetry::place_file::write(
        &roots.state.path,
        &state::telemetry::place_file::Recorded {
            place: state::telemetry::Place::new(root, id),
            identity: (metadata.dev(), metadata.ino()),
            boot: None,
            runtime_root: None,
            state_root: (root == state::telemetry::Root::Runtime).then(|| {
                let state = std::fs::metadata(&roots.state.path).unwrap();
                (state.dev(), state.ino())
            }),
            cleanup: None,
        },
    )
    .unwrap();
}

/// An archive of `roots` with its query log.
fn archive_with_a_query_log(dir: &Path, roots: &Roots) -> PathBuf {
    drop(state::TelemetryStore::open(&roots.state.path, state::Retention::default()).unwrap());
    let archive = dir.join("backup.tar.gz");
    backup(roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    archive
}

/// The query log runs in memory here, and the state root holds a file of it, an old copy: the
/// restore refuses before its mark, names the file, and leaves `telemetry.place` and the old copy
/// byte for byte (decision 717). Once the old copy is removed, the same restore goes on, and
/// `telemetry.place` names the state root with the store in memory as its pending record. Break:
/// drop the look of the old copy, and the restore writes over it.
#[test]
fn a_restore_over_an_old_copy_in_the_state_root_refuses() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    place_naming(&roots, state::telemetry::Root::Runtime);
    let place = std::fs::read(roots.state.path.join("telemetry.place")).unwrap();
    let old = std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap();
    let mut report = Vec::new();
    let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .expect_err("an old copy in the state root");
    assert!(
        refused.contains("holds an old copy of the query log: telemetry.sqlite ("),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(
        std::fs::read(roots.state.path.join("telemetry.place")).unwrap(),
        place
    );
    assert_eq!(
        std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap(),
        old
    );

    for side in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(
            roots
                .state
                .path
                .join(format!("{}{side}", state::telemetry::FILE)),
        );
    }
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains("stays as an old copy, which the server reports"),
        "{said}"
    );
    let state::telemetry::place_file::PlaceFile::Read(recorded) =
        state::telemetry::place_file::read(&roots.state.path)
    else {
        panic!("telemetry.place reads");
    };
    assert_eq!(recorded.place.root(), state::telemetry::Root::State);
    assert_eq!(
        recorded.cleanup.map(|cleanup| cleanup.place.root()),
        Some(state::telemetry::Root::Runtime)
    );
    assert!(roots.state.path.join(state::telemetry::FILE).exists());
}

/// A `telemetry.place` that does not read: the restore leaves the query log of the archive out,
/// says why, goes on, and leaves the file and the query log here byte for byte (Q2). Break: put the
/// log of the archive in place whatever the file says.
#[test]
fn a_restore_with_a_damaged_place_leaves_the_query_log_out() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    std::fs::write(roots.state.path.join("telemetry.place"), b"damaged\n").unwrap();
    std::fs::write(
        roots.state.path.join(state::telemetry::FILE),
        b"the log here",
    )
    .unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains("telemetry.place is damaged")
            && said.contains("the query log of the archive is left out"),
        "{said}"
    );
    assert_eq!(
        std::fs::read(roots.state.path.join("telemetry.place")).unwrap(),
        b"damaged\n"
    );
    assert_eq!(
        std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap(),
        b"the log here"
    );
}

/// A directory at `telemetry.place.new` refuses the restore before its mark, with the name and the
/// way out, and changes nothing; once it is removed, the same restore goes on and writes the place
/// (review PB-X-201). Break: drop the look in the plan, and the restore stops after its mark at each
/// run.
#[test]
fn a_directory_at_the_new_place_file_refuses_the_restore_before_its_mark() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    let _ = std::fs::remove_file(roots.state.path.join("telemetry.place"));
    let obstruction = roots.state.path.join("telemetry.place.new");
    std::fs::create_dir(&obstruction).unwrap();
    let log = std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap();
    let mut report = Vec::new();
    let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .expect_err("a directory at telemetry.place.new");
    assert!(
        refused.contains("telemetry.place.new is no file") && refused.contains("Remove it by hand"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!roots.state.path.join("telemetry.place").exists());
    assert_eq!(
        std::fs::read(roots.state.path.join(state::telemetry::FILE)).unwrap(),
        log
    );

    std::fs::remove_dir(&obstruction).unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
    assert!(matches!(
        state::telemetry::place_file::read(&roots.state.path),
        state::telemetry::place_file::PlaceFile::Read(_)
    ));
}
