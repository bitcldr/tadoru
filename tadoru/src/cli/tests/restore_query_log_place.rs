//! A restore takes the query log of an archive only into the state root.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_reporting;

/// `telemetry.place` naming `root` with the id `0x42…`, and for the runtime root the directory of
/// that id made in the runtime root, with a file of a store in it.
fn place_naming(roots: &Roots, root: query_log::Root) {
    use std::os::unix::fs::MetadataExt as _;
    let id = query_log::StoreId::from_bytes([0x42; 16]);
    let directory = match root {
        query_log::Root::State => roots.state.path.clone(),
        query_log::Root::Runtime => {
            let memory = roots.runtime.path.join(id.directory_name());
            std::fs::create_dir_all(&memory).unwrap();
            // A store in memory with a file, so the restore that moves the place finds an old
            // copy to name.
            std::fs::write(memory.join(query_log::FILE), b"rows of memory").unwrap();
            memory
        }
    };
    let metadata = std::fs::metadata(&directory).unwrap();
    query_log::place_file::write(
        &roots.state.path,
        &query_log::place_file::Recorded {
            place: query_log::Place::new(root, id),
            identity: (metadata.dev(), metadata.ino()),
            boot: None,
            runtime_root: None,
            state_root: (root == query_log::Root::Runtime).then(|| {
                let state = std::fs::metadata(&roots.state.path).unwrap();
                (state.dev(), state.ino())
            }),
            cleanup: None,
        },
    )
    .unwrap();
}

/// An archive of `roots` with its query log, its tree. The tree here goes once the archive holds
/// it, so a move of the place finds no old copy.
fn archive_with_a_query_log(dir: &Path, roots: &Roots) -> PathBuf {
    super::restore_tree::a_tree(roots);
    let archive = dir.join("backup.tar.gz");
    backup(roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    std::fs::remove_dir_all(roots.state.path.join(query_log::backup::TREE)).unwrap();
    archive
}

/// The segment of the tree of [`archive_with_a_query_log`], by its path from the state root.
const SEGMENT: &str = "telemetry/log/2026/12/11/001.seg";

/// A file of an old copy of the tree, by its path from the state root.
const OLD_SEGMENT: &str = "telemetry/log/2026/12/10/001.seg";

/// The query log runs in memory here, and the state root holds a file of its tree, an old copy:
/// the restore refuses before its mark, names the file, and leaves `telemetry.place` and the old
/// copy byte for byte. Once the old copy is removed, the same restore goes on, puts the tree in
/// place, and `telemetry.place` names the state root with the store in memory as its pending
/// record. Break: drop the look of the old copy, and the restore writes over it.
#[test]
fn a_restore_over_an_old_copy_in_the_state_root_refuses() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    place_naming(&roots, query_log::Root::Runtime);
    let place = std::fs::read(roots.state.path.join("telemetry.place")).unwrap();
    let old_copy = roots.state.path.join(OLD_SEGMENT);
    std::fs::create_dir_all(old_copy.parent().unwrap()).unwrap();
    std::fs::write(&old_copy, b"old rows").unwrap();
    let mut report = Vec::new();
    let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .expect_err("an old copy in the state root");
    assert!(
        refused.contains(&format!(
            "holds an old copy of the query log: {OLD_SEGMENT} ("
        )),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(
        std::fs::read(roots.state.path.join("telemetry.place")).unwrap(),
        place
    );
    assert_eq!(std::fs::read(&old_copy).unwrap(), b"old rows");

    std::fs::remove_dir_all(roots.state.path.join(query_log::backup::TREE)).unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(
        said.contains("stays as an old copy, which the server reports"),
        "{said}"
    );
    let query_log::place_file::PlaceFile::Read(recorded) =
        query_log::place_file::read(&roots.state.path)
    else {
        panic!("telemetry.place reads");
    };
    assert_eq!(recorded.place.root(), query_log::Root::State);
    assert_eq!(
        recorded.cleanup.map(|cleanup| cleanup.place.root()),
        Some(query_log::Root::Runtime)
    );
    assert!(roots.state.path.join(SEGMENT).exists());
}

/// A `telemetry.place` that does not read: the restore leaves the query log of the archive out,
/// says why, goes on, and leaves the file and the query log here byte for byte. Break: put the log
/// of the archive in place whatever the file says.
#[test]
fn a_restore_with_a_damaged_place_leaves_the_query_log_out() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    std::fs::write(roots.state.path.join("telemetry.place"), b"damaged\n").unwrap();
    std::fs::write(roots.state.path.join(query_log::FILE), b"the log here").unwrap();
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
        std::fs::read(roots.state.path.join(query_log::FILE)).unwrap(),
        b"the log here"
    );
}

/// A directory at `telemetry.place.new` refuses the restore before its mark, with the name and the
/// way out, and changes nothing; once it is removed, the same restore goes on and writes the place.
/// Break: drop the look in the plan, and the restore stops after its mark at each
/// run.
#[test]
fn a_directory_at_the_new_place_file_refuses_the_restore_before_its_mark() {
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    let _ = std::fs::remove_file(roots.state.path.join("telemetry.place"));
    let obstruction = roots.state.path.join("telemetry.place.new");
    std::fs::create_dir(&obstruction).unwrap();
    let mut report = Vec::new();
    let refused = restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report)
        .expect_err("a directory at telemetry.place.new");
    assert!(
        refused.contains("telemetry.place.new is no file") && refused.contains("Remove it by hand"),
        "{refused}"
    );
    assert!(!state::backup::unfinished(&roots.state.path));
    assert!(!roots.state.path.join("telemetry.place").exists());
    assert!(!roots.state.path.join(SEGMENT).exists());

    std::fs::remove_dir(&obstruction).unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, true, "0.1.0", &mut report).unwrap();
    assert!(matches!(
        query_log::place_file::read(&roots.state.path),
        query_log::place_file::PlaceFile::Read(_)
    ));
}

/// A restore that moves the query log from memory to the state root, where the runtime root that
/// held the store in memory is another directory now, in this boot, and the record holds an older
/// copy in memory beside it. The preview and the run each say that the store can
/// stay as an old copy at its old path, with the reason and no path of a runtime root, and that the
/// record of the older copy ends. The place written keeps the store that ran as its old copy, and
/// nothing of the older one. Breaks: judge the copy by the directory at its name alone, and no line
/// comes; drop the line of the older copy.
#[test]
fn a_restore_after_a_swapped_runtime_root_says_what_the_start_reports() {
    use std::os::unix::fs::MetadataExt as _;
    let Some(boot) = query_log::place_file::BootId::current() else {
        return;
    };
    let identity = |path: &Path| {
        let metadata = std::fs::metadata(path).unwrap();
        (metadata.dev(), metadata.ino())
    };
    let (dir, roots) = adopted();
    let archive = archive_with_a_query_log(dir.path(), &roots);
    // Two runtime roots of before, each with a store in memory, renamed aside.
    let store = |root: &str, id: query_log::StoreId| {
        let root = dir.path().join(root);
        let directory = root.join(id.directory_name());
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join(query_log::FILE), b"rows of memory").unwrap();
        (identity(&directory), identity(&root))
    };
    let id = query_log::StoreId::from_bytes([0x42; 16]);
    let older = query_log::StoreId::from_bytes([0x43; 16]);
    let (ran, ran_root) = store("run-between", id);
    let (first, first_root) = store("run-first", older);
    let older_copy = query_log::place_file::Cleanup {
        place: query_log::Place::new(query_log::Root::Runtime, older),
        identity: first,
        boot: Some(boot),
        runtime_root: Some(first_root),
    };
    query_log::place_file::write(
        &roots.state.path,
        &query_log::place_file::Recorded {
            place: query_log::Place::new(query_log::Root::Runtime, id),
            identity: ran,
            boot: Some(boot),
            runtime_root: Some(ran_root),
            state_root: Some(identity(&roots.state.path)),
            cleanup: Some(older_copy),
        },
    )
    .unwrap();
    let said = |yes: bool| {
        let mut report = Vec::new();
        restore_reporting(&roots, &archive, None, yes, "0.1.0", &mut report).unwrap();
        String::from_utf8(report).unwrap()
    };
    for yes in [false, true] {
        let said = said(yes);
        assert!(
            said.contains(&format!(
                "the query log in memory, {}, can stay as an old copy at its old path, which the \
                 server reports and never deletes, but the server cannot read it: the runtime root \
                 is another directory than the one that held the copy",
                id.directory_name()
            )),
            "{yes} {said}"
        );
        assert!(
            said.contains(&format!(
                "so this restore ends the record of {}, an older copy",
                older.directory_name()
            )),
            "{yes} {said}"
        );
        assert!(
            !said.contains(&*roots.runtime.path.to_string_lossy()),
            "{yes} {said}"
        );
        assert!(!said.contains("run-between"), "{yes} {said}");
    }
    let query_log::place_file::PlaceFile::Read(written) =
        query_log::place_file::read(&roots.state.path)
    else {
        panic!("telemetry.place reads");
    };
    assert_eq!(written.place.root(), query_log::Root::State);
    assert_eq!(
        written.cleanup,
        Some(query_log::place_file::Cleanup {
            place: query_log::Place::new(query_log::Root::Runtime, id),
            identity: ran,
            boot: Some(boot),
            runtime_root: Some(ran_root),
        })
    );
}
