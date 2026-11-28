//! The times of records over a backup and a restore: a backup does not copy `record_times.sqlite`,
//! and a restore deletes it, then its `-wal`, its `-shm` and its `-journal`, under its mark and
//! before any file is replaced, at each run.

use state::record_times::FILE;
use state::{RecordTimes, Switch, Timed, TimesFound, TimesHead, TimesPoint, TimesWrite};

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::{deletion_lines, restore, restore_reporting};

/// The paths of the store and its side files under `root`.
fn names(root: &Path) -> [PathBuf; 4] {
    [
        root.join(FILE),
        root.join(format!("{FILE}-wal")),
        root.join(format!("{FILE}-shm")),
        root.join(format!("{FILE}-journal")),
    ]
}

/// A store under `root` with two rows of zone `home`, and beside it a `-wal` that holds those rows
/// and a `-shm`, as a server stopped with the store open leaves them, and a `-journal`, as a switch
/// of the journal mode that a crash cut short leaves it.
fn seeded(root: &Path) {
    let [_, wal, shm, journal] = names(root);
    let store = RecordTimes::open_at_start(root).unwrap().store;
    let rows = [
        (
            [1; 32],
            Timed::new(300, Switch::On, UnixSeconds::new(1_700_000_000)).unwrap(),
        ),
        (
            [2; 32],
            Timed::new(60, Switch::Off, UnixSeconds::new(1_700_000_100)).unwrap(),
        ),
    ];
    let point = TimesPoint {
        version: [7; 16],
        revision: Revision::new(1),
        record: [8; 32],
        files: [9; 32],
        head: TimesHead::Files,
    };
    store
        .write("home", TimesWrite::Whole { rows: &rows }, &point)
        .unwrap();
    let (log, shared) = (std::fs::read(&wal).unwrap(), std::fs::read(&shm).unwrap());
    assert!(!log.is_empty());
    drop(store);
    // The close checkpoints the log and deletes both side files, so they are put back.
    std::fs::write(&wal, &log).unwrap();
    std::fs::write(&shm, &shared).unwrap();
    std::fs::write(&journal, b"a journal of a switch that a crash cut short").unwrap();
    assert!(names(root).iter().all(|path| path.exists()));
}

/// Each entry of `root` whose name starts with the name of the store, beside the store itself: a
/// side file, or one that a start moved aside, which holds the rows that it found.
fn beside_the_store(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(FILE) && name != FILE)
        })
        .collect()
}

/// After a restore: no side file and no file moved aside, and a start of the store finds no row.
fn no_time_after(roots: &Roots, step: &str) {
    let root = &roots.state.path;
    assert_eq!(beside_the_store(root), Vec::<PathBuf>::new(), "{step}");
    let start = RecordTimes::open_at_start(root).unwrap();
    assert!(
        matches!(start.found, TimesFound::Made | TimesFound::Read),
        "{step}: {:?}",
        start.found
    );
    assert!(start.zones.is_empty(), "{step}: {:?}", start.zones);
}

/// A node with the times of its records, and an archive of it taken with the store in place.
fn archived() -> (tempfile::TempDir, Roots, PathBuf) {
    let (dir, roots) = adopted();
    seeded(&roots.state.path);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    (dir, roots, archive)
}

/// A backup copies neither the store nor its side files, with the query log asked for too. The
/// control: the archive carries `control.sqlite`. Break: list `record_times.sqlite` among the
/// databases that a backup copies.
#[test]
fn a_backup_does_not_copy_the_times_of_records() {
    let (_dir, _roots, archive) = archived();
    let manifest = state::backup::manifest_of(&archive).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new(state::control::FILE))
    );
    let carried: Vec<&Path> = manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_path())
        .filter(|path| path.to_string_lossy().starts_with("record_times"))
        .collect();
    assert_eq!(carried, Vec::<&Path>::new());
}

/// A restore leaves no row and no side file: the store, its `-wal` that holds the rows, its `-shm`
/// and its `-journal` are gone, and a start finds no time. Breaks: delete nothing (the rows stay),
/// delete the store alone (the `-wal` stays), the store and its `-wal` alone (the `-shm` stays), or
/// leave the `-journal`.
#[test]
fn a_restore_leaves_no_row_and_no_side_file() {
    let (_dir, roots, archive) = archived();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    no_time_after(&roots, "a run with no stop");
}

/// A preview deletes nothing: the store and its side files stand, with their rows, and the listing
/// names all four. The control of the test above.
#[test]
fn a_preview_keeps_the_times_of_records() {
    let (_dir, roots, archive) = archived();
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert!(names(&roots.state.path).iter().all(|path| path.exists()));
    let [_, wal, shm, journal] = names(&roots.state.path);
    let names = state::backup::would_remove_record_times(&roots.state.path);
    assert_eq!(names.len(), 4, "{names:?}");
    std::fs::remove_file(wal).unwrap();
    std::fs::remove_file(shm).unwrap();
    std::fs::remove_file(journal).unwrap();
    let start = RecordTimes::open_at_start(&roots.state.path).unwrap();
    assert_eq!(start.zones["home"].rows.len(), 2);
}

/// A restore that a crash cut short after its mark and before the delete leaves the store with its
/// rows and its side files, and the same archive again deletes them. One cut after the delete and
/// before the files finds them gone already, so the delete comes before any file is replaced, and
/// the run again ends with no time. Breaks: delete only at a run that finds no mark (a run after
/// a crash leaves the rows), or delete after the files are in place (the store stands at the stop
/// before the files).
#[test]
fn a_restore_that_a_crash_cut_short_deletes_them_at_its_next_run() {
    for step in ["after the mark", "before the files"] {
        let (_dir, roots, archive) = archived();
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(step));
        assert!(state::backup::unfinished(&roots.state.path), "{step}");
        let standing: Vec<bool> = names(&roots.state.path)
            .iter()
            .map(|path| path.exists())
            .collect();
        match step {
            "after the mark" => assert_eq!(standing, [true; 4], "{step}"),
            _ => assert_eq!(standing, [false; 4], "{step}"),
        }
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        no_time_after(&roots, step);
    }
}

/// Twelve files of a revision past the archive's, which the sweep of a restore deletes.
fn later_files(root: &Path) -> PathBuf {
    let later = root.join("generations/99");
    std::fs::create_dir_all(&later).unwrap();
    for n in 0..12 {
        std::fs::write(later.join(format!("f{n:02}.toml")), "# later\n").unwrap();
    }
    later
}

/// The deletion lines of the preview name the four names of the times of records first, in the
/// order of their delete, ahead of more swept files than the list shows, so its cut never hides
/// them. Breaks: leave the times out of the list, or sort it with the swept files, which puts
/// `generations/` first.
#[test]
fn the_preview_names_the_times_of_records_first() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    later_files(root);
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, root).unwrap();
    assert_eq!(lines[0], "this deletes 16 files, including:", "{lines:#?}");
    let shown: Vec<String> = names(root)
        .iter()
        .map(|path| format!("  {}", path.display()))
        .collect();
    assert_eq!(lines[1..5], shown[..], "{lines:#?}");
    assert!(
        lines.iter().any(|line| line.contains("and 6 more")),
        "{lines:#?}"
    );
}

/// A directory at `record_times.sqlite-journal` refuses a restore with `--yes` before its mark:
/// nothing is replaced or deleted, the store keeps its rows, and the mark is not written. The
/// preview names it and the refusal. The control: with the directory gone, the same archive
/// restores. Break: check the names at the delete alone, after the mark.
#[test]
fn a_directory_at_a_name_of_the_times_of_records_refuses_before_the_mark() {
    let (_dir, roots, archive) = archived();
    let root = &roots.state.path;
    let journal = root.join(format!("{FILE}-journal"));
    std::fs::remove_file(&journal).unwrap();
    std::fs::create_dir(&journal).unwrap();
    let later = later_files(root);

    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains("this cannot delete 1 entry that is no file, including:")
            && report.contains(&format!("  {}", journal.display()))
            && report.contains("with --yes, the restore cannot delete"),
        "{report}"
    );

    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(
        refused.contains("the restore cannot delete")
            && refused.contains(&journal.display().to_string()),
        "{refused}"
    );
    assert!(!state::backup::unfinished(root));
    assert!(later.join("f00.toml").exists());
    assert!(names(root)[..3].iter().all(|path| path.exists()));
    assert!(journal.is_dir());

    std::fs::remove_dir(&journal).unwrap();
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    no_time_after(&roots, "after the directory went");
    assert!(!later.exists());
}
