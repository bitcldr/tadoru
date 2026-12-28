//! The record of the lists that a pass of the watcher owes, `pending-lists.toml`, over a restore,
//! and `tadoru config recover-pending`. A restore deletes the record and its new copy under its
//! mark, at each run, so a list that it owed is owed no more, and the same bytes saved after the
//! restore are a file that no source names.

use state::backup::{PENDING_LISTS, PENDING_LISTS_NEW};

use super::*;
use crate::cli::archive::backup;
use crate::cli::config_command::recovered_pending;
use crate::cli::restore::{restore, restore_reporting};
use crate::cli::restore_lines::deletion_lines;

/// A list in Latin-1, which is not UTF-8.
const LATIN: &[u8] = b"caf\xe9.example\n";

/// A record that owes `blocklists/x.txt` with the bytes of `LATIN`, in the form that the watcher
/// writes, and its new copy before a rename.
fn owing(roots: &Roots) {
    use sha2::Digest as _;
    let state = &roots.state.path;
    let digest: String = sha2::Sha256::digest(LATIN)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let text =
        format!("version = 1\nrevision = 1\n\n[lists]\n\"blocklists/x.txt\" = \"{digest}\"\n");
    std::fs::write(state.join(PENDING_LISTS), text).unwrap();
    std::fs::write(state.join(PENDING_LISTS_NEW), "a copy before its rename\n").unwrap();
}

/// A node whose record owes a list, an archive of it, and a copy set aside beside it.
fn archived() -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots) = adopted();
    let aside = roots
        .state
        .path
        .join(format!("{PENDING_LISTS}.set-aside-20261115T000000Z"));
    std::fs::write(&aside, "kept\n").unwrap();
    owing(&roots);
    let archive = dir.path().join("backup.tar.gz");
    backup(&roots, Some(archive.clone()), true, None, "0.1.0").unwrap();
    (dir, roots, archive, aside)
}

/// After a restore: no record, no new copy, the copy set aside kept, and the bytes that the record
/// owed, saved with no source that names them, are left out by the next pass.
fn owed_no_more(roots: &Roots, aside: &Path, step: &str) {
    let state = &roots.state.path;
    assert!(
        std::fs::symlink_metadata(state.join(PENDING_LISTS)).is_err(),
        "{step}"
    );
    assert!(
        std::fs::symlink_metadata(state.join(PENDING_LISTS_NEW)).is_err(),
        "{step}"
    );
    assert_eq!(std::fs::read_to_string(aside).unwrap(), "kept\n", "{step}");
    let list = roots.config.path.join("blocklists/x.txt");
    std::fs::create_dir_all(list.parent().unwrap()).unwrap();
    std::fs::write(&list, LATIN).unwrap();
    let manager = std::sync::Arc::new(open(roots).unwrap());
    let done = config::watcher::Reconciler::new(std::sync::Arc::clone(&manager))
        .reconcile_at_start(UnixSeconds::new(unix_time()))
        .unwrap();
    assert!(done.applied.is_empty(), "{step}: {done:?}");
    let revision = manager.verified_current().unwrap().unwrap();
    assert_eq!(
        manager
            .file_of(revision, Path::new("blocklists/x.txt"))
            .unwrap(),
        None,
        "{step}"
    );
}

/// A restore deletes the record and its new copy, and keeps the copy set aside; the preview names
/// both and deletes nothing. A backup carries neither. Break: leave the delete out of the restore,
/// and the bytes saved after it enter as a list that no source names.
#[test]
fn a_restore_deletes_the_record_of_owed_lists() {
    let (_dir, roots, archive, aside) = archived();
    let manifest = state::backup::manifest_of(&archive).unwrap();
    assert!(
        manifest
            .entries
            .iter()
            .all(|entry| !entry.path.to_string_lossy().contains("pending-lists"))
    );
    let record = roots.state.path.join(PENDING_LISTS);
    let staged = state::backup::stage(&archive, "0.1.0", None).unwrap();
    let lines = deletion_lines(&staged, &roots.state.path, None).unwrap();
    assert!(
        lines.contains(&format!("  {}", record.display())),
        "{lines:#?}"
    );
    restore(&roots, &archive, None, false, "0.1.0").unwrap();
    assert!(record.exists());

    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    owed_no_more(&roots, &aside, "a run with no stop");
}

/// A restore cut short after its mark, or before the delete of the record, leaves the record, and
/// the same archive again deletes it. One cut after the delete and before the files finds it gone
/// already. Breaks: delete only at a run that finds no mark, or after the files are in place.
#[test]
fn a_restore_that_a_crash_cut_short_deletes_the_record_at_its_next_run() {
    for step in [
        "after the mark",
        "before the owed lists",
        "before the files",
    ] {
        let (_dir, roots, archive, aside) = archived();
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = restore(&roots, &archive, None, true, "0.1.0");
        super::super::restore::RESTORE_STOPS_AT.with(|at| at.set(None));
        assert!(stopped.unwrap_err().contains(step));
        assert!(state::backup::unfinished(&roots.state.path), "{step}");
        let standing = roots.state.path.join(PENDING_LISTS).exists();
        assert_eq!(standing, step != "before the files", "{step}");
        restore(&roots, &archive, None, true, "0.1.0")
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert!(!state::backup::unfinished(&roots.state.path), "{step}");
        owed_no_more(&roots, &aside, step);
    }
}

/// A directory at the name of the record refuses a restore with `--yes` before its mark, and the
/// preview names it, with the way out. With the directory set aside, the same archive restores.
/// Break: check the name at the delete alone, after the mark.
#[test]
fn a_directory_at_the_name_of_the_record_refuses_before_the_mark() {
    let (_dir, roots, archive, aside) = archived();
    let record = roots.state.path.join(PENDING_LISTS);
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    let mut report = Vec::new();
    restore_reporting(&roots, &archive, None, false, "0.1.0", &mut report).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report.contains("this cannot delete 1 entry that is no file")
            && report.contains("tadoru config recover-pending"),
        "{report}"
    );
    let refused = restore(&roots, &archive, None, true, "0.1.0").unwrap_err();
    assert!(refused.contains(&record.display().to_string()), "{refused}");
    assert!(!state::backup::unfinished(&roots.state.path));

    let said = recovered_pending(&roots, 1_763_164_800).unwrap();
    assert!(said.contains("set-aside-20251115T000000Z"), "{said}");
    assert!(std::fs::symlink_metadata(&record).is_err());
    restore(&roots, &archive, None, true, "0.1.0").unwrap();
    owed_no_more(&roots, &aside, "after the directory went");
}

/// `tadoru config recover-pending` moves a damaged record aside under the time, says where, and
/// says so where there is none. It needs the state root to itself.
#[test]
fn recover_pending_sets_a_damaged_record_aside() {
    let (_dir, roots) = adopted();
    let record = roots.state.path.join(PENDING_LISTS);
    std::fs::write(&record, "lists = [").unwrap();
    let held = crate::cli::tests::held_as_server(&roots.state.path);
    let refused = recovered_pending(&roots, 0).unwrap_err();
    assert!(
        refused.contains("Stop the process that holds it"),
        "{refused}"
    );
    assert!(record.exists());
    drop(held);

    let said = recovered_pending(&roots, 0).unwrap();
    let aside = roots
        .state
        .path
        .join(format!("{PENDING_LISTS}.set-aside-19700101T000000Z"));
    assert!(said.contains(&aside.display().to_string()), "{said}");
    assert_eq!(std::fs::read_to_string(&aside).unwrap(), "lists = [");
    assert!(!record.exists());
    let said = recovered_pending(&roots, 0).unwrap();
    assert!(said.contains("nothing was set aside"), "{said}");
}
