//! The pointer of the restored configuration, which a restore syncs before it clears its mark: a
//! power cut after a clear of the mark alone could leave a node that starts on the configuration of
//! before the restore.

use super::restore_tree::{Cut, a_node_after_its_backup, cut_at, restored};
use super::*;
use crate::cli::archive::backup;

/// The fault of the sync of the pointer, on this thread while it lives.
struct NoSync;

impl NoSync {
    fn set() -> Self {
        config::fail_pointer_sync_for_tests(true);
        Self
    }
}

impl Drop for NoSync {
    fn drop(&mut self) {
        config::fail_pointer_sync_for_tests(false);
    }
}

/// `ran` stopped at the sync of the pointer, and the mark that stands names `archive`.
fn stopped_at_the_sync(ran: Result<(), String>, roots: &Roots, archive: &Path) {
    let refused = ran.unwrap_err();
    assert!(
        refused.contains("the pointer of the restored configuration is not durable yet")
            && refused.contains("The mark of this restore stays.")
            && refused.ends_with("run the same archive again"),
        "{refused}"
    );
    let pinned = state::backup::PinnedRoot::open(&roots.state.path).unwrap();
    let mark = state::backup::Mark::read(&pinned).unwrap().unwrap();
    assert_eq!(
        mark.fingerprint(),
        state::backup::fingerprint(&state::backup::manifest_of(archive).unwrap())
    );
}

/// A sync of the pointer that fails keeps the mark in a first run, and in a run again, whose pointer
/// names the restored revision already. The next run with a disk that syncs clears the mark.
/// Break: no sync before the mark goes.
#[test]
fn a_pointer_that_does_not_sync_keeps_the_mark_of_a_restore() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    {
        let _fault = NoSync::set();
        let (first, _) = restored(&roots, &archive, true);
        stopped_at_the_sync(first, &roots, &archive);
        let (again, _) = restored(&roots, &archive, true);
        stopped_at_the_sync(again, &roots, &archive);
    }
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The same where the run finishes the publication of a stopped run and places no file: it goes on
/// at the steps after the files, and syncs the pointer too. Break: the sync at the end of a run
/// that builds alone.
#[test]
fn a_run_that_only_finishes_the_publication_syncs_the_pointer() {
    let (_dir, roots, archive) = a_node_after_its_backup();
    cut_at(&roots, &archive, &Cut::Publication);
    {
        let _fault = NoSync::set();
        let (ran, _) = restored(&roots, &archive, true);
        stopped_at_the_sync(ran, &roots, &archive);
    }
    let (ran, said) = restored(&roots, &archive, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}

/// The same for a run that replaces the restore of another archive: its own mark stands then, so
/// the next run of its archive finishes with no flag. Break: no sync before the mark goes.
#[test]
fn a_pointer_that_does_not_sync_keeps_the_mark_of_a_takeover() {
    let (dir, roots, a) = a_node_after_its_backup();
    let b = dir.path().join("b.tar.gz");
    backup(&roots, Some(b.clone()), true, None, "0.1.0").unwrap();
    cut_at(&roots, &a, &Cut::Files);
    {
        let _fault = NoSync::set();
        let ran = crate::cli::restore::restore_taking_over(&roots, &b, None, true, &mut Vec::new());
        stopped_at_the_sync(ran, &roots, &b);
    }
    let (ran, said) = restored(&roots, &b, true);
    ran.unwrap_or_else(|error| panic!("{error}\n{said}"));
    assert!(!state::backup::unfinished(&roots.state.path));
}
