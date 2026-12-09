//! The marker of a publication as a restore meets it: its finish by a run of the same archive,
//! whatever the selection, its refusal for another archive, and its report to a preview, which
//! changes nothing.

use std::path::Path;

use super::super::{
    PendingReport, RESTORE_FILE, RestoreFinished, Restored, finish_restore, pending_report,
};
use super::{
    ACTS, Event, FILE, Finished, Kind, PublishError, hooks, lock, names, publish, salvage_root,
    salvaged, set, state_file, zones,
};
use crate::auth_lock::AuthLock;
use sqlite_base::part::{MARKER, MARKER_NEW};

fn restored(fingerprint: &str, selection: &[&str]) -> Restored {
    Restored {
        fingerprint: fingerprint.to_owned(),
        selection: selection.iter().map(|entry| (*entry).to_owned()).collect(),
    }
}

/// The archive and the selection of the first run of each test.
fn first() -> Restored {
    restored("6f1c", &["parts/auth.sqlite", "generations/7"])
}

/// A root with the file of the node and the build of a restore of [`first`], whose publication
/// stopped after the act `stop`, where it runs.
fn stopped_restore(stop: Event) -> (tempfile::TempDir, AuthLock) {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), FILE, "old");
    state_file(root.path(), RESTORE_FILE, "new");
    let held = lock(root.path());
    hooks::set(None, Some(stop));
    // A stop at the move of a side file that does not stand stops nothing, so the publication ends.
    let _ = publish(root.path(), Kind::Restore(first()), &held);
    hooks::set(None, None);
    (root, held)
}

/// The names and the bytes of each file in `root`.
fn bytes_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<_> = names(root)
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(root.join(&name)).unwrap();
            (name, bytes)
        })
        .collect();
    found.sort();
    found
}

/// A marker of a restore of the same archive is finished, and the answer says whether its
/// selection is the one of the run. A marker of another archive refuses with both named, and
/// changes nothing. A marker of a salvage is finished as a start finishes it, and a root with no
/// marker finds nothing. Break: ignore the selection, and a run again with another selection
/// takes the marker for its own and skips the build.
#[test]
fn a_restore_marker_finishes_by_its_archive_and_says_whether_the_selection_is_the_same() {
    let (root, held) = stopped_restore(Event::SyncedPlaced);
    let finished = finish_restore(root.path(), &held, &first()).unwrap();
    assert!(
        matches!(finished, RestoreFinished::Same(Finished::Published(_))),
        "{finished:?}"
    );
    assert_eq!(names(root.path()), set(&[FILE, "state.sqlite.replaced"]));
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);

    let (root, held) = stopped_restore(Event::Renamed);
    let finished = finish_restore(root.path(), &held, &first()).unwrap();
    assert_eq!(finished, RestoreFinished::Same(Finished::MarkerDeleted));

    let (root, held) = stopped_restore(Event::SyncedPlaced);
    let sealed = restored(
        "6f1c",
        &["parts/auth.sqlite", "generations/7", "secrets/tsig"],
    );
    let finished = finish_restore(root.path(), &held, &sealed).unwrap();
    assert!(
        matches!(&finished, RestoreFinished::Reselected { finished: Finished::Published(_), marked }
            if *marked == first().selection),
        "{finished:?}"
    );
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);

    let (root, held) = stopped_restore(Event::SyncedPlaced);
    let before = bytes_of(root.path());
    let other = Restored {
        fingerprint: String::from("9a2b"),
        selection: first().selection,
    };
    let refused = finish_restore(root.path(), &held, &other).unwrap_err();
    assert!(
        matches!(&refused, PublishError::OtherArchive { marked, ours, .. }
            if marked == "6f1c" && ours == "9a2b"),
        "{refused}"
    );
    let words = refused.to_string();
    assert!(words.contains("6f1c") && words.contains("9a2b"), "{words}");
    assert_eq!(bytes_of(root.path()), before);

    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    hooks::set(None, None);
    let finished = finish_restore(root.path(), &held, &first()).unwrap();
    assert!(
        matches!(finished, RestoreFinished::Other(Finished::Published(_))),
        "{finished:?}"
    );
    salvaged(root.path());
    assert_eq!(
        finish_restore(root.path(), &held, &first()).unwrap(),
        RestoreFinished::Nothing
    );
}

/// The report of a preview at each state that a stop of a publication leaves, of a restore and of
/// a salvage, and over a marker that was never placed, names the marker, its kind with its archive,
/// and its name aside, and changes no name and no byte, with no act of a publication. Break: call
/// the finish in the report, and the names change.
#[test]
fn the_report_of_a_marker_changes_no_file_at_any_state() {
    let mut roots = Vec::new();
    for stop in ACTS {
        roots.push(stopped_restore(stop));
        let root = salvage_root();
        let held = lock(root.path());
        hooks::set(None, Some(stop));
        let _ = publish(root.path(), Kind::Salvage, &held);
        hooks::set(None, None);
        roots.push((root, held));
    }
    let (root, held) = stopped_restore(Event::SyncedMarker);
    assert!(root.path().join(MARKER_NEW).exists());
    roots.push((root, held));
    let mut reported = 0;
    for (root, _held) in &roots {
        let before = bytes_of(root.path());
        hooks::set(None, None);
        let report = pending_report(root.path()).unwrap();
        assert_eq!(hooks::acts(), []);
        assert_eq!(bytes_of(root.path()), before);
        let Some(report) = report else {
            assert!(!root.path().join(MARKER).exists());
            continue;
        };
        reported += 1;
        let PendingReport {
            marker,
            kind,
            aside,
        } = &report;
        assert_eq!(marker, &root.path().join(MARKER));
        match kind {
            Kind::Restore(restored) => {
                assert_eq!(restored, &first());
                assert_eq!(aside, &root.path().join("state.sqlite.replaced"));
                assert!(report.to_string().contains("6f1c"), "{report}");
            }
            Kind::Salvage => assert_eq!(aside, &root.path().join("state.sqlite.damaged")),
            Kind::Made => panic!("no publication of a start ran"),
        }
    }
    assert!(reported > 10, "{reported} reports");
}
