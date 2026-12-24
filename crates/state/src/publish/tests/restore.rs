//! The marker of a publication as a restore meets it: its finish by a run of the same archive,
//! whatever the selection, its refusal for another archive, and its report to a preview, which
//! changes nothing.

use std::path::Path;

use super::super::{
    PendingReport, RESTORE_FILE, RestoreFinished, Restored, Seen, finish_restore, pending_report,
    restore_marker_seen,
};
use super::{
    ACTS, Event, FILE, Finished, Kind, PublishError, hooks, lock, names, publish, salvage_root,
    salvaged, set, state_file, zones,
};
use crate::auth_lock::AuthLock;
use crate::backup::UNFINISHED;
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
/// stopped after the act `stop`, where it runs, with the mark of that restore.
fn stopped_restore(stop: Event) -> (tempfile::TempDir, AuthLock) {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), FILE, "old");
    state_file(root.path(), RESTORE_FILE, "new");
    std::fs::write(root.path().join(UNFINISHED), "6f1c\n").unwrap();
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
    assert_eq!(
        names(root.path()),
        set(&[FILE, "state.sqlite.replaced", UNFINISHED])
    );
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

/// The marker of a restore with its new file finishes only beside the mark of that restore: with no
/// mark, and with the mark of another archive, the look alone, the finish of a run again and the
/// finish of a run that replaces the restore each refuse and change nothing. With no new file each
/// goes on. Break: no look at the mark.
#[test]
fn a_restore_marker_with_its_new_file_needs_the_mark_of_the_restore() {
    use super::super::{finish_restore_over, pending};
    for mark in [None, Some("9a2b\n")] {
        let (root, held) = stopped_restore(Event::SyncedPlaced);
        let root = root.path();
        let path = root.join(UNFINISHED);
        match mark {
            None => std::fs::remove_file(path).unwrap(),
            Some(text) => std::fs::write(path, text).unwrap(),
        }
        let before = bytes_of(root);
        let read = pending(root).unwrap();
        for refused in [
            restore_marker_seen(root, &first()).unwrap_err(),
            finish_restore(root, &held, &first()).unwrap_err(),
            finish_restore_over(root, &held, read.as_ref(), "6f1c").unwrap_err(),
        ] {
            assert!(matches!(refused, PublishError::NoMark { .. }), "{refused}");
        }
        assert_eq!(bytes_of(root), before);
        std::fs::remove_file(root.join(RESTORE_FILE)).unwrap();
        restore_marker_seen(root, &first()).unwrap();
        finish_restore(root, &held, &first()).unwrap();
        assert!(!root.join(MARKER).exists());
    }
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

/// How a test makes a root and the hold of its accounts.
type Root<'a> = dyn Fn() -> (tempfile::TempDir, AuthLock) + 'a;

/// The class of each marker, read alone, is the one written here, and the finish over the same
/// marker gives the same class, or the same error: no marker, a start, a salvage, this archive with
/// the same selection and with another, another archive, and bytes that are no marker. The read
/// alone changes no name and no byte. Break: take another selection as `Same` in the shared code of
/// both functions, and the case of another selection gives `Same`.
#[test]
fn the_class_of_a_marker_read_alone_is_the_class_that_the_finish_finishes() {
    let made = || {
        let root = tempfile::tempdir().unwrap();
        state_file(root.path(), super::NEW_FILE, "new");
        let held = lock(root.path());
        hooks::set(None, Some(Event::SyncedPlaced));
        publish(root.path(), Kind::Made, &held).unwrap_err();
        hooks::set(None, None);
        (root, held)
    };
    let salvage = || {
        let root = salvage_root();
        let held = lock(root.path());
        hooks::set(None, Some(Event::SyncedPlaced));
        publish(root.path(), Kind::Salvage, &held).unwrap_err();
        hooks::set(None, None);
        (root, held)
    };
    let nothing = || {
        let root = tempfile::tempdir().unwrap();
        let held = lock(root.path());
        (root, held)
    };
    let garbage = || {
        let (root, held) = nothing();
        std::fs::write(root.path().join(MARKER), b"no marker").unwrap();
        (root, held)
    };
    let other = Restored {
        fingerprint: String::from("9a2b"),
        selection: first().selection,
    };
    let reselected = restored("6f1c", &["generations/7"]);
    let cases: [(&Root<'_>, Restored, Option<Seen>); 7] = [
        (&nothing, first(), Some(Seen::Nothing)),
        (&made, first(), Some(Seen::Other)),
        (&salvage, first(), Some(Seen::Other)),
        (
            &|| stopped_restore(Event::SyncedPlaced),
            first(),
            Some(Seen::Same),
        ),
        (
            &|| stopped_restore(Event::SyncedPlaced),
            reselected,
            Some(Seen::Reselected {
                marked: first().selection,
            }),
        ),
        (&|| stopped_restore(Event::SyncedPlaced), other, None),
        (&garbage, first(), None),
    ];
    for (at, run, expected) in cases {
        let (root, held) = at();
        let before = bytes_of(root.path());
        let seen = restore_marker_seen(root.path(), &run);
        assert_eq!(bytes_of(root.path()), before);
        let finished = finish_restore(root.path(), &held, &run);
        match (seen, finished, expected) {
            (Ok(seen), Ok(finished), Some(expected)) => {
                assert_eq!(seen, expected);
                let class = match finished {
                    RestoreFinished::Nothing => Seen::Nothing,
                    RestoreFinished::Other(_) => Seen::Other,
                    RestoreFinished::Same(_) => Seen::Same,
                    RestoreFinished::Reselected { marked, .. } => Seen::Reselected { marked },
                };
                assert_eq!(class, expected);
            }
            (Err(seen), Err(finished), None) => {
                assert_eq!(seen.to_string(), finished.to_string());
            }
            (seen, finished, expected) => {
                panic!("{seen:?} and {finished:?}, where {expected:?} was written")
            }
        }
    }
}

/// The finish of a publication for a run that replaces the restore of another archive: it finishes
/// only the marker that the run read, of that restore, of a start or of a salvage, and none where
/// none stands. A marker that changed since the read, also to another selection of the same archive
/// or with another name aside, or to none, and the marker of a third archive, refuse with nothing
/// changed. Breaks: no compare with the marker that the run read; a compare of whether a marker
/// stands alone; a compare of the kind alone.
#[test]
fn a_takeover_finishes_only_the_marker_that_it_read() {
    use super::super::{OverFinished, finish_restore_over, pending};
    let (root, held) = stopped_restore(Event::SyncedPlaced);
    let read = pending(root.path()).unwrap();
    let finished = finish_restore_over(root.path(), &held, read.as_ref(), "6f1c").unwrap();
    assert!(
        matches!(finished, OverFinished::Replaced(Finished::Published(_))),
        "{finished:?}"
    );
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);

    // A marker that the run did not read: none read, another selection of the same archive, and
    // no marker where one was read. Each changes nothing.
    let (root, held) = stopped_restore(Event::SyncedPlaced);
    let before = bytes_of(root.path());
    let changed = |expected: Option<&super::super::Marker>| {
        let refused = finish_restore_over(root.path(), &held, expected, "6f1c").unwrap_err();
        assert!(matches!(refused, PublishError::Changed { .. }), "{refused}");
    };
    changed(None);
    assert_eq!(bytes_of(root.path()), before);
    let read = pending(root.path()).unwrap();
    let other = tempfile::tempdir().unwrap();
    state_file(other.path(), FILE, "old");
    state_file(other.path(), RESTORE_FILE, "new");
    let other_held = lock(other.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    let _ = publish(
        other.path(),
        Kind::Restore(restored("6f1c", &["generations/7"])),
        &other_held,
    );
    hooks::set(None, None);
    let marker = root.path().join(MARKER);
    let first_bytes = std::fs::read(&marker).unwrap();
    std::fs::copy(other.path().join(MARKER), &marker).unwrap();
    let reselected = bytes_of(root.path());
    changed(read.as_ref());
    assert_eq!(bytes_of(root.path()), reselected);
    std::fs::remove_file(&marker).unwrap();
    let gone = bytes_of(root.path());
    changed(read.as_ref());
    assert_eq!(bytes_of(root.path()), gone);
    // The same archive and the same selection, with another name aside.
    let aside = tempfile::tempdir().unwrap();
    state_file(aside.path(), FILE, "old");
    state_file(aside.path(), RESTORE_FILE, "new");
    std::fs::write(
        aside.path().join("state.sqlite.replaced"),
        b"a name aside taken",
    )
    .unwrap();
    let aside_held = lock(aside.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    let _ = publish(aside.path(), Kind::Restore(first()), &aside_held);
    hooks::set(None, None);
    std::fs::copy(aside.path().join(MARKER), &marker).unwrap();
    let elsewhere = bytes_of(root.path());
    assert_ne!(pending(root.path()).unwrap(), read);
    changed(read.as_ref());
    assert_eq!(bytes_of(root.path()), elsewhere);
    std::fs::write(&marker, first_bytes).unwrap();
    assert_eq!(bytes_of(root.path()), before);

    // The marker of a restore of a third archive: the words name it, and the restore that the run
    // replaces, and not as the archive that the run restores.
    let refused = finish_restore_over(root.path(), &held, read.as_ref(), "9a2b").unwrap_err();
    assert!(
        matches!(&refused, PublishError::ThirdArchive { marked, over, .. } if marked == "6f1c" && over == "9a2b"),
        "{refused}"
    );
    let words = refused.to_string();
    assert!(
        words.contains("archive 6f1c is between its steps")
            && words.contains("restore of the archive 9a2b with another archive")
            && words.contains("Nothing was replaced")
            && !words.contains("this run restores"),
        "{words}"
    );
    assert_eq!(bytes_of(root.path()), before);

    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    hooks::set(None, None);
    let read = pending(root.path()).unwrap();
    let finished = finish_restore_over(root.path(), &held, read.as_ref(), "6f1c").unwrap();
    assert!(matches!(finished, OverFinished::Other(_)), "{finished:?}");

    // The marker of a start, finished as a start finishes it.
    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), super::super::NEW_FILE, "new");
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Made, &held).unwrap_err();
    hooks::set(None, None);
    let read = pending(root.path()).unwrap();
    let finished = finish_restore_over(root.path(), &held, read.as_ref(), "6f1c").unwrap();
    assert!(matches!(finished, OverFinished::Other(_)), "{finished:?}");
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);

    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), FILE, "old");
    let held = lock(root.path());
    let finished = finish_restore_over(root.path(), &held, None, "6f1c").unwrap();
    assert!(matches!(finished, OverFinished::Nothing), "{finished:?}");
}

/// A root that holds a store of an older build, with no state file, is not of the older layout
/// where a marker of a publication of this build reads, and a marker that does not read refuses.
/// The marker is read below the root that the check holds: a root of the older layout renamed
/// aside, with a root of this layout at its path, is still of the older layout. Only a regular
/// file proves the state file: a link or a directory at its name does not. Breaks: no look at the
/// marker; a marker read by the path; any entry at the name of the state file.
#[test]
fn a_marker_that_reads_proves_the_layout_of_this_build() {
    use super::super::pending;
    let layout = |pinned: &crate::backup::PinnedRoot| crate::older_build::layout_left(pinned);
    let control = crate::older_build::CONTROL;
    let (root, _held) = stopped_restore(Event::SyncedPlaced);
    let _ = std::fs::remove_file(root.path().join(FILE));
    std::fs::write(root.path().join(control), b"an older store").unwrap();
    let pinned = crate::backup::PinnedRoot::open(root.path()).unwrap();
    assert!(pending(root.path()).unwrap().is_some());
    assert_eq!(layout(&pinned).unwrap(), None);
    let marker = std::fs::read(root.path().join(MARKER)).unwrap();
    std::fs::write(root.path().join(MARKER), b"no marker").unwrap();
    assert!(layout(&pinned).is_err());

    let base = tempfile::tempdir().unwrap();
    let older = base.path().join("state");
    std::fs::create_dir(&older).unwrap();
    std::fs::write(older.join(control), b"an older store").unwrap();
    let pinned = crate::backup::PinnedRoot::open(&older).unwrap();
    std::fs::rename(&older, base.path().join("aside")).unwrap();
    std::fs::create_dir(&older).unwrap();
    std::fs::write(older.join(MARKER), &marker).unwrap();
    assert!(pending(&older).unwrap().is_some());
    assert_eq!(layout(&pinned).unwrap(), Some(control));

    let aside = crate::backup::PinnedRoot::open(&base.path().join("aside")).unwrap();
    let file = base.path().join("aside").join(FILE);
    std::os::unix::fs::symlink(base.path().join("nowhere"), &file).unwrap();
    assert_eq!(layout(&aside).unwrap(), Some(control));
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    assert_eq!(layout(&aside).unwrap(), Some(control));
}

/// A takeover from a marker that its run placed and did not sync syncs the directory before its
/// first move: where that sync fails, nothing moved. Break: no sync before the finish.
#[test]
fn a_takeover_syncs_the_marker_that_it_finishes_before_a_move() {
    use super::super::{finish_restore_over, pending};
    let (root, held) = stopped_restore(Event::PlacedMarker);
    let read = pending(root.path()).unwrap();
    assert!(read.is_some());
    let before = bytes_of(root.path());
    hooks::set(Some(Event::SyncedPlaced), None);
    let refused = finish_restore_over(root.path(), &held, read.as_ref(), "6f1c");
    hooks::set(None, None);
    assert!(refused.is_err());
    assert_eq!(bytes_of(root.path()), before);
}

/// A run again of a restore, and a start, from a marker that its run placed and did not sync, sync
/// the directory before their first move: where that sync fails, nothing moved. Break: no sync
/// before the steps of a finish.
#[test]
fn a_finish_syncs_the_marker_that_it_finishes_before_a_move() {
    let (root, held) = stopped_restore(Event::PlacedMarker);
    let before = bytes_of(root.path());
    hooks::set(Some(Event::SyncedPlaced), None);
    let refused = finish_restore(root.path(), &held, &first());
    hooks::set(None, None);
    assert!(refused.is_err());
    assert_eq!(bytes_of(root.path()), before);

    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::PlacedMarker));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    let before = bytes_of(root.path());
    hooks::set(Some(Event::SyncedPlaced), None);
    let refused = super::super::at_start(root.path(), &held);
    hooks::set(None, None);
    assert!(refused.is_err());
    assert_eq!(bytes_of(root.path()), before);
}
