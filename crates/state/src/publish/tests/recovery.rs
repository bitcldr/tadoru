//! The recovery of a publication at a start, and what a start does before it opens the file.

use super::super::RESTORE_FILE;
use super::{
    ACTS, AtStart, Event, FAILED, Finished, Kind, NEW_FILE, OLD, PublishError, Published, Restored,
    STOPPED, SYNCS, asked, at_start, fail_at, finish, hooks, lock, names, next_open_sets_the_log,
    open_old, pending, publish, salvage_root, salvaged, set, state_file, untouched, zones,
};
use sqlite_base::part::{FILE, MARKER, MARKER_NEW};

/// A recovery after step 5, where the rename was made and the marker stands, syncs the directory,
/// deletes the marker, and the next ordinary open sets write-ahead logging. Break: a recovery that
/// leaves the marker where no new file stands.
#[test]
fn a_recovery_after_step_5_ends_with_no_marker_and_the_file_in_place() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::Renamed));
    let stopped = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(asked(&stopped, STOPPED), "{stopped}");
    assert!(root.path().join(MARKER).exists());
    hooks::set(None, None);
    let found = at_start(root.path(), &held).unwrap();
    assert_eq!(
        found,
        AtStart {
            cleared: Vec::new(),
            finished: Some(Finished::MarkerDeleted),
        }
    );
    assert_eq!(
        hooks::acts(),
        [
            Event::SyncedRename,
            Event::DeletedMarker,
            Event::SyncedDelete,
            Event::SyncedCleared
        ]
    );
    salvaged(root.path());
    next_open_sets_the_log(root.path());
}

/// The start after a failed sync at each step ends as the table of the failed syncs says: it
/// deletes a staging leftover where the sync of step 1 or of the marker failed, and the old file
/// serves; it goes on from the marker where a sync from the rename of the marker to step 5 failed;
/// and it deletes the marker that a power cut brings back after step 6. Break: leave the staging
/// name of a marker, and it stays beside the old file.
#[test]
fn the_start_after_a_failed_sync_ends_as_the_table_of_the_failed_syncs_says() {
    for failed in SYNCS {
        let (root, held) = fail_at(failed);
        if failed == Event::SyncedDelete {
            // A power cut after the delete, before its sync, brings the marker back.
            std::fs::write(
                root.path().join(MARKER),
                br#"{"kind":"salvage","new":"state.sqlite.new","aside":"state.sqlite.damaged"}"#,
            )
            .unwrap();
        }
        hooks::set(None, None);
        let found = at_start(root.path(), &held).unwrap();
        match failed {
            Event::SyncedNew | Event::SyncedMarker => {
                untouched(root.path());
                assert_eq!(found.finished, None, "{failed:?}");
                assert!(!found.cleared.is_empty(), "{failed:?}");
                assert_eq!(zones(&root.path().join(FILE)), ["old"]);
            }
            Event::SyncedPlaced | Event::SyncedMoves => {
                salvaged(root.path());
                assert!(
                    matches!(found.finished, Some(Finished::Published(_))),
                    "{failed:?}"
                );
            }
            _ => {
                salvaged(root.path());
                assert_eq!(found.finished, Some(Finished::MarkerDeleted), "{failed:?}");
            }
        }
    }
}

/// A connection that this process holds to the old file refuses the moves of a recovery too,
/// which would leave it writing beside the new file. Once it closes, the start finishes the
/// publication. Break: check for an open connection in the publication alone, and the recovery
/// moves the file under it.
#[test]
fn an_open_connection_refuses_the_moves_of_a_recovery() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    let live = open_old(root.path());
    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(refused, PublishError::StillOpen { .. }),
        "{refused}"
    );
    assert!(root.path().join(MARKER).exists() && root.path().join(FILE).exists());
    drop(live);
    let found = at_start(root.path(), &held).unwrap();
    assert!(
        matches!(found.finished, Some(Finished::Published(_))),
        "{found:?}"
    );
    salvaged(root.path());
}

/// A stop after the moves of step 4 and before their sync, then a start: the start runs step 4
/// again, after a sync of the directory that makes its marker durable, finds nothing more to move,
/// and syncs the directory before its rename. Break: a
/// recovery that renames first, and the rename comes before any sync of the process.
#[test]
fn a_recovery_syncs_the_moves_before_its_rename() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::MovedFile));
    let stopped = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(asked(&stopped, STOPPED), "{stopped}");
    assert_eq!(hooks::acts(), ACTS[..9]);

    hooks::set(None, None);
    let found = at_start(root.path(), &held).unwrap();
    assert_eq!(
        hooks::acts(),
        [
            Event::SyncedPlaced,
            Event::SyncedMoves,
            Event::Renamed,
            Event::SyncedRename,
            Event::DeletedMarker,
            Event::SyncedDelete,
            Event::SyncedCleared
        ]
    );
    assert_eq!(
        found.finished,
        Some(Finished::Published(Published {
            aside: root.path().join("state.sqlite.damaged"),
            moved: Vec::new(),
        }))
    );
    salvaged(root.path());
}

/// A restore publishes its file under its own names: the marker records its archive and its
/// selection, which [`pending`] gives back, a start refuses it, and [`finish`] puts the file in
/// place with the old one at `state.sqlite.replaced`. Break: let a start finish the marker of a
/// restore.
#[test]
fn the_marker_of_a_restore_holds_its_archive_and_only_a_restore_finishes_it() {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), FILE, "old");
    state_file(root.path(), RESTORE_FILE, "new");
    let held = lock(root.path());
    let restored = Restored {
        fingerprint: String::from("6f1c"),
        selection: vec![
            format!("parts/{}", crate::state_file::LEDGER_ENTRY_NAME),
            String::from("generations/7"),
        ],
    };
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Restore(restored.clone()), &held).unwrap_err();
    let marker = pending(root.path()).unwrap().unwrap();
    assert_eq!(marker.kind(), &Kind::Restore(restored));
    assert_eq!(marker.aside(), "state.sqlite.replaced");

    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::RestorePending { fingerprint, .. } if fingerprint == "6f1c"),
        "{refused}"
    );
    assert!(root.path().join(RESTORE_FILE).exists());
    let finished = finish(root.path(), &marker, &held).unwrap();
    assert!(matches!(finished, Finished::Published(_)), "{finished:?}");
    assert_eq!(names(root.path()), set(&[FILE, "state.sqlite.replaced"]));
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);
}

/// A marker that does not read refuses the start, which changes nothing: text that is not JSON, a
/// new file of another kind, a name aside out of the names of its kind, a restore with no archive,
/// and a link. Break: take the name aside of the marker as it is, and a marker sends the old file
/// out of the state root.
#[test]
fn a_marker_that_does_not_read_refuses_and_changes_nothing() {
    let texts: [&[u8]; 5] = [
        b"not a marker",
        br#"{"kind":"made","new":"state.sqlite.restore","aside":"state.sqlite.damaged"}"#,
        br#"{"kind":"salvage","new":"state.sqlite.new","aside":"../state.sqlite.damaged"}"#,
        br#"{"kind":"salvage","new":"state.sqlite.new","aside":"state.sqlite.replaced"}"#,
        br#"{"kind":"restore","new":"state.sqlite.restore","aside":"state.sqlite.replaced"}"#,
    ];
    for text in texts {
        let root = salvage_root();
        let held = lock(root.path());
        std::fs::write(root.path().join(MARKER), text).unwrap();
        let before = names(root.path());
        let refused = at_start(root.path(), &held).unwrap_err();
        assert!(
            matches!(refused, PublishError::BadMarker { .. }),
            "{refused}"
        );
        assert_eq!(names(root.path()), before, "{refused}");
    }
    let root = salvage_root();
    let held = lock(root.path());
    std::os::unix::fs::symlink(root.path().join(NEW_FILE), root.path().join(MARKER)).unwrap();
    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(refused, PublishError::BadMarker { .. }),
        "{refused}"
    );
}

/// The marker with no new file and nothing under the name refuses, names the marker and the file
/// aside for a person, and changes nothing. Break: take it for a first start, and the old file is
/// lost from sight.
#[test]
fn a_marker_with_no_new_file_and_no_file_refuses_for_a_person() {
    let root = tempfile::tempdir().unwrap();
    let held = lock(root.path());
    state_file(root.path(), "state.sqlite.damaged", "old");
    std::fs::write(
        root.path().join(MARKER),
        br#"{"kind":"salvage","new":"state.sqlite.new","aside":"state.sqlite.damaged"}"#,
    )
    .unwrap();
    let before = names(root.path());
    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::Lost { marker, aside }
            if marker == &root.path().join(MARKER) && aside == &root.path().join("state.sqlite.damaged")),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);
}

/// With no marker, a start deletes the new file of a start and of a restore, with their side files:
/// no publication of either began. Break: delete the file and not its side files, and the journal
/// of a new file that a crash cut short waits for the next file of that name.
#[test]
fn a_start_deletes_a_new_file_that_no_marker_names_with_its_side_files() {
    let root = salvage_root();
    let held = lock(root.path());
    std::fs::write(root.path().join("state.sqlite.new-journal"), b"a journal").unwrap();
    std::fs::write(root.path().join(RESTORE_FILE), b"a build of a restore").unwrap();
    std::fs::write(root.path().join("state.sqlite.restore-wal"), b"its log").unwrap();
    let found = at_start(root.path(), &held).unwrap();
    assert_eq!(found.finished, None);
    let cleared: Vec<String> = found
        .cleared
        .iter()
        .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        cleared,
        [
            "state.sqlite.new-journal",
            "state.sqlite.new",
            "state.sqlite.restore-wal",
            "state.sqlite.restore"
        ]
    );
    assert_eq!(names(root.path()), set(&OLD));
}

/// A start after a failed sync of step 6, with no marker brought back, still syncs the directory
/// before it answers, and answers with the error where that sync fails again: no start answers
/// with the delete of the marker not synced. Break: sync only where the start deleted something,
/// and the second start answers with no sync.
#[test]
fn a_start_after_a_failed_last_sync_syncs_before_it_answers() {
    let (root, held) = fail_at(Event::SyncedDelete);
    hooks::set(Some(Event::SyncedCleared), None);
    let error = at_start(root.path(), &held).unwrap_err();
    assert!(asked(&error, FAILED), "{error}");
    assert_eq!(hooks::acts(), [Event::SyncedCleared]);
    hooks::set(None, None);
    let found = at_start(root.path(), &held).unwrap();
    assert_eq!(
        found,
        AtStart {
            cleared: Vec::new(),
            finished: None,
        }
    );
    assert_eq!(hooks::acts(), [Event::SyncedCleared]);
    salvaged(root.path());
}

/// The marker of a first start or a loss, with its new file and a state file under the name,
/// refuses its recovery: a file of that kind takes the name only where none stands, and nothing
/// moves. Break: let the recovery move the file aside, as it does for a salvage.
#[test]
fn the_recovery_of_a_made_marker_refuses_where_a_file_stands() {
    let root = tempfile::tempdir().unwrap();
    let held = lock(root.path());
    state_file(root.path(), FILE, "old");
    state_file(root.path(), NEW_FILE, "new");
    std::fs::write(
        root.path().join(MARKER),
        br#"{"kind":"made","new":"state.sqlite.new","aside":"state.sqlite.damaged"}"#,
    )
    .unwrap();
    let before = names(root.path());
    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::FileStands { path } if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);
}

/// After it finishes a publication, a start deletes the new file of the other kind, with its side
/// files, which no marker names. Break: delete the new files that no marker names only where no
/// marker stands, and the build of a restore that a stop left waits beside the file.
#[test]
fn a_start_deletes_the_new_file_that_the_marker_does_not_name() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    std::fs::write(root.path().join(RESTORE_FILE), b"a build of a restore").unwrap();
    std::fs::write(root.path().join("state.sqlite.restore-wal"), b"its log").unwrap();
    hooks::set(None, None);
    let found = at_start(root.path(), &held).unwrap();
    assert!(
        matches!(found.finished, Some(Finished::Published(_))),
        "{found:?}"
    );
    assert_eq!(
        found.cleared,
        [
            root.path().join("state.sqlite.restore-wal"),
            root.path().join(RESTORE_FILE)
        ]
    );
    salvaged(root.path());
}

/// A connection that this process holds to the new file refuses the recovery, which would leave it
/// writing into the file under the name. Break: look at the old file alone.
#[test]
fn an_open_connection_to_the_new_file_refuses_a_recovery() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    let live = super::open_new(root.path());
    let refused = at_start(root.path(), &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::StillOpen { path } if path == &root.path().join(NEW_FILE)),
        "{refused}"
    );
    drop(live);
    at_start(root.path(), &held).unwrap();
    salvaged(root.path());
}

/// A restore clears a marker that was never placed with `clear_staged`, which syncs the directory
/// and gives the path, and finds nothing the second time. Break: leave the staged marker.
#[test]
fn a_restore_clears_a_marker_that_was_never_placed() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedMarker));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(root.path().join(MARKER_NEW).exists());
    hooks::set(None, None);
    let cleared = super::super::clear_staged(root.path(), &held).unwrap();
    assert_eq!(cleared, Some(root.path().join(MARKER_NEW)));
    assert_eq!(hooks::acts(), [Event::Cleared, Event::SyncedCleared]);
    assert!(!root.path().join(MARKER_NEW).exists());
    assert_eq!(
        super::super::clear_staged(root.path(), &held).unwrap(),
        None
    );
}
