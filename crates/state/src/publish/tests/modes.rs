//! The modes of the names that a publication moves aside: whatever mode the old file and its side
//! files had, each goes aside with the mode of a database, in a first publication and in the
//! recovery of one that a stop cut short.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::super::hooks::NARROWING_FAILED;
use super::{ACTS, MOVED, OLD, at_start, hooks, lock, names, publish, salvage_root, set};
use super::{Event, Kind, PublishError, untouched};
use sqlite_base::part::{MARKER, MARKER_NEW};

/// Give each of the old file and its side files the mode `0644`.
fn widened(root: &Path) {
    for name in OLD {
        std::fs::set_permissions(root.join(name), std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

/// The mode of the permissions of `path`.
fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A publication over an old file and side files of mode `0644`, stopped after each act and
/// resumed by a start, or run whole, leaves each name aside with mode `0600`. Where the stop came
/// before the marker, no publication began, and a second publication runs whole. Break: narrow in
/// the salvage alone, and not in the publication, and a name goes aside with mode `0644`.
#[test]
fn each_name_goes_aside_with_the_mode_of_a_database_after_any_stop() {
    for stop in std::iter::once(None).chain(ACTS.into_iter().map(Some)) {
        let root = salvage_root();
        widened(root.path());
        let held = lock(root.path());
        hooks::set(None, stop);
        let published = publish(root.path(), Kind::Salvage, &held);
        hooks::set(None, None);
        at_start(root.path(), &held).unwrap_or_else(|error| panic!("{stop:?}: {error}"));
        if published.is_err() && names(root.path()) == set(&OLD) {
            let before_the_marker = ACTS.iter().position(|act| Some(*act) == stop)
                < ACTS.iter().position(|act| *act == Event::PlacedMarker);
            assert!(
                before_the_marker,
                "{stop:?}: the old names stand after the marker"
            );
            super::state_file(root.path(), super::NEW_FILE, "new");
            publish(root.path(), Kind::Salvage, &held).unwrap();
        }
        for name in MOVED {
            assert_eq!(mode(&root.path().join(name)), 0o600, "{stop:?}: {name}");
        }
    }
}

/// A recovery narrows each name that it moves, whatever the first run left: a stop after the
/// marker, then a widening of the old names as a cut in the middle of the narrowing leaves them,
/// and the start moves each one aside with mode `0600`. Break: narrow in a first publication
/// alone, and the start moves a name of mode `0644` aside.
#[test]
fn a_recovery_narrows_what_a_cut_left_wide() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, Some(Event::SyncedPlaced));
    publish(root.path(), Kind::Salvage, &held).unwrap_err();
    widened(root.path());
    hooks::set(None, None);
    at_start(root.path(), &held).unwrap();
    for name in MOVED {
        assert_eq!(mode(&root.path().join(name)), 0o600, "{name}");
    }
}

/// A mode that cannot narrow, as a file of another owner, refuses the publication before its
/// marker: the old names stand as they were, and no marker or staging name stands, so the next
/// start finds nothing to finish. Break: narrow in the steps alone, after the marker, and the
/// marker stands after the failure.
#[test]
fn a_mode_that_cannot_narrow_refuses_before_the_marker() {
    let root = salvage_root();
    widened(root.path());
    let held = lock(root.path());
    hooks::set(None, None);
    hooks::fail_narrowing();
    let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::Disk { error, .. } if error.to_string() == NARROWING_FAILED),
        "{refused}"
    );
    assert!(!root.path().join(MARKER).exists());
    assert!(!root.path().join(MARKER_NEW).exists());
    assert_eq!(hooks::acts(), [Event::SyncedNew]);
    let mut left = names(root.path());
    assert!(left.remove(super::NEW_FILE), "{left:?}");
    assert_eq!(left, set(&OLD));
    std::fs::remove_file(root.path().join(super::NEW_FILE)).unwrap();
    untouched(root.path());
}
