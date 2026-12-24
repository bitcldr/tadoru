//! The marker and the names of a publication: what reads, what refuses, and what changes nothing.

use std::path::Path;

use super::super::marker::{MAX_MARKER_BYTES, Marker, asides_with_no_file};
use super::super::{RESTORE_FILE, Restored, pending};
use super::{
    Event, Kind, NEW_FILE, PublishError, STOPPED, asked, hooks, lock, names, publish, salvage_root,
    untouched,
};
use sqlite_base::part::{MARKER, MARKER_NEW};

/// A second publication while a marker or its staging name stands refuses, and so does a new file
/// that is missing or has a side file: each changes nothing. Break: let a publication begin over a
/// marker that stands, and the second marker takes the place of the first.
#[test]
fn a_publication_refuses_over_a_pending_marker_and_a_new_file_that_is_not_ready() {
    for staged in [MARKER, MARKER_NEW] {
        let root = salvage_root();
        let held = lock(root.path());
        std::fs::write(root.path().join(staged), b"").unwrap();
        let before = names(root.path());
        let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
        assert!(
            matches!(&refused, PublishError::Pending { marker } if marker == &root.path().join(staged)),
            "{refused}"
        );
        assert_eq!(names(root.path()), before);
    }

    let root = salvage_root();
    let held = lock(root.path());
    std::fs::write(root.path().join("state.sqlite.new-journal"), b"a journal").unwrap();
    let before = names(root.path());
    let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(
        matches!(refused, PublishError::NotReady { .. }),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);

    std::fs::remove_file(root.path().join("state.sqlite.new-journal")).unwrap();
    std::fs::remove_file(root.path().join(NEW_FILE)).unwrap();
    let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(
        matches!(refused, PublishError::NotReady { .. }),
        "{refused}"
    );
    untouched(root.path());
}

/// The name aside is the first of its kind under which neither the name nor a side name stands, and
/// the marker holds it. Break: look at the name alone, and the moves of a side file meet a name
/// that stands.
#[test]
fn the_name_aside_is_the_first_that_is_free_with_its_side_names() {
    let root = salvage_root();
    let held = lock(root.path());
    std::fs::write(
        root.path().join("state.sqlite.damaged"),
        b"an older salvage",
    )
    .unwrap();
    std::fs::write(
        root.path().join("state.sqlite.damaged.2-wal"),
        b"an older log",
    )
    .unwrap();
    hooks::set(None, None);
    let published = publish(root.path(), Kind::Salvage, &held).unwrap();
    assert_eq!(published.aside, root.path().join("state.sqlite.damaged.3"));
    assert!(root.path().join("state.sqlite.damaged.3-wal").exists());
    assert_eq!(
        std::fs::read(root.path().join("state.sqlite.damaged")).unwrap(),
        b"an older salvage"
    );
}

/// A root with the new file of a restore and nothing under the name.
fn restore_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    super::state_file(root.path(), RESTORE_FILE, "new");
    root
}

/// Begin the publication of `restored` in `root`, and stop it once its marker is placed. Gives the
/// marker that a start reads back then, or the refusal of the publication, which changed nothing.
fn placed(root: &Path, restored: &Restored) -> Result<Marker, PublishError> {
    let held = lock(root);
    let before = names(root);
    hooks::set(None, Some(Event::PlacedMarker));
    match publish(root, Kind::Restore(restored.clone()), &held) {
        Err(error) if asked(&error, STOPPED) => {}
        Err(error) => {
            assert_eq!(names(root), before, "{error}");
            assert_eq!(hooks::acts(), [], "{error}");
            return Err(error);
        }
        Ok(published) => panic!("the stop did not hold: {published:?}"),
    }
    let marker = pending(root).unwrap().expect("the marker stands");
    std::fs::remove_file(root.join(MARKER)).unwrap();
    Ok(marker)
}

/// The marker of a restore with no fingerprint, and one whose text passes 1 MiB by one byte, are
/// never written: the publication refuses before its first act. The marker at 1 MiB exactly is
/// written and reads back. Break: leave out the check of the size, and the start refuses the
/// marker that the publication placed.
#[test]
fn a_marker_that_a_start_could_not_read_is_never_written() {
    let root = restore_root();
    let empty = Restored {
        fingerprint: String::new(),
        selection: Vec::new(),
    };
    let refused = placed(root.path(), &empty).unwrap_err();
    assert!(
        matches!(refused, PublishError::Unwritable { .. }),
        "{refused}"
    );

    let sized = |length: usize| Restored {
        fingerprint: String::from("6f1c"),
        selection: vec!["e".repeat(length)],
    };
    let base = Marker::new(None, root.path(), Kind::Restore(sized(0)))
        .unwrap()
        .octets(root.path())
        .unwrap()
        .len();
    let room = usize::try_from(MAX_MARKER_BYTES).unwrap() - base;
    let marker = placed(root.path(), &sized(room)).unwrap();
    assert_eq!(marker.kind(), &Kind::Restore(sized(room)));
    let refused = placed(root.path(), &sized(room + 1)).unwrap_err();
    assert!(
        matches!(&refused, PublishError::Unwritable { problem, .. } if problem.contains("1048577 bytes")),
        "{refused}"
    );
}

/// The name aside comes from the directory that is held open, also where another directory stands at
/// the path: a name that is free there and taken in the held one would make each finish refuse.
/// Break: look the names up by the path.
#[test]
fn the_name_aside_is_free_in_the_directory_that_is_held() {
    let (held, other) = (restore_root(), restore_root());
    std::fs::write(held.path().join("state.sqlite.replaced"), b"old").unwrap();
    std::fs::write(held.path().join("state.sqlite.replaced.2-wal"), b"old").unwrap();
    let directory = std::fs::File::open(held.path()).unwrap();
    let marker = Marker::new(
        Some(std::os::fd::AsFd::as_fd(&directory)),
        other.path(),
        Kind::Restore(Restored {
            fingerprint: String::from("6f1c"),
            selection: Vec::new(),
        }),
    )
    .unwrap();
    assert_eq!(marker.aside(), "state.sqlite.replaced.3");
}

/// Each state file that a restore moved aside is named where no state file stands, and only there.
/// A lower number can be the newer file, so none is chosen. Breaks: no look at the state file, and
/// the highest number alone.
#[test]
fn a_file_aside_is_named_where_no_state_file_stands() {
    let root = tempfile::tempdir().unwrap();
    let directory = std::fs::File::open(root.path()).unwrap();
    let named = || asides_with_no_file(std::os::fd::AsFd::as_fd(&directory), root.path()).unwrap();
    assert_eq!(named(), Vec::<std::path::PathBuf>::new());
    let mut aside = Vec::new();
    for name in ["state.sqlite.replaced", "state.sqlite.replaced.4"] {
        std::fs::write(root.path().join(name), b"old").unwrap();
        aside.push(root.path().join(name));
        assert_eq!(named(), aside);
    }
    std::fs::write(root.path().join("state.sqlite"), b"new").unwrap();
    assert_eq!(named(), Vec::<std::path::PathBuf>::new());
}

/// Every marker that the publication writes reads back after a stop, with its kind, its archive
/// and its selection, over a seeded draw of fingerprints and selections of texts that JSON escapes,
/// up to and past the limit of the size; every other one is refused before the first act.
#[test]
fn every_marker_that_is_written_reads_back_after_a_stop() {
    let root = restore_root();
    let mut seed: u64 = 0x0057_2a4d_9e11;
    let mut draw = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(bound).unwrap()).unwrap()
    };
    let pieces = [
        "a",
        "\"",
        "\\",
        "\n",
        "\u{0}",
        "é",
        "日",
        "\u{1f600}",
        "parts/state.sqlite",
        " ",
    ];
    let (mut written, mut refused) = (0, 0);
    for _ in 0..60 {
        let text = |count: usize, draw: &mut dyn FnMut(usize) -> usize| -> String {
            (0..count).map(|_| pieces[draw(pieces.len())]).collect()
        };
        let fingerprint = text(draw(4), &mut draw);
        let entries = draw(6);
        let long = match draw(3) {
            0 => 180_000,
            1 => 60_000,
            _ => 10,
        };
        let selection = (0..entries).map(|_| text(draw(long), &mut draw)).collect();
        let restored = Restored {
            fingerprint,
            selection,
        };
        match placed(root.path(), &restored) {
            Ok(marker) => {
                written += 1;
                assert_eq!(marker.kind(), &Kind::Restore(restored));
            }
            Err(PublishError::Unwritable { .. }) => refused += 1,
            Err(error) => panic!("{error}"),
        }
    }
    assert!(
        written > 0 && refused > 0,
        "{written} written, {refused} refused"
    );
}
