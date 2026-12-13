//! The tests of the five forms: the ops of each, and its rule on every crash image that a cut of
//! the power can leave, new folders and new month files included.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use rustix::io::Errno;

use super::hooks::Recorder;
use super::image_tests::{contents, free, out, store};
use super::images::Image;
use super::{DurableError, Removal, Room, SetAside, Step, Tree, Untrusted};

/// Each image from `start` on holds `path` as one of `allowed`, and the last cut holds `last`.
fn old_or_new(images: &[Image], path: &str, allowed: &[Option<&[u8]>], last: Option<&[u8]>) {
    let end = images.iter().map(|image| image.cut).max().unwrap();
    for image in images {
        let seen = image.file(path);
        assert!(allowed.contains(&seen), "{seen:?} in {}", image.describe());
        if image.cut == end {
            assert_eq!(seen, last, "{}", image.describe());
        }
    }
}

#[test]
fn a_small_file_is_old_or_new_whole_and_new_once_its_folder_is_synced() {
    let (_root, recorder, tree) = store();
    let path = "telemetry/redaction.pending";
    let start = recorder.mark();
    tree.replace(&out(&tree), "redaction.pending", b"old")
        .unwrap();
    old_or_new(
        &recorder.images(start),
        path,
        &[None, Some(b"old")],
        Some(b"old"),
    );
    let start = recorder.mark();
    tree.replace(&out(&tree), "redaction.pending", b"new job")
        .unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "create telemetry/redaction.pending.new",
            "write telemetry/redaction.pending.new 0+7",
            "fsync telemetry/redaction.pending.new",
            "rename telemetry/redaction.pending.new telemetry/redaction.pending",
            "fsync telemetry",
        ]
    );
    old_or_new(
        &recorder.images(start),
        path,
        &[Some(b"old"), Some(b"new job")],
        Some(b"new job"),
    );
}

#[test]
fn a_new_file_that_a_cut_left_is_cut_to_nothing_and_written_again() {
    let (root, recorder, tree) = store();
    tree.replace(&out(&tree), "redaction.pending", b"old")
        .unwrap();
    let mut left = tree.rewrite("redaction.pending").unwrap();
    left.write(b"a longer job that a cut left").unwrap();
    drop(left);
    let start = recorder.mark();
    tree.replace(&out(&tree), "redaction.pending", b"job")
        .unwrap();
    assert_eq!(
        recorder.lines(start)[..3],
        [
            "open telemetry/redaction.pending.new",
            "ftruncate telemetry/redaction.pending.new 0",
            "write telemetry/redaction.pending.new 0+3",
        ]
    );
    old_or_new(
        &recorder.images(start),
        "telemetry/redaction.pending",
        &[Some(b"old"), Some(b"job")],
        Some(b"job"),
    );
    assert!(!root.path().join("telemetry/redaction.pending.new").exists());
}

#[test]
fn a_segment_written_again_in_many_writes_is_old_or_new_whole() {
    let (_root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment
        .write_at(0, b"frame 0 with a name, frame 1")
        .unwrap();
    segment.sync_data().unwrap();
    drop(segment);
    let start = recorder.mark();
    let mut rewrite = tree.rewrite("log/2026/12/02/001.seg").unwrap();
    for frame in [&b"frame 0 cleared, "[..], b"frame 1, ", b"trailer"] {
        rewrite.write(frame).unwrap();
    }
    rewrite.finish(&out(&tree)).unwrap();
    let lines = recorder.lines(start);
    assert_eq!(
        lines,
        [
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "create telemetry/log/2026/12/02/001.seg.new",
            "write telemetry/log/2026/12/02/001.seg.new 0+17",
            "write telemetry/log/2026/12/02/001.seg.new 17+9",
            "write telemetry/log/2026/12/02/001.seg.new 26+7",
            "fsync telemetry/log/2026/12/02/001.seg.new",
            "rename telemetry/log/2026/12/02/001.seg.new telemetry/log/2026/12/02/001.seg",
            "fsync telemetry/log/2026/12/02",
        ]
    );
    old_or_new(
        &recorder.images(start),
        "telemetry/log/2026/12/02/001.seg",
        &[
            Some(b"frame 0 with a name, frame 1"),
            Some(b"frame 0 cleared, frame 1, trailer"),
        ],
        Some(b"frame 0 cleared, frame 1, trailer"),
    );
}

#[test]
fn each_synced_append_stays_in_every_image_after_its_sync() {
    let (_root, recorder, tree) = store();
    let path = "telemetry/log/2026/12/02/001.seg";
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    let made = recorder.mark();
    let frames: [&[u8]; 3] = [b"head frame", b"rows frame of a minute", b"counts frame"];
    let mut ends = Vec::new();
    let mut at = 0;
    for (n, frame) in frames.iter().enumerate() {
        segment.write_at(at, frame).unwrap();
        at += frame.len() as u64;
        if n < 2 {
            segment.sync_data().unwrap();
            ends.push((recorder.mark(), at));
        }
    }
    let whole = frames.concat();
    let mut seen = 0;
    for image in recorder.images(made) {
        let file = image
            .file(path)
            .unwrap_or_else(|| panic!("{}", image.describe()));
        let synced = ends
            .iter()
            .filter(|(cut, _)| image.cut >= *cut)
            .map(|(_, end)| usize::try_from(*end).unwrap())
            .max()
            .unwrap_or(0);
        assert!(file.len() >= synced, "{}", image.describe());
        assert_eq!(file[..synced], whole[..synced], "{}", image.describe());
        seen += 1;
    }
    assert!(seen > 50, "{seen}");
}

#[cfg(target_os = "linux")]
#[test]
fn room_from_fallocate_keeps_the_size_of_the_segment() {
    use std::os::unix::fs::MetadataExt;
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"head").unwrap();
    let start = recorder.mark();
    let room = segment.allocate(0, 8 << 20).unwrap();
    assert_eq!(
        recorder.lines(start),
        ["fallocate telemetry/log/2026/12/02/001.seg 0+8388608"]
    );
    assert_eq!(segment.size().unwrap(), 4);
    let meta = std::fs::metadata(root.path().join("telemetry/log/2026/12/02/001.seg")).unwrap();
    assert_eq!(meta.len(), 4);
    match room {
        Room::Given => assert!(meta.blocks() * 512 >= 8 << 20, "{}", meta.blocks()),
        Room::Unsupported => {}
    }
    recorder.fail(
        Step::Allocate,
        "telemetry/log/2026/12/02/001.seg",
        Errno::NOSPC,
    );
    assert!(matches!(
        segment.allocate(8 << 20, 8 << 20),
        Err(DurableError::Failed {
            step: Step::Allocate,
            ..
        })
    ));
    recorder.fail(
        Step::Allocate,
        "telemetry/log/2026/12/02/001.seg",
        Errno::OPNOTSUPP,
    );
    assert_eq!(
        segment.allocate(8 << 20, 8 << 20).unwrap(),
        Room::Unsupported
    );
}

#[test]
fn a_failed_sync_is_made_good_by_a_cut_a_write_again_and_a_sync() {
    let path = "telemetry/log/2026/12/02/001.seg";
    for writes_again in [true, false] {
        let (_root, recorder, tree) = store();
        let segment = tree.create("log/2026/12/02/001.seg").unwrap();
        segment.write_at(0, b"frame one").unwrap();
        segment.sync_data().unwrap();
        segment.write_at(9, b"frame two").unwrap();
        recorder.fail(Step::SyncData, path, Errno::IO);
        assert!(segment.sync_data().is_err());
        if writes_again {
            segment.cut(9).unwrap();
            segment.write_at(9, b"frame two").unwrap();
        }
        segment.sync_data().unwrap();
        let seen = contents(&recorder.images(recorder.mark()), path);
        match writes_again {
            true => assert_eq!(seen, BTreeSet::from([Some(b"frame oneframe two".to_vec())])),
            false => assert!(seen.contains(&Some(b"frame one".to_vec())), "{seen:?}"),
        }
    }
}

/// Each image from the cut after `synced` holds `path` with `bytes`.
fn kept_after(recorder: &Recorder, from: usize, synced: usize, path: &str, bytes: &[u8]) {
    for image in recorder.images(from) {
        if image.cut >= synced {
            assert_eq!(image.file(path), Some(bytes), "{}", image.describe());
        }
    }
}

#[test]
fn the_first_segment_of_a_year_makes_and_syncs_each_folder_before_its_first_append() {
    let (_root, recorder, tree) = store();
    tree.make_folders("log").unwrap();
    let start = recorder.mark();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"head").unwrap();
    segment.sync_data().unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "fsync telemetry",
            "mkdir telemetry/log/2026",
            "fsync telemetry/log",
            "mkdir telemetry/log/2026/12",
            "fsync telemetry/log/2026",
            "mkdir telemetry/log/2026/12/02",
            "fsync telemetry/log/2026/12",
            "create telemetry/log/2026/12/02/001.seg",
            "fsync telemetry/log/2026/12/02",
            "write telemetry/log/2026/12/02/001.seg 0+4",
            "fdatasync telemetry/log/2026/12/02/001.seg",
        ]
    );
    let path = "telemetry/log/2026/12/02/001.seg";
    kept_after(&recorder, start, recorder.mark(), path, b"head");
}

#[test]
fn a_second_day_of_a_month_skips_each_mkdir_that_stands_and_no_fsync() {
    let (_root, recorder, tree) = store();
    tree.create("log/2026/12/02/001.seg").unwrap();
    let start = recorder.mark();
    let segment = tree.create("log/2026/12/03/001.seg").unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "mkdir telemetry/log/2026/12/03",
            "fsync telemetry/log/2026/12",
            "create telemetry/log/2026/12/03/001.seg",
            "fsync telemetry/log/2026/12/03",
        ]
    );
    segment.write_at(0, b"head").unwrap();
    segment.sync_data().unwrap();
    let path = "telemetry/log/2026/12/03/001.seg";
    kept_after(&recorder, start, recorder.mark(), path, b"head");
}

#[test]
fn a_day_folder_that_a_cut_process_made_is_synced_before_the_first_append_counts() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let first = Tree::make(root.path(), "telemetry", free()).unwrap();
    first.create("log/2026/12/02/001.seg").unwrap();
    recorder.stop(Step::Sync, "telemetry/log/2026/12");
    assert!(first.create("log/2026/12/03/001.seg").is_err());
    drop(first);
    assert!(root.path().join("telemetry/log/2026/12/03").is_dir());
    let start = recorder.mark();
    recorder.restart();
    let next = Tree::make(root.path(), "telemetry", free()).unwrap();
    let segment = next.create("log/2026/12/03/001.seg").unwrap();
    segment.write_at(0, b"head").unwrap();
    segment.sync_data().unwrap();
    let path = "telemetry/log/2026/12/03/001.seg";
    kept_after(&recorder, start, recorder.mark(), path, b"head");
    let unsynced = recorder
        .images(start)
        .iter()
        .any(|image| image.cut == start && !image.is_folder("telemetry/log/2026/12/03"));
    assert!(unsynced);
}

#[test]
fn a_segment_that_stands_is_opened_after_the_sync_of_each_folder_above_it() {
    let (_root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"head").unwrap();
    segment.sync_data().unwrap();
    drop(segment);
    let start = recorder.mark();
    let segment = tree.reopen("log/2026/12/02/001.seg").unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "open telemetry/log/2026/12/02/001.seg",
            "fsync telemetry/log/2026/12/02",
        ]
    );
    assert_eq!(segment.size().unwrap(), 4);
    assert!(tree.reopen("log/2026/12/09/001.seg").is_err());
}

#[test]
fn a_new_month_file_makes_and_syncs_the_folder_of_the_rollups() {
    let (_root, recorder, tree) = store();
    let start = recorder.mark();
    let month = tree.create("rollups/2026-12.rollup").unwrap();
    month.write_at(0, b"seal of hour 0").unwrap();
    month.sync_data().unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "mkdir telemetry/rollups",
            "fsync telemetry",
            "create telemetry/rollups/2026-12.rollup",
            "fsync telemetry/rollups",
            "write telemetry/rollups/2026-12.rollup 0+14",
            "fdatasync telemetry/rollups/2026-12.rollup",
        ]
    );
    let path = "telemetry/rollups/2026-12.rollup";
    kept_after(&recorder, start, recorder.mark(), path, b"seal of hour 0");
    assert!(matches!(
        tree.create("rollups/2026-12.rollup"),
        Err(DurableError::Failed { step: Step::Create, source, .. })
            if source.kind() == std::io::ErrorKind::AlreadyExists
    ));
}

#[test]
fn the_root_is_made_where_it_is_missing_and_its_parent_is_synced_each_time() {
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    for (release, new) in [("6.1.0-13-arm64", true), ("5.16.20", false)] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        recorder.kernel(release);
        Tree::make(root.path(), "telemetry", free()).unwrap();
        let synced: &[&str] = match new && linux {
            true => &["syncfs telemetry", "fsync telemetry"],
            false => &["fsync telemetry"],
        };
        let made = [&["mkdir telemetry", "fsync ."][..], synced].concat();
        assert_eq!(recorder.lines(0), made, "{release}");
        let start = recorder.mark();
        Tree::make(root.path(), "telemetry", free()).unwrap();
        assert_eq!(recorder.lines(start), [&["fsync ."][..], synced].concat());
        for image in recorder.images(start) {
            assert!(image.is_folder("telemetry"), "{}", image.describe());
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn syncfs_is_taken_only_on_a_kernel_that_reports_each_error_through_it() {
    for (release, reports) in [
        (Some("5.17.0"), true),
        (Some("6.1.0-13-arm64"), true),
        (Some("10.0"), true),
        (Some("5.16.20"), false),
        (Some("5.10.273-289.1137.amzn2int.x86_64"), false),
        (Some("4.19.0"), false),
        (Some("not a release"), false),
        (Some("6"), false),
        (None, false),
    ] {
        assert_eq!(super::syncfs_reports(release), reports, "{release:?}");
    }
}

#[test]
fn with_no_syncfs_a_make_syncs_each_folder_of_the_store_before_the_folders_in_it() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    recorder.walk_folders();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.create("log/2026/12/02/001.seg").unwrap();
    tree.make_folders("rollups").unwrap();
    std::fs::create_dir(root.path().join("telemetry/log/not-a-year")).unwrap();
    let start = recorder.mark();
    Tree::make(root.path(), "telemetry", free()).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "fsync .",
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "fsync telemetry/log/2026/12/02",
            "fsync telemetry/rollups",
        ]
    );
}

#[test]
fn a_folder_that_is_no_folder_of_the_store_is_passed_over_and_a_path_through_it_refused() {
    use std::os::unix::fs::PermissionsExt;
    for walks in [false, true] {
        let (root, recorder, tree) = store();
        if walks {
            recorder.walk_folders();
        }
        tree.create("log/2026/12/02/001.seg").unwrap();
        let telemetry = root.path().join("telemetry");
        for (stray, mode) in [("log/old", 0o775), ("log/2026/x", 0o000)] {
            std::fs::create_dir(telemetry.join(stray)).unwrap();
            std::fs::set_permissions(telemetry.join(stray), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        let next = Tree::make(root.path(), "telemetry", free()).unwrap();
        next.create("log/2026/12/03/001.seg").unwrap();
        assert!(matches!(
            next.create("log/old/001.seg"),
            Err(DurableError::Untrusted {
                why: Untrusted::Open(0o775),
                ..
            })
        ));
        let at = telemetry.join("log/2026/x");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn a_listed_folder_whose_stat_fails_fails_the_make() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        // Root reads a folder with no right to search it.
        return;
    }
    let (root, recorder, tree) = store();
    recorder.walk_folders();
    tree.create("log/2026/12/02/001.seg").unwrap();
    let year = root.path().join("telemetry/log/2026");
    std::fs::set_permissions(&year, std::fs::Permissions::from_mode(0o400)).unwrap();
    let refused = Tree::make(root.path(), "telemetry", free());
    std::fs::set_permissions(&year, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(
            refused,
            Err(DurableError::Failed {
                step: Step::Stat,
                ..
            })
        ),
        "{refused:?}"
    );
}

/// A file and a folder that a prune removes between the list of their folder and their stat, as
/// a writer that runs meanwhile does, are passed over: the make syncs each folder that stands.
#[test]
fn a_file_and_a_folder_that_go_between_the_list_and_the_stat_are_passed_over() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    recorder.walk_folders();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.create("log/2026/12/02/001.seg").unwrap();
    tree.create("log/2026/12/03/001.seg").unwrap();
    tree.replace(&out(&tree), "redaction.pending", b"job")
        .unwrap();
    let telemetry = root.path().join("telemetry");
    let file = telemetry.join("redaction.pending");
    super::hooks::after_list(telemetry.clone(), move || {
        std::fs::remove_file(file).unwrap();
    });
    let folder = telemetry.join("log/2026/12/03");
    super::hooks::after_list(telemetry.join("log/2026/12"), move || {
        std::fs::remove_dir_all(folder).unwrap();
    });
    let start = recorder.mark();
    let made = Tree::make(root.path(), "telemetry", free());
    assert!(made.is_ok(), "{made:?}");
    assert!(!telemetry.join("redaction.pending").exists());
    assert!(!telemetry.join("log/2026/12/03").exists());
    assert_eq!(
        recorder.lines(start),
        [
            "fsync .",
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "fsync telemetry/log/2026/12/02",
        ]
    );
}

/// A folder that the walk found, and that goes before its turn, is passed over, as is a folder
/// whose parent goes: the walk syncs each folder that stands after them.
#[test]
fn a_folder_that_goes_before_its_turn_in_the_walk_is_passed_over() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    recorder.walk_folders();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    for file in [
        "log/2026/12/02/001.seg",
        "log/2026/12/03/001.seg",
        "log/2027/01/01/001.seg",
    ] {
        tree.create(file).unwrap();
    }
    let telemetry = root.path().join("telemetry");
    // The list of `02` comes after the stat of `03`, and before its turn: the folder above both
    // goes, with the file of `02` that the list holds.
    let month = telemetry.join("log/2026/12");
    super::hooks::after_list(month.join("02"), move || {
        std::fs::remove_dir_all(month).unwrap();
    });
    let start = recorder.mark();
    let made = Tree::make(root.path(), "telemetry", free());
    assert!(made.is_ok(), "{made:?}");
    assert!(!telemetry.join("log/2026/12").exists());
    assert_eq!(
        recorder.lines(start),
        [
            "fsync .",
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "fsync telemetry/log/2026/12/02",
            "fsync telemetry/log/2027",
            "fsync telemetry/log/2027/01",
            "fsync telemetry/log/2027/01/01",
        ]
    );
}

/// A folder that the walk found, and that itself goes before its turn while the folder above it
/// stands, is passed over: the walk syncs each folder that stands after it.
#[test]
fn a_folder_that_itself_goes_before_its_turn_is_passed_over() {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    recorder.walk_folders();
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    for file in [
        "log/2026/12/02/001.seg",
        "log/2026/12/03/001.seg",
        "log/2027/01/01/001.seg",
    ] {
        tree.create(file).unwrap();
    }
    let telemetry = root.path().join("telemetry");
    // The list of `02` comes after the stat of `03`, and before its turn.
    let sibling = telemetry.join("log/2026/12/03");
    super::hooks::after_list(telemetry.join("log/2026/12/02"), move || {
        std::fs::remove_dir_all(sibling).unwrap();
    });
    let start = recorder.mark();
    let made = Tree::make(root.path(), "telemetry", free());
    assert!(made.is_ok(), "{made:?}");
    assert!(telemetry.join("log/2026/12").exists());
    assert!(!telemetry.join("log/2026/12/03").exists());
    assert_eq!(
        recorder.lines(start),
        [
            "fsync .",
            "fsync telemetry",
            "fsync telemetry/log",
            "fsync telemetry/log/2026",
            "fsync telemetry/log/2026/12",
            "fsync telemetry/log/2026/12/02",
            "fsync telemetry/log/2027",
            "fsync telemetry/log/2027/01",
            "fsync telemetry/log/2027/01/01",
        ]
    );
}

/// A folder of the store whose stat in its parent passes but whose open at its turn fails with an
/// error other than a name that went fails the make: only a folder that is gone is passed over.
#[test]
fn a_folder_whose_open_at_its_turn_fails_fails_the_make() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        // Root opens a folder with no rights on it.
        return;
    }
    let (root, recorder, tree) = store();
    recorder.walk_folders();
    tree.create("log/2026/12/02/001.seg").unwrap();
    let day = root.path().join("telemetry/log/2026/12/02");
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o000)).unwrap();
    let refused = Tree::make(root.path(), "telemetry", free());
    std::fs::set_permissions(&day, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(
            &refused,
            Err(DurableError::Failed {
                step: Step::Open,
                path,
                source,
            }) if path == &day && source.raw_os_error() == Some(Errno::ACCESS.raw_os_error())
        ),
        "{refused:?}"
    );
}

#[test]
fn a_failed_syncfs_at_a_make_stops_the_root() {
    if !cfg!(any(target_os = "linux", target_os = "android")) {
        return;
    }
    for step in [Step::SyncAll, Step::Sync] {
        let root = tempfile::tempdir().unwrap();
        let recorder = Recorder::attach(root.path());
        recorder.kernel("6.1.0");
        Tree::make(root.path(), "telemetry", free()).unwrap();
        // The `syncfs`, or the `fsync` of the root after it.
        recorder.fail(step, "telemetry", Errno::IO);
        assert!(matches!(
            Tree::make(root.path(), "telemetry", free()),
            Err(DurableError::Failed { step: failed, .. }) if failed == step
        ));
        assert!(matches!(
            Tree::make(root.path(), "telemetry", free()),
            Err(DurableError::Stopped { .. })
        ));
    }
}

#[test]
fn a_stop_holds_the_descriptor_of_its_trees_and_so_the_inode_of_its_root() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let (root, recorder, tree) = store();
    let held = tree.shared.root.as_raw_fd();
    recorder.fail(Step::Sync, "telemetry", Errno::IO);
    assert!(tree.make_folders("log").is_err());
    let key = tree.shared.key;
    let entry = super::STOPPED
        .lock()
        .unwrap()
        .iter()
        .find(|(stopped, _)| *stopped == key)
        .map(|(_, root)| std::sync::Arc::clone(root))
        .unwrap();
    // The very descriptor of the tree, with no new one.
    assert_eq!(entry.as_raw_fd(), held);
    drop(tree);
    std::fs::remove_dir_all(root.path().join("telemetry")).unwrap();
    let stat = rustix::fs::fstat(&*entry).unwrap();
    assert_eq!((stat.st_ino, stat.st_nlink), (key.ino, 0));
    let fresh = Tree::make(root.path(), "telemetry", free()).unwrap();
    let ino = std::fs::metadata(root.path().join("telemetry"))
        .unwrap()
        .ino();
    assert_ne!(ino, key.ino);
    fresh.create("log/2026/12/02/001.seg").unwrap();
}

#[test]
fn a_stop_holds_for_its_root_and_never_for_a_new_folder_in_its_place() {
    let (root, recorder, tree) = store();
    recorder.fail(Step::Sync, "telemetry", Errno::IO);
    assert!(tree.make_folders("log").is_err());
    drop(tree);
    std::fs::rename(
        root.path().join("telemetry"),
        root.path().join("telemetry.old"),
    )
    .unwrap();
    // A new root in the place of the stopped one takes writes, with no restart.
    let fresh = Tree::make(root.path(), "telemetry", free()).unwrap();
    fresh.create("log/2026/12/02/001.seg").unwrap();
    assert!(matches!(
        Tree::make(root.path(), "telemetry.old", free()),
        Err(DurableError::Stopped { .. })
    ));
}

#[test]
fn a_removed_file_is_whole_or_gone_and_gone_once_its_folder_is_synced() {
    let (_root, recorder, tree) = store();
    tree.replace(&out(&tree), "redaction.pending", b"job")
        .unwrap();
    let start = recorder.mark();
    tree.remove(&out(&tree), "redaction.pending").unwrap();
    tree.remove(&out(&tree), "redaction.pending").unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/redaction.pending",
            "fsync telemetry",
            "fsync telemetry"
        ]
    );
    old_or_new(
        &recorder.images(start),
        "telemetry/redaction.pending",
        &[Some(b"job"), None],
        None,
    );
}

/// A sealed segment of a day, synced.
fn sealed(tree: &Tree) {
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"frames").unwrap();
    segment.sync_data().unwrap();
}

const ASIDE: &str = "set-aside/log-2026-12-02-001.seg.damaged-20261202T101500Z";

/// Each image holds the segment in one place at least, and the last cut holds it at `to` alone.
fn never_lost(images: &[Image], to: &str) {
    let end = images.iter().map(|image| image.cut).max().unwrap();
    let (from, to) = (
        "telemetry/log/2026/12/02/001.seg",
        format!("telemetry/{to}"),
    );
    for image in images {
        let places = [image.file(from), image.file(&to)];
        let whole = |place: &Option<&[u8]>| place.is_none_or(|bytes| bytes == b"frames");
        assert!(places.iter().all(whole), "{}", image.describe());
        assert!(places.iter().any(Option::is_some), "{}", image.describe());
        if image.cut == end {
            assert_eq!(places, [None, Some(&b"frames"[..])], "{}", image.describe());
        }
    }
}

#[test]
fn a_segment_set_aside_in_another_folder_is_linked_and_never_lost() {
    let (_root, recorder, tree) = store();
    sealed(&tree);
    let start = recorder.mark();
    let moved = tree
        .set_aside(&out(&tree), "log/2026/12/02/001.seg", ASIDE)
        .unwrap();
    assert_eq!(moved, SetAside::Moved);
    let to = format!("telemetry/{ASIDE}");
    assert_eq!(
        recorder.lines(start),
        [
            String::from("mkdir telemetry/set-aside"),
            String::from("fsync telemetry"),
            format!("link telemetry/log/2026/12/02/001.seg {to}"),
            String::from("fsync telemetry/set-aside"),
            String::from("unlink telemetry/log/2026/12/02/001.seg"),
            String::from("fsync telemetry/log/2026/12/02"),
        ]
    );
    never_lost(&recorder.images(start), ASIDE);
}

#[test]
fn a_set_aside_in_one_folder_renames_or_links_where_the_flag_is_refused() {
    let to = "log/2026/12/02/001.seg.damaged-20261202T101500Z";
    for no_flag in [false, true] {
        let (_root, recorder, tree) = store();
        sealed(&tree);
        let start = recorder.mark();
        let from = "telemetry/log/2026/12/02/001.seg";
        if no_flag {
            recorder.fail(Step::Rename, from, Errno::INVAL);
        }
        let moved = tree
            .set_aside(&out(&tree), "log/2026/12/02/001.seg", to)
            .unwrap();
        assert_eq!(moved, SetAside::Moved);
        let chain = [
            "telemetry",
            "telemetry/log",
            "telemetry/log/2026",
            "telemetry/log/2026/12",
        ];
        let mut lines: Vec<String> = chain
            .iter()
            .map(|folder| format!("fsync {folder}"))
            .collect();
        lines.extend(match no_flag {
            false => vec![
                format!("rename-noreplace {from} telemetry/{to}"),
                String::from("fsync telemetry/log/2026/12/02"),
            ],
            true => vec![
                format!("rename {from} failed"),
                format!("link {from} telemetry/{to}"),
                String::from("fsync telemetry/log/2026/12/02"),
                format!("unlink {from}"),
                String::from("fsync telemetry/log/2026/12/02"),
            ],
        });
        assert_eq!(recorder.lines(start), lines);
        never_lost(&recorder.images(start), to);
    }
}

#[test]
fn a_name_that_is_taken_changes_nothing() {
    let (root, recorder, tree) = store();
    sealed(&tree);
    tree.make_folders("set-aside").unwrap();
    let taken = tree.create(ASIDE).unwrap();
    taken.write_at(0, b"another").unwrap();
    let start = recorder.mark();
    let moved = tree
        .set_aside(&out(&tree), "log/2026/12/02/001.seg", ASIDE)
        .unwrap();
    assert_eq!(moved, SetAside::Taken);
    let read = |path: &str| std::fs::read(root.path().join("telemetry").join(path)).unwrap();
    assert_eq!(read("log/2026/12/02/001.seg"), b"frames");
    assert_eq!(read(ASIDE), b"another");
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}

#[test]
fn empty_folders_go_from_the_day_up_and_each_can_come_back_until_its_parent_is_synced() {
    let (_root, recorder, tree) = store();
    tree.create("log/2027/01/01/001.seg").unwrap();
    sealed(&tree);
    let start = recorder.mark();
    tree.remove(&out(&tree), "log/2026/12/02/001.seg").unwrap();
    let mut gone = Vec::new();
    for folder in ["log/2026/12/02", "log/2026/12", "log/2026"] {
        assert_eq!(
            tree.remove_folder(&out(&tree), folder).unwrap(),
            Removal::Removed
        );
        gone.push((recorder.mark(), format!("telemetry/{folder}")));
    }
    assert_eq!(
        recorder.lines(start),
        [
            "unlink telemetry/log/2026/12/02/001.seg",
            "fsync telemetry/log/2026/12/02",
            "rmdir telemetry/log/2026/12/02",
            "fsync telemetry/log/2026/12",
            "rmdir telemetry/log/2026/12",
            "fsync telemetry/log/2026",
            "rmdir telemetry/log/2026",
            "fsync telemetry/log",
        ]
    );
    let mut came_back = BTreeSet::new();
    for image in recorder.images(start) {
        for (synced, folder) in &gone {
            match image.cut >= *synced {
                true => assert!(!image.is_folder(folder), "{folder} in {}", image.describe()),
                // Between the `rmdir` and the sync of its parent.
                false => {
                    if image.is_folder(folder) && image.cut + 1 == *synced {
                        came_back.insert(folder.clone());
                    }
                }
            }
        }
        assert!(image.file("telemetry/log/2027/01/01/001.seg").is_some());
    }
    let all: BTreeSet<String> = gone.into_iter().map(|(_, folder)| folder).collect();
    assert_eq!(came_back, all);
}

#[test]
fn a_folder_that_holds_a_file_stays_with_its_file() {
    let (root, recorder, tree) = store();
    sealed(&tree);
    let start = recorder.mark();
    assert_eq!(
        tree.remove_folder(&out(&tree), "log/2026/12/02").unwrap(),
        Removal::NotEmpty
    );
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
    assert!(
        root.path()
            .join("telemetry/log/2026/12/02/001.seg")
            .is_file()
    );
    assert_eq!(
        tree.remove_folder(&out(&tree), "log/2026/12/09").unwrap(),
        Removal::Removed
    );
    assert_eq!(recorder.lines(start), ["fsync telemetry/log/2026/12"]);
}

#[test]
fn a_path_that_no_file_of_the_store_has_is_refused_with_its_words() {
    let (_root, recorder, tree) = store();
    let start = recorder.mark();
    for bad in [
        "",
        "/log",
        "log/",
        "log//2026",
        "log/./2026",
        "../state.sqlite",
        "log/a b",
        "lög",
    ] {
        let refused = tree.create(bad).unwrap_err();
        assert!(
            matches!(&refused, DurableError::BadPath { path } if path == bad),
            "{bad}"
        );
    }
    assert_eq!(
        tree.make_folders("..").unwrap_err().to_string(),
        "\"..\" is not a path of the query log"
    );
    assert!(matches!(
        Tree::make(tree.path(), "log/2026", free()),
        Err(DurableError::BadPath { .. })
    ));
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}

#[test]
fn a_syscall_that_fails_names_its_step_and_its_path() {
    let (root, recorder, tree) = store();
    recorder.fail(Step::Sync, "telemetry", Errno::IO);
    let refused = tree.make_folders("log").unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "fsync of {} failed: {}",
            root.path().join("telemetry").display(),
            std::io::Error::from(Errno::IO)
        )
    );
}

/// A walk of random steps of every form, with what each step that ended well promises, checked on
/// each image. The steps come from a fixed seed, so each run takes the same walks.
#[test]
fn random_walks_of_the_forms_keep_each_promise_on_every_image() {
    #[derive(Clone)]
    enum Promise {
        /// The file starts with these bytes.
        Starts(Vec<u8>),
        /// The file is one of these, or missing for `None`.
        OneOf(Vec<Option<Vec<u8>>>),
    }
    let files = [
        "log/2026/12/02/001.seg",
        "log/2026/12/03/001.seg",
        "rollups/2026-12.rollup",
    ];
    for seed in 1..=24u64 {
        let (_root, recorder, tree) = store();
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut next = |bound: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % bound
        };
        // Each promise holds from a cut on, until a later step on the same path starts.
        let mut promises: Vec<(usize, usize, String, Promise)> = Vec::new();
        let mut open: Vec<Option<(super::Appending, Vec<u8>, usize)>> = vec![None, None, None];
        let mut small: Option<Vec<u8>> = None;
        let end_of =
            |promises: &mut Vec<(usize, usize, String, Promise)>, path: &str, at: usize| {
                for promise in promises.iter_mut().filter(|promise| promise.2 == path) {
                    promise.1 = promise.1.min(at);
                }
            };
        for _ in 0..10 {
            let which = usize::try_from(next(3)).unwrap();
            let path = format!("telemetry/{}", files[which]);
            match next(4) {
                0 | 1 => {
                    let (file, bytes, _) = match open[which].take() {
                        Some(held) => held,
                        None => {
                            end_of(&mut promises, &path, recorder.mark());
                            let made = tree.create(files[which]).unwrap();
                            (made, Vec::new(), 0)
                        }
                    };
                    let mut bytes = bytes;
                    let frame: Vec<u8> = (0..1 + next(24)).map(|n| (seed + n) as u8).collect();
                    let at = bytes.len() as u64;
                    file.write_at(at, &frame).unwrap();
                    bytes.extend(&frame);
                    let synced = match next(3) {
                        0 => 0,
                        _ => {
                            file.sync_data().unwrap();
                            let mark = recorder.mark();
                            promises.push((
                                mark,
                                usize::MAX,
                                path.clone(),
                                Promise::Starts(bytes.clone()),
                            ));
                            mark
                        }
                    };
                    open[which] = Some((file, bytes, synced));
                }
                2 => {
                    let job: Vec<u8> = (0..next(30)).map(|n| (seed * 7 + n) as u8).collect();
                    let path = String::from("telemetry/redaction.pending");
                    let start = recorder.mark();
                    end_of(&mut promises, &path, start);
                    tree.replace(&out(&tree), "redaction.pending", &job)
                        .unwrap();
                    let before = small.replace(job.clone());
                    promises.push((
                        start,
                        recorder.mark(),
                        path.clone(),
                        Promise::OneOf(vec![before, Some(job.clone())]),
                    ));
                    promises.push((
                        recorder.mark(),
                        usize::MAX,
                        path,
                        Promise::OneOf(vec![Some(job)]),
                    ));
                }
                _ => {
                    if open[which].take().is_some() || tree.reopen(files[which]).is_ok() {
                        let start = recorder.mark();
                        end_of(&mut promises, &path, start);
                        tree.remove(&out(&tree), files[which]).unwrap();
                        promises.push((
                            recorder.mark(),
                            usize::MAX,
                            path,
                            Promise::OneOf(vec![None]),
                        ));
                    }
                }
            }
        }
        let mut checked = 0;
        recorder.each_image(0, &mut |image| {
            for (from, until, path, promise) in &promises {
                if image.cut < *from || image.cut >= *until {
                    continue;
                }
                let seen = image.file(path);
                let kept = match promise {
                    Promise::Starts(bytes) => seen.is_some_and(|file| file.starts_with(bytes)),
                    Promise::OneOf(allowed) => allowed.iter().any(|one| one.as_deref() == seen),
                };
                assert!(
                    kept,
                    "seed {seed}: {path} is {seen:?} in {}",
                    image.describe()
                );
                checked += 1;
            }
        });
        assert!(promises.is_empty() || checked > 0, "seed {seed}");
    }
}

#[test]
fn a_failed_sync_of_a_folder_stops_the_root_and_each_file_that_it_opened() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    tree.make_folders("set-aside").unwrap();
    tree.create(ASIDE).unwrap();
    recorder.fail(Step::Sync, "telemetry/log/2026/12", Errno::IO);
    assert!(matches!(
        tree.create("log/2026/12/03/001.seg"),
        Err(DurableError::Failed {
            step: Step::Sync,
            ..
        })
    ));
    let start = recorder.mark();
    let stopped = tree.create("log/2026/12/03/001.seg").unwrap_err();
    assert_eq!(
        stopped.to_string(),
        format!(
            "the query log writes nothing more under {} until a restart, because an fsync of a \
             folder failed",
            root.path().join("telemetry").display()
        )
    );
    assert!(matches!(
        segment.write_at(0, b"rows"),
        Err(DurableError::Stopped { .. })
    ));
    assert!(matches!(
        segment.sync_data(),
        Err(DurableError::Stopped { .. })
    ));
    assert!(matches!(
        tree.make_folders("rollups"),
        Err(DurableError::Stopped { .. })
    ));
    let refused = tree.replace(&out(&tree), "redaction.pending", b"job");
    assert!(matches!(refused, Err(DurableError::Stopped { .. })));
    assert!(matches!(segment.size(), Err(DurableError::Stopped { .. })));
    let nothing = segment.write_at(0, b"");
    assert!(matches!(nothing, Err(DurableError::Stopped { .. })));
    let taken = tree.set_aside(&out(&tree), "log/2026/12/02/001.seg", ASIDE);
    assert!(matches!(taken, Err(DurableError::Stopped { .. })));
    // Another tree of the same root, in the same process.
    let anew = Tree::make(root.path(), "telemetry", free());
    assert!(matches!(anew, Err(DurableError::Stopped { .. })));
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}

#[test]
fn the_hold_of_a_backup_comes_from_the_tree_alone() {
    let (_root, _recorder, tree) = store();
    let busy: std::sync::Arc<dyn super::KeepBackupsOut> = std::sync::Arc::new(|| Ok(None));
    let other = tempfile::tempdir().unwrap();
    let held = Tree::make(other.path(), "telemetry", busy).unwrap();
    assert!(held.backups_out().unwrap().is_none());
    let free_one = Tree::make(other.path(), "telemetry", free()).unwrap();
    let foreign = free_one.backups_out().unwrap().unwrap();
    assert!(matches!(
        tree.replace(&foreign, "redaction.pending", b"job"),
        Err(DurableError::OtherTree { .. })
    ));
    assert!(!tree.path().join("redaction.pending.new").exists());
    tree.replace(&out(&tree), "redaction.pending", b"job")
        .unwrap();
}

#[test]
fn a_folder_that_other_users_can_write_is_refused_before_any_op() {
    use std::os::unix::fs::PermissionsExt;
    let (root, recorder, tree) = store();
    tree.make_folders("log").unwrap();
    let log = root.path().join("telemetry/log");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o770)).unwrap();
    let start = recorder.mark();
    let refused = tree.create("log/2026/12/02/001.seg").unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "{} is not safe for the query log: its mode 770 lets other users write to it",
            log.display()
        )
    );
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
    assert!(!log.join("2026").exists());
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o700)).unwrap();
    tree.create("log/2026/12/02/001.seg").unwrap();
    // The root itself.
    let telemetry = root.path().join("telemetry");
    std::fs::set_permissions(&telemetry, std::fs::Permissions::from_mode(0o750 | 0o002)).unwrap();
    assert!(matches!(
        Tree::make(root.path(), "telemetry", free()),
        Err(DurableError::Untrusted {
            why: Untrusted::Open(0o752),
            ..
        })
    ));
}

#[test]
fn a_parent_of_the_root_that_other_users_can_write_is_refused_before_any_op() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
    let refused = Tree::make(root.path(), "telemetry", free()).unwrap_err();
    assert!(
        matches!(&refused, DurableError::Untrusted { path, why: Untrusted::Open(0o770) }
            if path == root.path()),
        "{refused:?}"
    );
    assert!(!root.path().join("telemetry").exists());
    assert_eq!(recorder.lines(0), [] as [&str; 0]);
    // The sticky bit keeps other users from swapping the root, as in /tmp.
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
    Tree::make(root.path(), "telemetry", free()).unwrap();
    std::fs::remove_dir(root.path().join("telemetry")).unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let other = rustix::fs::Uid::from_raw(65534);
    if rustix::fs::chown(root.path(), Some(other), None).is_ok() {
        assert!(matches!(
            Tree::make(root.path(), "telemetry", free()),
            Err(DurableError::Untrusted {
                why: Untrusted::Owner(65534),
                ..
            })
        ));
    }
}

#[test]
fn a_folder_of_another_user_is_refused_where_the_test_can_make_one() {
    let (root, _recorder, tree) = store();
    tree.make_folders("log").unwrap();
    let log = root.path().join("telemetry/log");
    let other = rustix::fs::Uid::from_raw(65534);
    if rustix::fs::chown(&log, Some(other), None).is_err() {
        // Only root can give a folder away, and the tests do not run as root.
        return;
    }
    assert!(matches!(
        tree.create("log/2026/12/02/001.seg"),
        Err(DurableError::Untrusted {
            why: Untrusted::Owner(65534),
            ..
        })
    ));
}

#[test]
fn a_symbolic_link_in_the_tree_is_never_followed_and_changes_nothing() {
    let (root, recorder, tree) = store();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("001.seg"), b"not ours").unwrap();
    tree.make_folders("log").unwrap();
    tree.make_folders("log/2027/01/01").unwrap();
    let telemetry = root.path().join("telemetry");
    std::os::unix::fs::symlink(outside.path(), telemetry.join("log/2026")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("001.seg"),
        telemetry.join("log/2027/01/01/001.seg"),
    )
    .unwrap();
    let start = recorder.mark();
    let (through, named) = ("log/2026/001.seg", "log/2027/01/01/001.seg");
    assert!(tree.create("log/2026/12/02/001.seg").is_err());
    for segment in [through, named] {
        assert!(tree.create(segment).is_err(), "{segment}");
        assert!(tree.reopen(segment).is_err(), "{segment}");
        assert!(tree.rewrite(segment).is_err(), "{segment}");
        assert!(tree.remove(&out(&tree), segment).is_err(), "{segment}");
        let aside = tree.set_aside(&out(&tree), segment, "set-aside/x");
        assert!(aside.is_err(), "{segment}");
        assert!(
            tree.remove_folder(&out(&tree), segment).is_err(),
            "{segment}"
        );
    }
    assert!(tree.remove_folder(&out(&tree), "log/2026/12").is_err());
    assert!(tree.remove_folder(&out(&tree), "log/2026").is_err());
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
    let left: Vec<_> = std::fs::read_dir(outside.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["001.seg"]);
    assert_eq!(
        std::fs::read(outside.path().join("001.seg")).unwrap(),
        b"not ours"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_name_that_is_not_a_regular_file_is_refused_and_never_waited_on() {
    let (root, recorder, tree) = store();
    tree.make_folders("log/2026/12/02").unwrap();
    let day = rustix::fs::open(
        root.path().join("telemetry/log/2026/12/02"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let fifo = rustix::fs::FileType::Fifo;
    rustix::fs::mknodat(
        &day,
        "001.seg",
        fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let start = recorder.mark();
    for refused in [
        tree.reopen("log/2026/12/02/001.seg").map(drop),
        tree.rewrite("log/2026/12/02/001.seg").map(drop),
        tree.remove(&out(&tree), "log/2026/12/02/001.seg"),
    ] {
        assert!(
            matches!(
                refused,
                Err(DurableError::Untrusted {
                    why: Untrusted::NotAFile,
                    ..
                })
            ),
            "{refused:?}"
        );
    }
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}
