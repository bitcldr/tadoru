//! The tests of the five forms: the ops of each, and its rule on every crash image that a cut of
//! the power can leave, new folders and new month files included.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use rustix::io::Errno;

use super::hooks::Recorder;
use super::image_tests::{contents, free, store};
use super::{DurableError, Room, Step, Tree, Untrusted};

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

#[test]
fn a_failed_sync_of_a_folder_stops_the_root_and_each_file_that_it_opened() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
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
    assert!(matches!(segment.size(), Err(DurableError::Stopped { .. })));
    let nothing = segment.write_at(0, b"");
    assert!(matches!(nothing, Err(DurableError::Stopped { .. })));
    // Another tree of the same root, in the same process.
    let anew = Tree::make(root.path(), "telemetry", free());
    assert!(matches!(anew, Err(DurableError::Stopped { .. })));
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}

#[test]
fn the_hold_of_a_backup_comes_from_the_tree_alone() {
    let busy: std::sync::Arc<dyn super::KeepBackupsOut> = std::sync::Arc::new(|| Ok(None));
    let other = tempfile::tempdir().unwrap();
    let held = Tree::make(other.path(), "telemetry", busy).unwrap();
    assert!(held.backups_out().unwrap().is_none());
    let free_one = Tree::make(other.path(), "telemetry", free()).unwrap();
    assert!(free_one.backups_out().unwrap().is_some());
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
    }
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
    let refused = tree.reopen("log/2026/12/02/001.seg");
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
    assert_eq!(recorder.lines(start), [] as [&str; 0]);
}
