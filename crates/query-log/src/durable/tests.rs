//! The tests of the five forms: the ops of each, and its rule on every crash image that a cut of
//! the power can leave, new folders and new month files included.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use rustix::io::Errno;

use super::hooks::Recorder;
use super::image_tests::{contents, free, store};
use super::{DurableError, Room, Step, Tree};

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
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    Tree::make(root.path(), "telemetry", free()).unwrap();
    assert_eq!(recorder.lines(0), ["mkdir telemetry", "fsync ."]);
    let start = recorder.mark();
    Tree::make(root.path(), "telemetry", free()).unwrap();
    assert_eq!(recorder.lines(start), ["fsync ."]);
    for image in recorder.images(start) {
        assert!(image.is_folder("telemetry"), "{}", image.describe());
    }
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
fn the_hold_of_a_backup_comes_from_the_tree_alone() {
    let busy: std::sync::Arc<dyn super::KeepBackupsOut> = std::sync::Arc::new(|| Ok(None));
    let other = tempfile::tempdir().unwrap();
    let held = Tree::make(other.path(), "telemetry", busy).unwrap();
    assert!(held.backups_out().unwrap().is_none());
    let free_one = Tree::make(other.path(), "telemetry", free()).unwrap();
    assert!(free_one.backups_out().unwrap().is_some());
}
