//! The tests of the double: the crash images that it builds from the ops it saw, its faults, and
//! the hold of the disk. Each expected tree is written by hand.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;

use std::os::fd::AsFd;

use super::hooks::{Hooks, Recorder};
use super::images::{Entry, Image};
use super::{At, BackupsOut, DurableError, Hold, KeepBackupsOut, Op, Step, Tree};

/// A hold of `prune.lock` that no backup ever holds.
pub(super) fn free() -> Arc<dyn KeepBackupsOut> {
    Arc::new(|| Ok(Some(Box::new(()) as Hold)))
}

/// The hold of a step that moves or removes a file of `tree`.
pub(super) fn out(tree: &Tree) -> BackupsOut {
    tree.backups_out().unwrap().unwrap()
}

/// A state root with a recorder on it and the tree of the store in it.
pub(super) fn store() -> (tempfile::TempDir, Arc<Recorder>, Tree) {
    let root = tempfile::tempdir().unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    (root, recorder, tree)
}

/// Each content that `path` has in `images`: `None` where the file is missing.
pub(super) fn contents(images: &[Image], path: &str) -> BTreeSet<Option<Vec<u8>>> {
    images
        .iter()
        .map(|image| image.file(path).map(<[u8]>::to_vec))
        .collect()
}

fn read(root: &Path, path: &str) -> Vec<u8> {
    std::fs::read(root.join(path)).unwrap()
}

#[test]
fn with_every_op_synced_one_image_is_left_and_it_is_the_disk() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"frame one").unwrap();
    segment.sync_data().unwrap();
    tree.replace(&out(&tree), "redaction.pending", b"job")
        .unwrap();
    let month = tree.create("rollups/2026-12.rollup").unwrap();
    month.write_at(0, b"seal").unwrap();
    month.sync_data().unwrap();
    tree.set_aside(
        &out(&tree),
        "rollups/2026-12.rollup",
        "set-aside/rollups-2026-12.rollup.damaged",
    )
    .unwrap();
    let doomed = tree.create("log/2026/12/03/001.seg").unwrap();
    drop(doomed);
    tree.remove(&out(&tree), "log/2026/12/03/001.seg").unwrap();
    tree.remove_folder(&out(&tree), "log/2026/12/03").unwrap();
    let images = recorder.images(recorder.mark());
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].tree(), &recorder.on_disk());
    assert_eq!(images[0].tree(), &recorder.live());
    assert_eq!(
        images[0].file("telemetry/log/2026/12/02/001.seg"),
        Some(&b"frame one"[..])
    );
    assert_eq!(read(root.path(), "telemetry/redaction.pending"), b"job");
    assert!(images[0].file("telemetry/rollups/2026-12.rollup").is_none());
    assert!(!images[0].is_folder("telemetry/log/2026/12/03"));
    assert_eq!(images[0].names("telemetry/log/2026/12"), ["02"]);
}

#[test]
fn a_write_that_no_sync_covered_is_lost_kept_cut_short_or_only_grows_the_file() {
    let (_root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    file.sync_data().unwrap();
    file.write_at(0, b"abc").unwrap();
    let path = "telemetry/rollups/2026-12.rollup";
    let seen = contents(&recorder.images(recorder.mark()), path);
    let expected: BTreeSet<Option<Vec<u8>>> = [&b""[..], b"a", b"ab", b"abc", b"\0\0\0"]
        .into_iter()
        .map(|bytes| Some(bytes.to_vec()))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn a_write_of_up_to_a_page_leaves_every_prefix() {
    let (_root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    file.sync_data().unwrap();
    let bytes: Vec<u8> = (1..=200).collect();
    file.write_at(0, &bytes).unwrap();
    let path = "telemetry/rollups/2026-12.rollup";
    let prefixes: BTreeSet<usize> = contents(&recorder.images(recorder.mark()), path)
        .into_iter()
        .flatten()
        .filter(|seen| bytes.starts_with(seen))
        .map(|seen| seen.len())
        .collect();
    assert_eq!(prefixes, (0..=200).collect());
}

#[test]
fn a_long_write_loses_a_sector_in_its_middle_and_stops_at_a_sector_boundary() {
    let (_root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    file.sync_data().unwrap();
    let bytes = vec![7u8; 3 * 4096 + 10];
    file.write_at(0, &bytes).unwrap();
    let seen = contents(
        &recorder.images(recorder.mark()),
        "telemetry/rollups/2026-12.rollup",
    );
    let mut holed = bytes.clone();
    holed[4096..8192].fill(0);
    assert!(seen.contains(&Some(holed)));
    assert!(seen.contains(&Some(vec![7u8; 4096])));
    assert!(seen.contains(&Some(vec![7u8; 8192])));
    assert!(seen.contains(&Some(vec![0u8; bytes.len()])));
}

#[test]
fn two_short_writes_give_every_pair_of_their_prefixes() {
    let (_root, recorder, tree) = store();
    let one = tree.create("log/2026/12/02/001.seg").unwrap();
    let two = tree.create("log/2026/12/02/002.seg").unwrap();
    one.sync_data().unwrap();
    two.sync_data().unwrap();
    one.write_at(0, b"0123456789").unwrap();
    two.write_at(0, b"abcdefghij").unwrap();
    let pairs: BTreeSet<(Vec<u8>, Vec<u8>)> = recorder
        .images(recorder.mark())
        .iter()
        .map(|image| {
            let file = |path| image.file(path).unwrap().to_vec();
            (
                file("telemetry/log/2026/12/02/001.seg"),
                file("telemetry/log/2026/12/02/002.seg"),
            )
        })
        .collect();
    assert!(pairs.contains(&(b"01".to_vec(), b"abc".to_vec())));
    for first in 0..=10 {
        for second in 0..=10 {
            let pair = (
                b"0123456789"[..first].to_vec(),
                b"abcdefghij"[..second].to_vec(),
            );
            assert!(pairs.contains(&pair), "{first} and {second}");
        }
    }
}

#[test]
fn a_write_past_a_page_gives_its_boundaries_its_ends_its_half_and_samples() {
    let (_root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    file.sync_data().unwrap();
    let bytes: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8 + 1).collect();
    file.write_at(0, &bytes).unwrap();
    let prefixes: BTreeSet<usize> = contents(
        &recorder.images(recorder.mark()),
        "telemetry/rollups/2026-12.rollup",
    )
    .into_iter()
    .flatten()
    .filter(|seen| bytes.starts_with(seen))
    .map(|seen| seen.len())
    .collect();
    for length in [0, 1, 4096, 5000, 8192, 9999, 10_000] {
        assert!(prefixes.contains(&length), "{length}");
    }
    // The fixed lengths, and at most sixteen samples past them.
    assert!(prefixes.len() > 7, "{}", prefixes.len());
    assert!(prefixes.len() <= 7 + 16, "{}", prefixes.len());
}

#[test]
fn a_rename_can_stay_while_a_write_before_it_is_lost() {
    let (_root, recorder, tree) = store();
    tree.replace(&out(&tree), "redaction.pending", b"old")
        .unwrap();
    let mut rewrite = tree.rewrite("redaction.pending").unwrap();
    rewrite.write(b"new").unwrap();
    drop(rewrite);
    // The rename, with no sync of the new file before it: the order that form 1 forbids.
    let file = rustix::fs::open(
        tree.path(),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let start = recorder.mark();
    let folder = file.as_fd();
    let (old, new) = (
        At(folder, "redaction.pending.new"),
        At(folder, "redaction.pending"),
    );
    Hooks::of(tree.path())
        .run(Op::Rename(old, new, true))
        .unwrap();
    assert_eq!(
        recorder.lines(start),
        ["rename telemetry/redaction.pending.new telemetry/redaction.pending"]
    );
    let seen = contents(
        &recorder.images(recorder.mark()),
        "telemetry/redaction.pending",
    );
    assert!(seen.contains(&Some(Vec::new())), "{seen:?}");
}

#[test]
fn a_create_can_be_lost_while_a_later_synced_write_stays_and_its_folder_sync_keeps_it() {
    let (_root, recorder, tree) = store();
    tree.make_folders("log").unwrap();
    // The create, with no sync of its folder after it: the order that form 4 forbids.
    let folder = rustix::fs::open(
        tree.path().join("log"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let hooks = Hooks::of(tree.path());
    let made = hooks.run(Op::Create(At(folder.as_fd(), "x.seg"))).unwrap();
    let made = made.file().unwrap();
    hooks.run(Op::Write(made.as_fd(), 0, b"rows")).unwrap();
    hooks.run(Op::SyncData(made.as_fd())).unwrap();
    let path = "telemetry/log/x.seg";
    let seen = contents(&recorder.images(recorder.mark()), path);
    assert_eq!(seen, BTreeSet::from([None, Some(b"rows".to_vec())]));
    hooks.run(Op::Sync(folder.as_fd())).unwrap();
    let seen = contents(&recorder.images(recorder.mark()), path);
    assert_eq!(seen, BTreeSet::from([Some(b"rows".to_vec())]));
}

#[test]
fn a_failed_sync_leaves_each_page_in_doubt_after_a_later_sync_and_a_good_one_does_not() {
    let path = "telemetry/rollups/2026-12.rollup";
    let bytes = vec![9u8; 4 * 4096];
    for fails in [true, false] {
        let (_root, recorder, tree) = store();
        let file = tree.create("rollups/2026-12.rollup").unwrap();
        file.sync_data().unwrap();
        file.write_at(0, &bytes).unwrap();
        if fails {
            recorder.fail(Step::SyncData, path, Errno::IO);
            assert!(file.sync_data().is_err());
        }
        file.sync_data().unwrap();
        let seen = contents(&recorder.images(recorder.mark()), path);
        let mut alternate = bytes.clone();
        alternate[4096..8192].fill(0);
        alternate[3 * 4096..].fill(0);
        match fails {
            true => {
                assert!(seen.contains(&Some(alternate)), "{} images", seen.len());
                assert!(seen.contains(&Some(vec![0u8; bytes.len()])));
                assert!(seen.contains(&Some(Vec::new())));
            }
            false => assert_eq!(seen, BTreeSet::from([Some(bytes.clone())])),
        }
    }
}

/// The contents of a write of `pages` pages of 9 that no sync made good after a failed one, as
/// the pages that each keeps.
fn kept_pages(pages: usize) -> BTreeSet<Vec<bool>> {
    let path = "telemetry/rollups/2026-12.rollup";
    let (_root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    file.sync_data().unwrap();
    file.write_at(0, &vec![9u8; pages * 4096]).unwrap();
    recorder.fail(Step::SyncData, path, Errno::IO);
    assert!(file.sync_data().is_err());
    file.sync_data().unwrap();
    contents(&recorder.images(recorder.mark()), path)
        .into_iter()
        .flatten()
        .filter(|seen| seen.len() == pages * 4096)
        .map(|seen| seen.chunks(4096).map(|page| page[0] == 9).collect())
        .collect()
}

#[test]
fn a_write_in_doubt_of_up_to_eight_pages_keeps_every_set_of_its_pages() {
    let seen = kept_pages(6);
    assert_eq!(seen.len(), 64);
    assert!(seen.contains(&vec![true, true, false, false, true, true]));
}

#[test]
fn a_write_in_doubt_past_sixteen_pages_keeps_and_loses_each_page_alone() {
    let seen = kept_pages(17);
    assert!(seen.contains(&(0..17).map(|at| at == 8).collect::<Vec<_>>()));
    assert!(seen.contains(&(0..17).map(|at| at != 8).collect::<Vec<_>>()));
}

#[test]
fn a_rename_from_one_name_of_a_file_to_another_changes_nothing() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"frames").unwrap();
    segment.sync_data().unwrap();
    drop((tree, recorder, segment));
    let day = root.path().join("telemetry/log/2026/12/02");
    std::fs::hard_link(day.join("001.seg"), day.join("002.seg")).unwrap();
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY;
    let folder = rustix::fs::open(&day, flags, rustix::fs::Mode::empty()).unwrap();
    let (one, two) = (At(folder.as_fd(), "001.seg"), At(folder.as_fd(), "002.seg"));
    let hooks = Hooks::of(tree.path());
    hooks.run(Op::Rename(one, two, true)).unwrap();
    hooks.run(Op::Sync(folder.as_fd())).unwrap();
    let images = recorder.images(recorder.mark());
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].tree(), &recorder.on_disk());
    let (one, two) = (
        "telemetry/log/2026/12/02/001.seg",
        "telemetry/log/2026/12/02/002.seg",
    );
    assert_eq!(images[0].file(one), Some(&b"frames"[..]));
    assert!(images[0].same_file(one, two));
}

#[test]
fn a_rename_over_a_name_of_the_same_file_is_no_move_in_any_image() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"frames").unwrap();
    segment.sync_data().unwrap();
    let day = root.path().join("telemetry/log/2026/12/02");
    let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY;
    let folder = rustix::fs::open(&day, flags, rustix::fs::Mode::empty()).unwrap();
    let (one, two) = (At(folder.as_fd(), "001.seg"), At(folder.as_fd(), "002.seg"));
    let hooks = Hooks::of(tree.path());
    let start = recorder.mark();
    hooks.run(Op::Link(one, two)).unwrap();
    hooks.run(Op::Rename(one, two, true)).unwrap();
    assert_eq!(
        recorder.lines(start),
        [
            "link telemetry/log/2026/12/02/001.seg telemetry/log/2026/12/02/002.seg",
            "rename telemetry/log/2026/12/02/001.seg telemetry/log/2026/12/02/002.seg (one file)",
        ]
    );
    for image in recorder.images(start) {
        let kept = image.file("telemetry/log/2026/12/02/001.seg");
        assert_eq!(kept, Some(&b"frames"[..]), "{}", image.describe());
    }
}

#[test]
fn a_longer_write_in_doubt_keeps_each_page_alone_loses_each_alone_and_every_other() {
    let seen = kept_pages(10);
    for page in 0..10 {
        assert!(
            seen.contains(&(0..10).map(|at| at == page).collect::<Vec<_>>()),
            "{page}"
        );
        assert!(
            seen.contains(&(0..10).map(|at| at != page).collect::<Vec<_>>()),
            "{page}"
        );
    }
    assert!(seen.contains(&(0..10).map(|at| at % 2 == 0).collect::<Vec<_>>()));
    assert!(seen.contains(&(0..10).map(|at| at % 2 == 1).collect::<Vec<_>>()));
    // Not every set: the rest is the reduced cover of a long write.
    assert!(!seen.contains(&vec![
        true, true, false, false, true, true, false, false, true, true
    ]));
}

#[test]
fn a_rename_across_two_folders_with_no_sync_can_lose_both_names() {
    let (_root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"frames").unwrap();
    segment.sync_data().unwrap();
    tree.make_folders("set-aside").unwrap();
    let open = |path: &str| {
        let flags = rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY;
        rustix::fs::open(tree.path().join(path), flags, rustix::fs::Mode::empty()).unwrap()
    };
    let (day, aside) = (open("log/2026/12/02"), open("set-aside"));
    let (old, new) = (At(day.as_fd(), "001.seg"), At(aside.as_fd(), "001.seg"));
    Hooks::of(tree.path())
        .run(Op::Rename(old, new, false))
        .unwrap();
    let places: BTreeSet<(bool, bool)> = recorder
        .images(recorder.mark())
        .iter()
        .map(|image| {
            let has = |path| image.file(path).is_some();
            (
                has("telemetry/log/2026/12/02/001.seg"),
                has("telemetry/set-aside/001.seg"),
            )
        })
        .collect();
    assert_eq!(
        places,
        BTreeSet::from([(true, false), (false, true), (true, true), (false, false)])
    );
}

#[test]
fn each_name_of_one_file_stays_one_file_after_a_new_recorder_and_after_an_image() {
    let (root, recorder, tree) = store();
    let segment = tree.create("log/2026/12/02/001.seg").unwrap();
    segment.write_at(0, b"ab").unwrap();
    segment.sync_data().unwrap();
    drop(segment);
    // A second name, as a link of a set aside that a cut left.
    let day = tree.path().join("log/2026/12/02");
    std::fs::hard_link(day.join("001.seg"), day.join("001.seg.copy")).unwrap();
    drop((tree, recorder));
    let (one, two) = (
        "telemetry/log/2026/12/02/001.seg",
        "telemetry/log/2026/12/02/001.seg.copy",
    );
    // A new recorder reads the two names as one file.
    let recorder = Recorder::attach(root.path());
    let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
    tree.reopen("log/2026/12/02/001.seg.copy")
        .unwrap()
        .write_at(2, b"cd")
        .unwrap();
    let through_one = tree.reopen("log/2026/12/02/001.seg").unwrap();
    through_one.cut(3).unwrap();
    through_one.sync_data().unwrap();
    let images = recorder.images(recorder.mark());
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].tree(), &recorder.on_disk());
    assert_eq!(images[0].file(one), Some(&b"abc"[..]));
    assert_eq!(images[0].file(two), Some(&b"abc"[..]));
    assert!(images[0].same_file(one, two));
    // An image keeps them one file on the disk too.
    let copy = tempfile::tempdir().unwrap();
    images[0].write_to(copy.path()).unwrap();
    let inode = |path: &str| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(copy.path().join(path)).unwrap().ino()
    };
    assert_eq!(inode(one), inode(two));
    drop((tree, recorder));
    let recorder = Recorder::attach(copy.path());
    let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
    let through_two = tree.reopen("log/2026/12/02/001.seg.copy").unwrap();
    through_two.write_at(3, b"d").unwrap();
    through_two.sync_data().unwrap();
    assert_eq!(read(copy.path(), one), b"abcd");
    let images = recorder.images(recorder.mark());
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].file(one), Some(&b"abcd"[..]));
    assert_eq!(images[0].file(two), Some(&b"abcd"[..]));
}

#[test]
fn a_folder_in_doubt_after_a_failed_sync_is_on_the_disk_after_the_sync_of_a_restart() {
    let path = "telemetry/log/2026/12/02/001.seg";
    for fails in [true, false] {
        let (root, recorder, tree) = store();
        tree.make_folders("log/2026").unwrap();
        match fails {
            true => recorder.fail(Step::Sync, "telemetry/log/2026", Errno::IO),
            false => recorder.stop(Step::Sync, "telemetry/log/2026"),
        }
        assert!(tree.make_folders("log/2026/12").is_err());
        let lost = recorder
            .images(recorder.mark())
            .iter()
            .any(|image| !image.is_folder("telemetry/log/2026/12"));
        assert!(lost);
        // The process that saw the error takes no write under the root, also in a new tree.
        let again = tree.make_folders("log/2026/12");
        assert!(
            matches!(again, Err(DurableError::Stopped { .. })),
            "{again:?}"
        );
        let anew = Tree::make(root.path(), "telemetry", free());
        assert!(
            matches!(anew, Err(DurableError::Stopped { .. })),
            "{anew:?}"
        );
        drop(tree);
        // A restart syncs every folder again before it appends, so its rows stay.
        recorder.restart();
        let next = Tree::make(root.path(), "telemetry", free()).unwrap();
        for image in recorder.images(recorder.mark()) {
            assert!(
                image.is_folder("telemetry/log/2026/12"),
                "{}",
                image.describe()
            );
        }
        let segment = next.create("log/2026/12/02/001.seg").unwrap();
        segment.write_at(0, b"rows").unwrap();
        segment.sync_data().unwrap();
        for image in recorder.images(recorder.mark()) {
            assert_eq!(image.file(path), Some(&b"rows"[..]), "{}", image.describe());
        }
    }
}

#[test]
fn each_image_holds_the_commits_before_its_cut() {
    let (_root, recorder, tree) = store();
    let start = recorder.mark();
    recorder.commit("ids to 1048576");
    tree.make_folders("log").unwrap();
    recorder.commit("ids to 2097152");
    let commits: BTreeSet<(usize, Vec<String>)> = recorder
        .images(start)
        .iter()
        .map(|image| (image.cut - start, image.commits().to_vec()))
        .collect();
    let first = vec![String::from("ids to 1048576")];
    let both = vec![first[0].clone(), String::from("ids to 2097152")];
    assert_eq!(
        commits,
        BTreeSet::from([
            (0, Vec::new()),
            (1, first.clone()),
            (2, first.clone()),
            (3, first),
            (4, both),
        ])
    );
}

/// The images up to a cut are those of [`Recorder::each_image`] with no later cut, and those until a
/// visit gives `false` end with the image of that visit. Breaks: the last cut is left out; the visit
/// goes on past the cut of that image.
#[test]
fn a_visit_that_ends_early_gives_the_first_images() {
    let (_root, recorder, tree) = store();
    let start = recorder.mark();
    for name in ["log/a", "log/b", "log/c"] {
        tree.make_folders(name).unwrap();
    }
    let said = |image: &super::images::Image| image.describe().to_owned();
    let all = recorder.images(start);
    let to = start + 2;
    let mut early = Vec::new();
    recorder.each_image_to(start, to, &mut |image| early.push(said(image)));
    let upto: Vec<String> = all
        .iter()
        .filter(|image| image.cut <= to)
        .map(said)
        .collect();
    assert_eq!(early, upto);
    assert!(upto.len() > 2 && upto.len() < all.len(), "{upto:?}");
    for count in 1..=all.len() {
        let mut seen = Vec::new();
        recorder.each_image_while(start, usize::MAX, &mut |image| {
            seen.push(said(image));
            seen.len() < count
        });
        assert_eq!(seen, all[..count].iter().map(said).collect::<Vec<_>>());
    }
}

#[test]
fn an_image_makes_its_tree_on_the_disk() {
    let (_root, recorder, tree) = store();
    let file = tree.create("log/2026/12/02/001.seg").unwrap();
    file.write_at(0, b"rows").unwrap();
    file.sync_data().unwrap();
    let images = recorder.images(recorder.mark());
    let copy = tempfile::tempdir().unwrap();
    images[0].write_to(copy.path()).unwrap();
    assert_eq!(
        read(copy.path(), "telemetry/log/2026/12/02/001.seg"),
        b"rows"
    );
    assert!(copy.path().join("telemetry/log/2026/12").is_dir());
    assert!(matches!(
        images[0].tree().get("telemetry/log"),
        Some(Entry::Folder)
    ));
}

#[test]
fn a_held_disk_stops_each_write_until_it_is_let_go() {
    let (root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    assert!(!recorder.until_waiting(1, Duration::from_millis(50)));
    let still = recorder.hold();
    let writer = std::thread::spawn(move || file.write_at(0, b"seal").map(|()| file));
    assert!(recorder.until_waiting(1, Duration::from_secs(30)));
    assert!(!writer.is_finished());
    assert!(read(root.path(), "telemetry/rollups/2026-12.rollup").is_empty());
    drop(still);
    writer.join().unwrap().unwrap();
    assert_eq!(
        read(root.path(), "telemetry/rollups/2026-12.rollup"),
        b"seal"
    );
}

#[test]
fn a_short_write_writes_its_part_and_the_next_write_finds_no_room() {
    let (root, recorder, tree) = store();
    let file = tree.create("rollups/2026-12.rollup").unwrap();
    let start = recorder.mark();
    recorder.short("telemetry/rollups/2026-12.rollup", 3);
    let refused = file.write_at(0, b"seal of an hour").unwrap_err();
    assert!(
        matches!(&refused, super::DurableError::Failed { step: Step::Write, source, .. }
            if source.raw_os_error() == Some(Errno::NOSPC.raw_os_error())),
        "{refused:?}"
    );
    assert_eq!(
        read(root.path(), "telemetry/rollups/2026-12.rollup"),
        b"sea"
    );
    assert_eq!(
        recorder.lines(start),
        [
            "write telemetry/rollups/2026-12.rollup 0+3",
            "write telemetry/rollups/2026-12.rollup failed",
        ]
    );
}
