//! The tree of the segment log at its place: on the disk in the state root, and in memory in
//! `telemetry-<id>/` of the runtime root, with the checks of a memory mount and the room that the
//! files of the tree take. The kind and the figures of the mount come from [`fake`], as in
//! `mount_tests.rs`, but for the case on `/dev/shm`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::io::Errno;

use super::{
    AfterMake, Asked, Budget, Figures, IdFrom, MOST_ENTRIES, Off, PlacedTree, TreeOff, fake,
};
use crate::durable::hooks::Recorder;
use crate::durable::{Step, Tree};
use crate::flow::testing::{PATIENCE, frames, free, own_queue, row, until};
use crate::flow::{Flow, Settings};
use crate::mount_tests::{ID, MIB, directory, memory, names, roots, tmpfs};
use crate::retention::{self, Policy};
use crate::{Privacy, Retention, Room, Storage, StoreId};

const EXT4: u64 = 0xef53;
const TMPFS: u64 = 0x0102_1994;
const RAMFS: u64 = 0x8584_58f6;

/// A mount of a million blocks with `free` octets free, of the kind `magic`.
fn mount(root: &Path, magic: Option<u64>, free: u64, after: AfterMake) -> fake::Given {
    fake::give(
        root,
        magic,
        Some(Figures {
            blocks: 1 << 20,
            free,
        }),
        after,
    )
}

fn settle(asked: &Asked) -> Result<PlacedTree, TreeOff> {
    super::settle_tree(asked)
}

/// Start the flow on the tree of `placed`, record `count` rows from the name number `from`, and
/// stop, which writes them. The part of the log is in a state file beside the tree: these tests
/// are of the tree, and the part in the state root is a test of the flow.
fn write_rows(placed: &PlacedTree, from: u64, count: u64) {
    let tree = Tree::make(&placed.parent, &placed.name, free()).unwrap();
    let budget = placed.budget;
    retention::bind(&tree, Policy::of(budget.log_bytes, budget.size_bound)).unwrap();
    crate::testing::state_file(&placed.parent);
    let flow = Flow::start(
        tree,
        crate::flow::PartAt::new(&placed.parent).on_queue(own_queue()),
        Settings {
            privacy: Privacy::STORE_ALL,
            size_bound: budget.size_bound,
            stats_days: 30,
            log_bytes: budget.log_bytes,
            retention_days: 30,
            rollups_bytes: budget.rollups_bytes,
        },
    )
    .unwrap();
    until("the start of the run", || !flow.health().starting);
    let feed = flow.feed();
    let at = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    for n in from..from + count {
        feed.record_stamped(row(at, n));
    }
    assert!(flow.stop(PATIENCE), "the flow did not stop");
}

/// The ids of the rows and the stores of the heads that the log of the tree at `tree` holds.
fn log_of(tree: &Path) -> (Vec<u64>, Vec<[u8; 16]>) {
    let mut ids = Vec::new();
    let mut stores = Vec::new();
    for (_, seen) in frames(tree) {
        for frame in seen {
            ids.extend(frame.ids);
            stores.extend(frame.head.map(|(store, _)| store));
        }
    }
    stores.dedup();
    (ids, stores)
}

/// Every file under `root`, by its path, with its bytes.
fn files_of(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut walk = vec![root.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            match path.is_dir() {
                true => walk.push(path),
                false => {
                    let bytes = std::fs::read(&path).unwrap();
                    files.insert(path, bytes);
                }
            }
        }
    }
    files
}

/// The octets that the blocks of the file at `path` take.
fn blocks_of(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().blocks() * 512
}

fn write(path: &Path, bytes: usize) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, vec![7_u8; bytes]).unwrap();
}

/// The octets that the room counts for the tree of `asked`, from the refusal of a mount with
/// nothing free.
fn held(asked: &Asked) -> u64 {
    match settle(asked) {
        Err(TreeOff::Off(Off::NoRoom { held, .. })) => held,
        other => panic!("{other:?}"),
    }
}

/// On a tmpfs with the room, the tree is `telemetry-<id>` in the runtime root, held, with the
/// budget of the room, and the flow writes its rows there. Nothing new is in the state root.
/// Break: answer the state root as the parent.
#[test]
fn a_tree_in_memory_settles_in_its_own_directory_and_the_flow_starts_there() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let placed = settle(&memory(&roots, 128, ID)).unwrap();
    assert_eq!(placed.parent, roots.runtime);
    assert_eq!(placed.name, ID.directory_name());
    assert!(placed.held.is_some());
    assert!(placed.made);
    write_rows(&placed, 0, 10);
    let (ids, stores) = log_of(&directory(&roots, ID));
    assert_eq!(ids.len(), 10, "{ids:?}");
    assert_eq!(stores.len(), 1);
    assert!(names(&roots.state).is_empty(), "the state root changed");
    let mode = std::fs::metadata(directory(&roots, ID))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
}

/// On `/dev/shm`, where it is a tmpfs, the kind is the real one: the tree settles there,
/// takes rows and reads them back. Elsewhere the test says that it skipped. The figures stay
/// fake, so the room of the machine does not decide. Break: skip the check of the kind.
#[test]
fn a_tree_in_memory_on_a_real_tmpfs_writes_and_reads() {
    let shm = Path::new("/dev/shm");
    let tmpfs_here =
        rustix::fs::statfs(shm).is_ok_and(|stat| stat.f_type as u64 & 0xffff_ffff == TMPFS);
    if !tmpfs_here {
        println!("skip: /dev/shm is not a tmpfs on this machine, so no real tmpfs was tried");
        return;
    }
    let state = tempfile::tempdir().unwrap();
    let runtime = tempfile::Builder::new().tempdir_in(shm).unwrap();
    std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let runtime_root = std::fs::canonicalize(runtime.path()).unwrap();
    let _fake = mount(&runtime_root, None, 256 * MIB, AfterMake::Nothing);
    let asked = Asked {
        storage: Storage::Memory,
        room: Room::new(128).unwrap(),
        id: IdFrom::Given(ID),
        retention: retention_of(30),
        state_root: std::fs::canonicalize(state.path()).unwrap(),
        runtime_root: runtime_root.clone(),
    };
    let placed = settle(&asked).unwrap();
    write_rows(&placed, 0, 7);
    let (ids, _) = log_of(&runtime_root.join(ID.directory_name()));
    assert_eq!(ids.len(), 7, "{ids:?}");
}

fn retention_of(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(days * 86_400),
    }
}

/// A reboot empties the tmpfs: the next start makes the directory again, and its log has a new
/// store, apart from the one before. Break: keep an old store id where no segment names one.
#[test]
fn a_reboot_that_empties_the_tmpfs_starts_a_new_log_with_a_new_store() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let asked = memory(&roots, 128, ID);
    write_rows(&settle(&asked).unwrap(), 0, 5);
    let (_, before) = log_of(&directory(&roots, ID));
    std::fs::remove_dir_all(directory(&roots, ID)).unwrap();

    let placed = settle(&asked).unwrap();
    assert!(placed.made, "a reboot leaves no directory");
    write_rows(&placed, 5, 5);
    let (ids, after) = log_of(&directory(&roots, ID));
    assert_eq!(ids.len(), 5, "{ids:?}");
    assert_eq!((before.len(), after.len()), (1, 1));
    assert_ne!(before, after, "the store of the log before the reboot");
}

/// A run on the disk, then in memory, then on the disk again: each log
/// is in its own tree. The memory run leaves every file of the disk tree as it was, and the second
/// run on the disk takes up its own log. Break: one tree for both.
#[test]
fn a_change_to_memory_and_back_keeps_each_log_apart() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let disk = Asked::disk(&roots.state, retention_of(30));
    let disk_tree = roots.state.join(super::TREE);

    write_rows(&settle(&disk).unwrap(), 0, 4);
    let kept = files_of(&disk_tree);
    write_rows(&settle(&memory(&roots, 128, ID)).unwrap(), 100, 6);
    assert_eq!(
        files_of(&disk_tree),
        kept,
        "the memory run changed the disk tree"
    );
    let (in_memory, memory_store) = log_of(&directory(&roots, ID));
    assert_eq!(in_memory.len(), 6);

    write_rows(&settle(&disk).unwrap(), 200, 3);
    let (on_disk, disk_store) = log_of(&disk_tree);
    assert_eq!(on_disk.len(), 7, "{on_disk:?}");
    assert_eq!(
        disk_store.len(),
        1,
        "the second disk run took up its own log"
    );
    assert_ne!(disk_store, memory_store);
}

/// A room under 128 MiB refuses first: before any call, so a runtime root that is not there
/// refuses the same way, and nothing is made. 128 MiB passes. Break: refuse at `<=`, or after the
/// first check.
#[test]
fn a_room_below_the_least_refuses_before_any_call_and_makes_nothing() {
    let roots = roots();
    let missing = Asked {
        runtime_root: roots.runtime.join("missing"),
        ..memory(&roots, 127, ID)
    };
    let refused = settle(&missing).unwrap_err();
    assert_eq!(
        refused,
        TreeOff::BelowLeast {
            room: Room::new(127).unwrap()
        }
    );
    assert_eq!(
        refused.to_string(),
        "a query log in memory needs telemetry_memory_mib of 128 MiB or more, and it has 127 MiB"
    );
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    for mib in [Room::LEAST, 64, 127] {
        assert!(
            matches!(
                settle(&memory(&roots, mib, ID)),
                Err(TreeOff::BelowLeast { .. })
            ),
            "{mib}"
        );
    }
    assert!(names(&roots.runtime).is_empty(), "a refusal made something");
    assert!(settle(&memory(&roots, 128, ID)).is_ok());
}

/// A retention of the counts that the rule of the store of before refused in memory, 600 days in
/// a room of 128 MiB, does not refuse a tree: the counts of the tree keep to their own half of the
/// room. Break: refuse the tree by the counts rule.
#[test]
fn the_counts_of_a_long_retention_do_not_refuse_a_tree() {
    let roots = roots();
    let asked = Asked {
        retention: retention_of(600),
        ..memory(&roots, 128, ID)
    };
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    assert!(settle(&asked).is_ok());
    restore(&roots);
}

/// Each check of the settle of a tree in memory refuses with the refusal that its case means, and
/// leaves the runtime root as it was where it refuses before the make. The store of before ran the
/// same checks, and the comparison with it went with that store. Break: remove any one check from
/// the settle of the tree.
#[test]
fn each_refusal_of_the_memory_settle_refuses_the_tree() {
    type Setup = fn(&crate::mount_tests::Roots) -> (Asked, Vec<fake::Given>);
    let cases: [(&str, Setup); 9] = [
        ("not memory", |roots| {
            (
                memory(roots, 128, ID),
                vec![mount(
                    &roots.runtime,
                    Some(EXT4),
                    256 * MIB,
                    AfterMake::Nothing,
                )],
            )
        }),
        ("ramfs", |roots| {
            (
                memory(roots, 128, ID),
                vec![mount(
                    &roots.runtime,
                    Some(RAMFS),
                    256 * MIB,
                    AfterMake::Nothing,
                )],
            )
        }),
        ("unbounded", |roots| {
            let given = fake::give(
                &roots.runtime,
                Some(TMPFS),
                Some(Figures {
                    blocks: 0,
                    free: 256 * MIB,
                }),
                AfterMake::Nothing,
            );
            (memory(roots, 128, ID), vec![given])
        }),
        ("short", |roots| {
            (
                memory(roots, 128, ID),
                vec![tmpfs(&roots.runtime, 128 * MIB - 1)],
            )
        }),
        ("one directory", |roots| {
            let asked = Asked {
                runtime_root: roots.state.clone(),
                ..memory(roots, 128, ID)
            };
            (asked, vec![tmpfs(roots.state.parent().unwrap(), 256 * MIB)])
        }),
        ("no id", |roots| {
            let asked = Asked {
                id: IdFrom::None,
                ..memory(roots, 128, ID)
            };
            (asked, vec![tmpfs(&roots.runtime, 256 * MIB)])
        }),
        ("open path", |roots| {
            std::fs::set_permissions(&roots.runtime, std::fs::Permissions::from_mode(0o777))
                .unwrap();
            (
                memory(roots, 128, ID),
                vec![tmpfs(&roots.runtime, 256 * MIB)],
            )
        }),
        ("directory", |roots| {
            let store = directory(roots, ID);
            std::fs::create_dir(&store).unwrap();
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o777)).unwrap();
            (
                memory(roots, 128, ID),
                vec![tmpfs(&roots.runtime, 256 * MIB)],
            )
        }),
        ("after the make", |roots| {
            (
                memory(roots, 128, ID),
                vec![mount(
                    &roots.runtime,
                    Some(TMPFS),
                    256 * MIB,
                    AfterMake::Fail,
                )],
            )
        }),
    ];
    for (case, setup) in cases {
        let roots = roots();
        let (asked, _fakes) = setup(&roots);
        let before = names(&roots.runtime);
        let refused = settle(&asked).unwrap_err();
        let after = names(&roots.runtime);
        restore(&roots);
        let TreeOff::Off(of_tree) = refused else {
            panic!("{case}: {refused:?}");
        };
        let meant = match case {
            "not memory" => matches!(of_tree, Off::NotMemory { .. }),
            "ramfs" => matches!(of_tree, Off::Ramfs { .. }),
            "unbounded" => matches!(of_tree, Off::Unbounded { .. }),
            "short" => matches!(of_tree, Off::NoRoom { .. }),
            "one directory" => matches!(of_tree, Off::OneDirectory { .. }),
            "no id" => matches!(of_tree, Off::NoStoreId),
            "open path" => matches!(of_tree, Off::OpenPath { .. }),
            "directory" | "after the make" => matches!(of_tree, Off::Directory { .. }),
            _ => false,
        };
        assert!(meant, "{case}: {of_tree:?}");
        if case != "after the make" {
            assert_eq!(
                after, before,
                "{case}: the refusal changed the runtime root"
            );
        }
    }
}

/// Put back the mode of the runtime root that a case opened, so that its directory can go.
fn restore(roots: &crate::mount_tests::Roots) {
    std::fs::set_permissions(&roots.runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The room credits the files of `log/YYYY/MM/DD/`, `set-aside/` and `rollups/`, and each regular
/// file of the store of before at the top: each of its eleven names, the main file and its three
/// side files, the copy of a rewrite and its three side files, a file that a rewrite held aside,
/// and a damaged file with its numbered sibling, each of a size of its own. The other files at the
/// top, the markers of a reset among them, a file at another depth of `log/` and a folder that the
/// tree does not have are not credited. A file with two names in one half counts once. A file with
/// a name outside the tree, and a link, refuse. Breaks: credit no file of `set-aside/`, or credit
/// each name; leave a side file of the store of before out, such as `telemetry.sqlite-shm`.
#[test]
fn the_room_credits_log_and_rollups_once_and_no_link() {
    let roots = roots();
    let tree = directory(&roots, ID);
    std::fs::create_dir(&tree).unwrap();
    std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
    let segment = tree.join("log/2026/12/08/001.seg");
    let month = tree.join("rollups/2026-12.rollup");
    write(&segment, 64 << 10);
    write(&month, 16 << 10);
    let aside = tree.join("set-aside/log-2026-12-07-001.seg.damaged-20261207T101500Z");
    write(&aside, 200 << 10);
    write(&tree.join("state.sqlite"), 100 << 10);
    // The files of the store of before at the top, each of its eleven names, written out. Each
    // takes room of the tmpfs, so each counts, and none refuses. Each has a size of its own, so a
    // count that leaves one out, or counts one twice, misses the sum. The two markers of a reset
    // take a few bytes, and count nothing.
    let old = [
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-shm",
        "telemetry.sqlite-journal",
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-wal",
        "telemetry.sqlite.rewrite-shm",
        "telemetry.sqlite.rewrite-journal",
        "telemetry.sqlite.rewrite-aside-1-2-3-x",
        "telemetry.sqlite.damaged-20261201T000000Z",
        "telemetry.sqlite.damaged-20261201T000000Z.1",
    ];
    for (at, name) in old.iter().enumerate() {
        write(&tree.join(name), (100 + 8 * at) << 10);
    }
    write(&tree.join("telemetry.reset"), 4 << 10);
    write(&tree.join("telemetry.reset.new"), 4 << 10);
    write(&tree.join("redaction.pending"), 4 << 10);
    write(&tree.join("log/2026/stray"), 50 << 10);
    write(&tree.join("other/file"), 30 << 10);
    let credited = blocks_of(&segment)
        + blocks_of(&month)
        + blocks_of(&aside)
        + old
            .iter()
            .map(|name| blocks_of(&tree.join(name)))
            .sum::<u64>();
    let _fake = tmpfs(&roots.runtime, 0);
    let asked = memory(&roots, 128, ID);
    assert_eq!(held(&asked), credited);

    std::fs::hard_link(&segment, tree.join("set-aside/a-second-name")).unwrap();
    assert_eq!(held(&asked), credited, "two names in one half count once");
    std::fs::remove_file(tree.join("set-aside/a-second-name")).unwrap();

    let outside = roots.state.join("lent");
    std::fs::hard_link(&month, &outside).unwrap();
    match settle(&asked) {
        Err(TreeOff::Off(Off::StoreFile { path, problem })) => {
            assert_eq!(path, month);
            assert!(
                problem.contains("has 2 names, and the tree holds 1"),
                "{problem}"
            );
        }
        other => panic!("{other:?}"),
    }
    std::fs::remove_file(&outside).unwrap();

    std::os::unix::fs::symlink(&month, tree.join("log/2026/12/08/002.seg")).unwrap();
    assert!(matches!(
        settle(&asked),
        Err(TreeOff::Off(Off::StoreFile { .. }))
    ));
}

/// A set aside across two folders is a link, a sync and an unlink. A cut after the link leaves
/// the segment with two names, one in `log/` and one in `set-aside/`: the tree still settles. The
/// segment counts once in the half of the log, and so does the other segment. Breaks: refuse a
/// file with more than one name, or credit each name.
#[test]
fn a_cut_between_the_link_and_the_unlink_of_a_set_aside_still_settles() {
    let roots = roots();
    let given = tmpfs(&roots.runtime, 256 * MIB);
    let asked = memory(&roots, 128, ID);
    let placed = settle(&asked).unwrap();
    let segment = directory(&roots, ID).join("log/2026/12/02/001.seg");
    write(&segment, 64 << 10);
    let other = directory(&roots, ID).join("log/2026/12/02/002.seg");
    write(&other, 32 << 10);
    let recorder = Recorder::attach(&roots.runtime);
    let tree = Tree::make(&placed.parent, &placed.name, free()).unwrap();
    let name = format!("{}/log/2026/12/02/001.seg", placed.name);
    recorder.fail(Step::Unlink, &name, Errno::IO);
    let out = tree.backups_out().unwrap().unwrap();
    let aside = "set-aside/log-2026-12-02-001.seg.damaged-20261202T101500Z";
    assert!(
        tree.set_aside(&out, "log/2026/12/02/001.seg", aside)
            .is_err()
    );
    drop(out);
    drop(tree);
    assert_eq!(std::fs::metadata(&segment).unwrap().nlink(), 2);
    settle(&asked).unwrap();

    drop(given);
    let _fake = tmpfs(&roots.runtime, 0);
    assert_eq!(held(&asked), blocks_of(&segment) + blocks_of(&other));
}

/// A month file with no valid frame takes a second name in `set-aside/` by a link, before its
/// repair writes it again: both halves then name the inode, and the credit of the free room counts
/// it once, as one inode gives back its blocks once. After the repair, the old inode has its name
/// in `set-aside/` alone, and the new month file counts on its own. Breaks: skip a name of
/// `set-aside/` whose inode the half of the rollups names, or credit each name.
#[test]
fn a_month_file_with_a_name_in_set_aside_counts_once_in_the_room() {
    let roots = roots();
    let (month, old) = month_with_aside(&roots);
    let tree = directory(&roots, ID);
    let _fake = tmpfs(&roots.runtime, 0);
    let asked = memory(&roots, 128, ID);
    assert_eq!(held(&asked), old, "between the link and the repair");
    // The repair writes the month file again by a rename over its name.
    let new = tree.join("rollups/2026-12.rollup.new");
    write(&new, 4 << 10);
    std::fs::rename(&new, &month).unwrap();
    assert_eq!(held(&asked), old + blocks_of(&month), "after the repair");
}

/// The tree of a store with one month file of `B` octets of blocks, named in `rollups/` and in
/// `set-aside/`: the path of the month file and `B`.
fn month_with_aside(roots: &crate::mount_tests::Roots) -> (PathBuf, u64) {
    let tree = directory(roots, ID);
    std::fs::create_dir(&tree).unwrap();
    std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
    let month = tree.join("rollups/2026-12.rollup");
    write(&month, 64 << 10);
    let aside = tree.join("set-aside/rollups-2026-12.rollup.damaged-20261207T101500Z");
    std::fs::create_dir_all(aside.parent().unwrap()).unwrap();
    std::fs::hard_link(&month, &aside).unwrap();
    let blocks = blocks_of(&month);
    assert!(blocks > 0);
    (month, blocks)
}

/// The room `R` of the store and a month file of `B` octets named in both halves: with `R - 2B`
/// free the start refuses, as the inode gives back `B` alone, and with `R - B` free it starts.
/// Break: credit each name.
#[test]
fn a_file_named_in_both_halves_gives_back_its_blocks_once_to_the_room() {
    let roots = roots();
    let (_, blocks) = month_with_aside(&roots);
    let asked = memory(&roots, 128, ID);
    let room = 128 * MIB;
    {
        let _fake = tmpfs(&roots.runtime, room - 2 * blocks);
        match settle(&asked) {
            Err(TreeOff::Off(Off::NoRoom { held, .. })) => assert_eq!(held, blocks),
            other => panic!("{other:?}"),
        }
    }
    let _fake = tmpfs(&roots.runtime, room - blocks);
    assert!(settle(&asked).is_ok());
}

/// A `set-aside/` that the walk of a memory start cannot read, a link to a folder and a folder
/// that no read opens: the start settles the tree, follows no link and credits no file there, and
/// the flow starts. The account charges the bound of the folder, the health says so, and the rows
/// land. Break: the walk refuses `set-aside/` as any entry that it cannot read.
#[test]
fn a_set_aside_that_the_walk_cannot_read_stops_no_start_in_memory() {
    let roots = roots();
    let tree = directory(&roots, ID);
    std::fs::create_dir(&tree).unwrap();
    std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o700)).unwrap();
    let elsewhere = roots.runtime.join("elsewhere");
    write(&elsewhere.join("f"), 1 << 20);
    std::os::unix::fs::symlink(&elsewhere, tree.join("set-aside")).unwrap();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let asked = memory(&roots, 128, ID);
    let placed = settle(&asked);
    assert!(placed.is_ok(), "a link at set-aside/: {placed:?}");
    let health = rows_and_health(&placed.unwrap());
    assert!(
        matches!(
            health.set_aside_room,
            Some(retention::AsideRoom::Unlisted { .. })
        ),
        "{health:?}"
    );
    assert_eq!(health.writes_stopped, None);
    assert_eq!(log_of(&tree).0.len(), 5);
    if rustix::process::geteuid().is_root() {
        return;
    }
    // A folder that no read opens.
    std::fs::remove_file(tree.join("set-aside")).unwrap();
    std::fs::create_dir(tree.join("set-aside")).unwrap();
    std::fs::set_permissions(
        tree.join("set-aside"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let placed = settle(&asked);
    std::fs::set_permissions(
        tree.join("set-aside"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    assert!(placed.is_ok(), "a folder that no read opens: {placed:?}");
}

/// Start the flow on the tree of `placed`, record 5 rows, and stop, which writes them: the health
/// of the run before the stop.
fn rows_and_health(placed: &PlacedTree) -> crate::flow::Health {
    let tree = Tree::make(&placed.parent, &placed.name, free()).unwrap();
    let budget = placed.budget;
    crate::testing::state_file(&placed.parent);
    let flow = Flow::start(
        tree,
        crate::flow::PartAt::new(&placed.parent).on_queue(own_queue()),
        Settings {
            privacy: Privacy::STORE_ALL,
            size_bound: budget.size_bound,
            stats_days: 30,
            log_bytes: budget.log_bytes,
            retention_days: 30,
            rollups_bytes: budget.rollups_bytes,
        },
    )
    .unwrap();
    until("the start of the run", || !flow.health().starting);
    let feed = flow.feed();
    let at = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    for n in 0..5 {
        feed.record_stamped(row(at, n));
    }
    let health = flow.health();
    assert!(flow.stop(PATIENCE), "the flow did not stop");
    health
}

/// The tree of the longest retention, 3,650 days of the log and of the stats with the most
/// segments, reads within the bound of the walk: its day, month and year folders, a month file and
/// its `.new` for each month, and files at the top and in `set-aside/`. One entry past the bound
/// refuses. Break: the bound of the segments alone.
#[test]
fn the_bound_of_the_walk_holds_the_tree_of_the_longest_retention() {
    use crate::retention::MAX_SEGMENTS;
    use crate::segment::Place;
    const DAY_MS: i64 = 86_400_000;
    let roots = roots();
    let given = tmpfs(&roots.runtime, 256 * MIB);
    let asked = memory(&roots, 128, ID);
    let placed = settle(&asked).unwrap();
    let tree = directory(&roots, ID);
    for folder in ["log", "rollups", "set-aside"] {
        std::fs::create_dir_all(tree.join(folder)).unwrap();
    }
    // 2016-01-01, in milliseconds.
    let first = 1_451_606_400_000;
    let days = 3_651_u32;
    let mut entries = 0_u64;
    let mut folders = std::collections::BTreeSet::new();
    let mut months = std::collections::BTreeSet::new();
    for segment in 0..u32::try_from(MAX_SEGMENTS).unwrap() {
        let day = segment % days;
        let place = Place::of_day(first + i64::from(day) * DAY_MS, segment / days + 1).unwrap();
        let folder = place.folder();
        if folders.insert(folder.clone()) {
            std::fs::create_dir_all(tree.join(&folder)).unwrap();
        }
        months.insert((place.year, place.month));
        std::fs::write(tree.join(place.path()), b"").unwrap();
        entries += 1;
    }
    for (year, month) in &months {
        for end in ["rollup", "rollup.new"] {
            std::fs::write(
                tree.join(format!("rollups/{year:04}-{month:02}.{end}")),
                b"",
            )
            .unwrap();
            entries += 1;
        }
    }
    for n in 0..8 {
        std::fs::write(tree.join(format!("top-{n}")), b"").unwrap();
        std::fs::write(tree.join(format!("set-aside/aside-{n}")), b"").unwrap();
        entries += 2;
    }
    let mut paths: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for folder in &folders {
        let mut at = folder.as_str();
        while let Some((parent, _)) = at.rsplit_once('/') {
            paths.insert(at.to_owned());
            at = parent;
        }
    }
    // The day, month and year folders, and `log/`, `rollups/` and `set-aside/`.
    entries += paths.len() as u64 + 3;
    assert!(entries < MOST_ENTRIES, "{entries} entries");
    settle(&asked).unwrap();
    let mut n = 0;
    while entries <= MOST_ENTRIES {
        std::fs::write(tree.join(format!("set-aside/past-{n}")), b"").unwrap();
        (entries, n) = (entries + 1, n + 1);
    }
    match settle(&asked) {
        Err(TreeOff::Off(Off::StoreFile { problem, .. })) => {
            assert!(problem.contains("entries"), "{problem}");
        }
        other => panic!("{other:?}"),
    }
    drop((placed, given));
}

/// At the least room the log takes half, 64 MiB, in segments of 8 MiB.
/// Its target keeps the reserve of five segments, 24 MiB, which holds two segments of rows. The
/// rollups take the other half. On the disk the log takes `retention_mib`. Break: the least room
/// at 96 MiB, or a reserve of four segments.
#[test]
fn the_least_room_holds_its_reserve() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let placed = settle(&memory(&roots, Room::LEAST_IN_MEMORY, ID)).unwrap();
    assert_eq!(
        placed.budget,
        Budget {
            log_bytes: 64 * MIB,
            size_bound: 8 * MIB,
            rollups_bytes: Some(64 * MIB),
        }
    );
    let policy = Policy::of(placed.budget.log_bytes, placed.budget.size_bound);
    assert_eq!(policy.target, 24 * MIB);
    assert!(policy.target >= 2 * placed.budget.size_bound);

    let disk = settle(&Asked::disk(&roots.state, retention_of(30))).unwrap();
    assert_eq!(
        (disk.parent, disk.name.as_str(), disk.budget),
        (
            roots.state.clone(),
            super::TREE,
            Budget {
                log_bytes: 512 * MIB,
                size_bound: 8 * MIB,
                rollups_bytes: None,
            }
        )
    );
    let other = crate::mount_tests::roots();
    let _large = tmpfs(&other.runtime, 8192 * MIB);
    let large = Asked {
        retention: Retention {
            max_bytes: 16 * MIB,
            ..retention_of(30)
        },
        ..memory(&other, 4096, StoreId::from_bytes([3; 16]))
    };
    let small = settle(&large).unwrap();
    assert_eq!(
        small.budget.log_bytes,
        16 * MIB,
        "the retention where it is less"
    );
    assert_eq!(small.budget.rollups_bytes, Some(2048 * MIB));
}

/// The tree that the make opens is the held directory. On the disk the make opens the folder of
/// the state root. In memory a settled place opens, and its root has the held device and inode.
/// Case 1: another process renames the directory aside after the check of the name and puts a new
/// one at its name, of mode 0755. The make opens it, then refuses, the tree drops, and neither directory gets a file. Case 2:
/// the directory swapped in has mode 0775, which the make does not trust, so the make itself fails, and the refusal still says
/// that the name moved. Case 3: the name is gone before the make. The make refuses, and no folder
/// is made at the name. Break: skip the compare of the opened root (case 1), answer a failed make
/// as unopenable (case 2), or skip the check of the name (case 3).
#[test]
fn the_tree_that_the_make_opens_is_the_held_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 256 * MIB);
    let disk = settle(&Asked::disk(&roots.state, retention_of(30))).unwrap();
    drop(disk.make(free()).unwrap());
    assert!(roots.state.join(super::TREE).is_dir());

    let placed = settle(&memory(&roots, 128, ID)).unwrap();
    let path = placed.parent.join(&placed.name);
    let tree = placed.make(free()).unwrap();
    let held = placed.held.as_ref().unwrap().identity();
    assert_eq!(tree.root_identity(), held);
    drop(tree);

    let aside = placed.parent.join("telemetry-aside");
    let swap = |mode: u32| {
        let (path, aside) = (path.clone(), aside.clone());
        move || {
            std::fs::rename(&path, &aside).unwrap();
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    let hook = super::hooks::before_make(&path, swap(0o755));
    let refused = placed.make(free()).map(drop);
    drop(hook);
    assert_eq!(
        refused,
        Err(TreeOff::Off(Off::Moved { path: path.clone() }))
    );
    assert!(names(&path).is_empty(), "the new directory changed");
    let swapped = std::fs::symlink_metadata(&path).unwrap();
    assert_ne!(
        (swapped.dev(), swapped.ino()),
        held,
        "the swap took no effect"
    );
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();

    // The directory swapped in fails the trust of the make: the name moved all the same.
    let hook = super::hooks::before_make(&path, swap(0o775));
    let refused = placed.make(free()).map(drop);
    drop(hook);
    assert_eq!(
        refused,
        Err(TreeOff::Off(Off::Moved { path: path.clone() }))
    );
    assert!(names(&path).is_empty(), "the new directory changed");
    std::fs::remove_dir(&path).unwrap();
    std::fs::rename(&aside, &path).unwrap();
    assert!(placed.make(free()).is_ok(), "the held directory is back");

    std::fs::remove_dir_all(&path).unwrap();
    let refused = placed.make(free()).map(drop);
    assert_eq!(
        refused,
        Err(TreeOff::Off(Off::Moved { path: path.clone() }))
    );
    assert!(
        std::fs::symlink_metadata(&path).is_err(),
        "the make made a folder at a name that no check saw"
    );
}
