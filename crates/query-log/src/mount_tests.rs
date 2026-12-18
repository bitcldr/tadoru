//! The checks of a memory mount.
//! The roots are temporary directories, and the kind and the figures of the mount come from
//! [`fake`], found by the runtime root. Two tests need more than that, are `#[ignore]`, and say
//! what they need.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::mount::{self, AfterMake, Asked, Figures, IdFrom, Off, fake};
use super::{Retention, Room, Storage, StoreId};

pub(super) const MIB: u64 = 1024 * 1024;
const TMPFS: u64 = 0x0102_1994;
pub(super) const ID: StoreId = StoreId::from_bytes([7; 16]);
const OTHER: StoreId = StoreId::from_bytes([9; 16]);

/// A state root and a runtime root, two directories of one temporary directory.
pub(super) struct Roots {
    _dir: tempfile::TempDir,
    pub(super) state: PathBuf,
    pub(super) runtime: PathBuf,
}

pub(super) fn roots() -> Roots {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let runtime = dir.path().join("run");
    std::fs::create_dir(&state).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
    Roots {
        state: std::fs::canonicalize(state).unwrap(),
        runtime: std::fs::canonicalize(runtime).unwrap(),
        _dir: dir,
    }
}

/// 30 days of rows, 512 MiB, and `days` of counts.
fn retention(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * 86_400),
        max_bytes: 512 * MIB,
        stats_max_age: Duration::from_secs(days * 86_400),
    }
}

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

pub(super) fn memory(roots: &Roots, mib: u32, id: StoreId) -> Asked {
    Asked {
        storage: Storage::Memory,
        room: room(mib),
        id: IdFrom::Given(id),
        retention: retention(30),
        state_root: roots.state.clone(),
        runtime_root: roots.runtime.clone(),
    }
}

/// A tmpfs of a million blocks with `free` octets free.
pub(super) fn tmpfs(root: &Path, free: u64) -> fake::Given {
    fake::give(
        root,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free,
        }),
        AfterMake::Nothing,
    )
}

pub(super) fn directory(roots: &Roots, id: StoreId) -> PathBuf {
    roots.runtime.join(id.directory_name())
}

pub(super) fn names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The room of a tree in memory in these tests: the default, above the least that a tree takes.
const TREE_MIB: u32 = 256;

/// The free octets of a tmpfs that holds a tree of [`TREE_MIB`] with room to spare.
const TREE_FREE: u64 = 512 * MIB;

/// The checks of the place of a tree in memory, as a start runs them, with the reason of a
/// refusal.
fn settled(asked: &Asked) -> Result<mount::PlacedTree, Off> {
    match mount::settle_tree(asked) {
        Ok(placed) => Ok(placed),
        Err(mount::TreeOff::Off(off)) => Err(off),
        Err(mount::TreeOff::BelowLeast { room }) => {
            panic!("a room of {} MiB is below the least", room.mib())
        }
    }
}

/// Two state roots on one runtime root get two directories, and a start of one leaves the files
/// of the other as they were. Moved onto the tree from the store of before. Break: give the two
/// the same directory.
#[test]
fn two_state_roots_on_one_runtime_root_never_share_a_directory() {
    let roots = roots();
    let other_state = roots.runtime.parent().unwrap().join("other-state");
    std::fs::create_dir(&other_state).unwrap();
    let _fake = tmpfs(&roots.runtime, TREE_FREE);
    let first = settled(&memory(&roots, TREE_MIB, ID)).unwrap();
    let second = settled(&Asked {
        state_root: other_state,
        ..memory(&roots, TREE_MIB, OTHER)
    })
    .unwrap();
    assert_ne!(first.path(), second.path());
    std::fs::write(second.path().join("a-file"), b"the other store").unwrap();

    drop(first);
    let again = settled(&memory(&roots, TREE_MIB, ID)).unwrap();
    assert_eq!(again.path(), directory(&roots, ID));
    assert_eq!(
        std::fs::read(second.path().join("a-file")).unwrap(),
        b"the other store"
    );
    assert_eq!(names(&directory(&roots, OTHER)), ["a-file"]);
}

/// A directory on the path to the runtime root is trusted where root or this user owns it, and no
/// group or other may write it unless it is sticky. Break: take any owner, or any mode.
#[test]
fn a_path_to_the_runtime_root_that_another_user_can_change_is_refused() {
    assert_eq!(mount::untrusted(0, 0o755, 1000), None);
    assert_eq!(mount::untrusted(1000, 0o700, 1000), None);
    assert_eq!(mount::untrusted(0, 0o1777, 1000), None);
    assert!(mount::untrusted(1001, 0o755, 1000).is_some());
    assert!(mount::untrusted(0, 0o775, 1000).is_some());
    assert!(mount::untrusted(1000, 0o757, 1000).is_some());

    let roots = roots();
    let open = roots.runtime.parent().unwrap();
    std::fs::set_permissions(open, std::fs::Permissions::from_mode(0o770)).unwrap();
    let _fake = tmpfs(&roots.runtime, TREE_FREE);
    let settled = settled(&memory(&roots, TREE_MIB, ID));
    std::fs::set_permissions(open, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        settled.unwrap_err(),
        Off::OpenPath {
            path: open.to_path_buf(),
            problem: String::from("its mode 770 lets another user swap the directory of the store"),
        }
    );
    assert!(!directory(&roots, ID).exists());
}

/// A failure right after the make leaves the directory as it is: nothing proves that what has the
/// name is the directory that was made. Control: the same start without the failure keeps it too,
/// and settles. Break: remove the directory by its name at the hook `AfterMake::Fail`.
#[test]
fn a_failure_after_the_make_leaves_the_directory_as_it_is() {
    let roots = roots();
    let faked = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: TREE_FREE,
        }),
        AfterMake::Fail,
    );
    assert!(matches!(
        settled(&memory(&roots, TREE_MIB, ID)),
        Err(Off::Directory { .. })
    ));
    assert!(directory(&roots, ID).is_dir());
    drop(faked);

    let _fake = tmpfs(&roots.runtime, TREE_FREE);
    assert!(settled(&memory(&roots, TREE_MIB, ID)).is_ok());
    assert!(directory(&roots, ID).is_dir());
}

/// Another process moves the new directory aside right after the make, and puts in its place one
/// that others can write: the place is refused, and both directories stay as they are, the
/// replacement with its mode. Break: remove what has the name after a refusal at the hook
/// `AfterMake::Replace`.
#[test]
fn a_directory_replaced_after_the_make_is_refused_and_kept() {
    let roots = roots();
    let _fake = fake::give(
        &roots.runtime,
        Some(TMPFS),
        Some(Figures {
            blocks: 1 << 20,
            free: TREE_FREE,
        }),
        AfterMake::Replace,
    );
    assert!(matches!(
        settled(&memory(&roots, TREE_MIB, ID)),
        Err(Off::Directory { .. })
    ));
    let replacement = std::fs::symlink_metadata(directory(&roots, ID)).unwrap();
    assert!(replacement.is_dir());
    assert_eq!(replacement.permissions().mode() & 0o7777, 0o777);
    let made = roots.runtime.join(format!("{}.made", ID.directory_name()));
    assert!(made.is_dir());
}

/// On a real tmpfs, with no fake. It needs `TADORU_TEST_TMPFS` to name a writable directory on a
/// tmpfs with 512 MiB free, such as `/dev/shm`, and fails where it is not set.
#[test]
#[ignore = "needs TADORU_TEST_TMPFS, a writable directory on a tmpfs with 512 MiB free"]
fn a_store_settles_on_a_real_tmpfs() {
    let tmpfs = std::env::var_os("TADORU_TEST_TMPFS").expect("TADORU_TEST_TMPFS names a tmpfs");
    let runtime = tempfile::tempdir_in(tmpfs).unwrap();
    let state = tempfile::tempdir().unwrap();
    let asked = Asked {
        storage: Storage::Memory,
        room: room(TREE_MIB),
        id: IdFrom::Given(ID),
        retention: retention(30),
        state_root: state.path().to_path_buf(),
        runtime_root: runtime.path().to_path_buf(),
    };
    let placed = settled(&asked).unwrap();
    assert!(
        placed
            .path()
            .starts_with(runtime.path().canonicalize().unwrap())
    );
}

/// A bind mount of the state root over the directory of the store has the identity of the state
/// root, and is refused. It needs root, for `mount --bind`.
#[test]
#[ignore = "needs root, for mount --bind"]
fn a_bind_of_the_state_root_over_the_store_is_refused() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, TREE_FREE);
    let store = directory(&roots, ID);
    std::fs::create_dir(&store).unwrap();
    let bound = std::process::Command::new("mount")
        .arg("--bind")
        .arg(&roots.state)
        .arg(&store)
        .status()
        .unwrap();
    assert!(bound.success(), "mount --bind needs root");
    let settled = settled(&memory(&roots, TREE_MIB, ID));
    let _ = std::process::Command::new("umount").arg(&store).status();
    assert!(
        matches!(settled, Err(Off::OneDirectory { .. })),
        "{settled:?}"
    );
}
