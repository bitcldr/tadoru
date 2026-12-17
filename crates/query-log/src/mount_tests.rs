//! The checks of a memory mount.
//! The roots are temporary directories, and the kind and the figures of the mount come from
//! [`fake`], found by the runtime root. Two tests need more than that, are `#[ignore]`, and say
//! what they need.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::mount::{self, AfterMake, Asked, Entry, Figures, IdFrom, Off, fake};
use super::{FILE, Retention, Room, Storage, StoreId};

pub(super) const MIB: u64 = 1024 * 1024;
const EXT4: u64 = 0xef53;
const TMPFS: u64 = 0x0102_1994;
const RAMFS: u64 = 0x8584_58f6;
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

/// A file of `bytes` octets written out, so its blocks are allocated.
fn written(path: &Path, bytes: u64) {
    std::fs::write(path, vec![1_u8; usize::try_from(bytes).unwrap()]).unwrap();
}

/// On a tmpfs with the room, the store is `telemetry.sqlite` in `RUNTIME/telemetry-<id>`, mode
/// 0700, with a directory held, and nothing new is in the state root. Break: answer the state root.
#[test]
fn a_store_in_memory_settles_in_its_own_directory_of_the_runtime_root() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    let placed = mount::settle(&memory(&roots, 64, ID)).unwrap();

    let expected = roots
        .runtime
        .join("telemetry-07070707070707070707070707070707");
    assert_eq!(placed.file.path(), expected.join(FILE));
    assert!(placed.file.held().is_some());
    assert_eq!(placed.room, Some(room(64)));
    let mode = std::fs::metadata(&expected).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700);
    assert!(names(&roots.state).is_empty(), "the state root changed");
    assert!(
        names(&expected).is_empty(),
        "a file was made in the directory"
    );
}

/// On the disk the store is the state root, with no check of a mount and no directory held, the
/// start that every build had before a store could live in memory, even where the runtime root
/// would refuse. Break: run the checks.
#[test]
fn a_store_on_the_disk_is_the_state_root_with_no_check() {
    let roots = roots();
    let _fake = fake::give(&roots.runtime, Some(RAMFS), None, AfterMake::Nothing);
    let placed = mount::settle(&Asked::disk(&roots.state, retention(1826))).unwrap();
    assert_eq!(placed.file.path(), roots.state.join(FILE));
    assert!(placed.file.held().is_none());
    assert_eq!(placed.room, None);
}

/// A disk and ramfs are refused, and nothing is made. A tmpfs passes. Break: take every magic.
#[test]
fn a_mount_that_is_not_a_tmpfs_is_refused_and_nothing_is_made() {
    for (magic, refused) in [
        (EXT4, Some("not memory")),
        (RAMFS, Some("ramfs")),
        (TMPFS, None),
    ] {
        let roots = roots();
        let _fake = fake::give(
            &roots.runtime,
            Some(magic),
            Some(Figures {
                blocks: 1 << 20,
                free: 64 * MIB,
            }),
            AfterMake::Nothing,
        );
        let settled = mount::settle(&memory(&roots, 64, ID));
        match refused {
            Some("not memory") => {
                assert_eq!(
                    settled.unwrap_err(),
                    Off::NotMemory {
                        path: roots.runtime.clone(),
                        magic: EXT4
                    }
                );
            }
            Some(_) => assert_eq!(
                settled.unwrap_err(),
                Off::Ramfs {
                    path: roots.runtime.clone()
                }
            ),
            None => assert!(settled.is_ok(), "{magic:#x}"),
        }
        assert_eq!(
            directory(&roots, ID).exists(),
            refused.is_none(),
            "{magic:#x}"
        );
    }
}

/// A tmpfs with no size limit is refused, whatever it has free, and makes nothing. The same mount
/// with a limit passes. Break: read the limit from the free octets.
#[test]
fn a_mount_with_no_size_limit_is_refused() {
    for blocks in [0, 1 << 20] {
        let roots = roots();
        let _fake = fake::give(
            &roots.runtime,
            Some(TMPFS),
            Some(Figures {
                blocks,
                free: 64 * MIB,
            }),
            AfterMake::Nothing,
        );
        let settled = mount::settle(&memory(&roots, 64, ID));
        match blocks {
            0 => {
                assert_eq!(
                    settled.unwrap_err(),
                    Off::Unbounded {
                        path: roots.runtime.clone()
                    }
                );
                assert!(!directory(&roots, ID).exists());
            }
            _ => assert!(settled.is_ok(), "{settled:?}"),
        }
    }
}

/// A tmpfs with no size limit is refused, even where the store that it holds would make the room.
/// A bounded mount with no block free, whose store makes the room, passes. Break: read the limit
/// from the free octets, or check it after the room.
#[test]
fn a_mount_with_no_limit_is_refused_and_a_full_one_counts_its_store() {
    for blocks in [0, 1 << 20] {
        let roots = roots();
        let store = directory(&roots, ID);
        std::fs::create_dir(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        written(&store.join(FILE), 17 * MIB);
        let _fake = fake::give(
            &roots.runtime,
            Some(TMPFS),
            Some(Figures { blocks, free: 0 }),
            AfterMake::Nothing,
        );
        let settled = mount::settle(&memory(&roots, 16, ID));
        match blocks {
            0 => assert_eq!(
                settled.unwrap_err(),
                Off::Unbounded {
                    path: roots.runtime.clone()
                }
            ),
            _ => assert!(settled.is_ok(), "{settled:?}"),
        }
    }
}

/// One octet short of the room is refused, with the figures, and makes nothing. The room itself
/// passes. Break: `>` for `>=`.
#[test]
fn a_mount_one_octet_short_of_the_room_is_refused() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB - 1);
    assert_eq!(
        mount::settle(&memory(&roots, 64, ID)).unwrap_err(),
        Off::NoRoom {
            path: roots.runtime.clone(),
            free: 64 * MIB - 1,
            held: 0,
            room: room(64),
        }
    );
    assert!(!directory(&roots, ID).exists());
    drop(_fake);

    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    assert!(mount::settle(&memory(&roots, 64, ID)).is_ok());
}

/// A restart on the same mount counts the store that the mount kept as room that the store has.
/// With the same free octets, another id has no store and is refused. Break:
/// leave the octets of the store out.
#[test]
fn a_restart_counts_the_store_that_the_mount_kept() {
    let roots = roots();
    let fake = tmpfs(&roots.runtime, 16 * MIB);
    let placed = mount::settle(&memory(&roots, 16, ID)).unwrap();
    written(placed.file.path(), 4 * MIB);
    written(&directory(&roots, ID).join("telemetry.sqlite-wal"), MIB);
    drop(placed);
    drop(fake);

    let _fake = tmpfs(&roots.runtime, 11 * MIB);
    assert!(mount::settle(&memory(&roots, 16, ID)).is_ok());
    assert!(matches!(
        mount::settle(&memory(&roots, 16, OTHER)),
        Err(Off::NoRoom { held: 0, .. })
    ));
    assert!(!directory(&roots, OTHER).exists());
}

/// The state root as the runtime root, a runtime root that is a link to the state root, and a
/// state root that is the directory of the store are all one directory. Two directories pass.
/// Break: compare the paths, or leave the state root out of the check of the store directory.
#[test]
fn a_store_that_would_be_in_the_state_root_is_refused() {
    let roots = roots();
    let _fake = tmpfs(roots.state.parent().unwrap(), 64 * MIB);
    let alias = roots.state.parent().unwrap().join("alias");
    std::os::unix::fs::symlink(&roots.state, &alias).unwrap();
    for runtime in [roots.state.clone(), alias] {
        let asked = Asked {
            runtime_root: runtime,
            ..memory(&roots, 64, ID)
        };
        assert!(
            matches!(mount::settle(&asked), Err(Off::OneDirectory { .. })),
            "{asked:?}"
        );
    }
    assert!(names(&roots.state).is_empty());

    let nested = directory(&roots, ID);
    std::fs::create_dir(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
    let asked = Asked {
        state_root: nested.clone(),
        ..memory(&roots, 64, ID)
    };
    assert_eq!(
        mount::settle(&asked).unwrap_err(),
        Off::OneDirectory { path: nested }
    );
    assert!(mount::settle(&memory(&roots, 64, OTHER)).is_ok());
}

/// The default of 1826 days of counts does not fit 64 MiB: `Unfit`, with the 204 days that fit,
/// and nothing made. On the disk the same values pass.
#[test]
fn counts_that_do_not_fit_the_room_turn_telemetry_off() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    let asked = Asked {
        retention: retention(1826),
        ..memory(&roots, 64, ID)
    };
    match mount::settle(&asked) {
        Err(Off::Unfit(unfit)) => {
            assert_eq!((unfit.days(), unfit.days_that_fit()), (1826, 204));
        }
        other => panic!("{other:?}"),
    }
    assert!(names(&roots.runtime).is_empty());
    let disk = Asked {
        storage: Storage::Disk,
        ..asked
    };
    assert!(mount::settle(&disk).is_ok());
}

/// Memory with no id is refused, and makes nothing.
#[test]
fn memory_with_no_id_is_refused() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    let asked = Asked {
        id: IdFrom::None,
        ..memory(&roots, 64, ID)
    };
    assert_eq!(mount::settle(&asked).unwrap_err(), Off::NoStoreId);
    assert!(names(&roots.runtime).is_empty());
}

/// A directory of the store that is a link, a file, or open to others is refused and left as it
/// is. Break: open it with links followed, or take any mode.
#[test]
fn a_directory_of_the_store_that_is_not_one_this_server_made_is_refused() {
    for case in ["link", "file", "mode"] {
        let roots = roots();
        let _fake = tmpfs(&roots.runtime, 64 * MIB);
        let store = directory(&roots, ID);
        match case {
            "link" => std::os::unix::fs::symlink(&roots.state, &store).unwrap(),
            "file" => std::fs::write(&store, b"a file").unwrap(),
            _ => {
                std::fs::create_dir(&store).unwrap();
                std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o777)).unwrap();
            }
        }
        assert!(
            matches!(
                mount::settle(&memory(&roots, 64, ID)),
                Err(Off::Directory { .. })
            ),
            "{case}"
        );
        let after = std::fs::symlink_metadata(&store).unwrap();
        match case {
            "link" => assert!(after.file_type().is_symlink()),
            "file" => assert!(after.is_file()),
            _ => assert_eq!(after.permissions().mode() & 0o7777, 0o777),
        }
    }
}

/// A file of the store with a second name, a link, or no regular file is refused rather than
/// counted or read as missing. Break: count each regular file.
#[test]
fn a_file_of_the_store_that_could_lend_room_is_refused() {
    for case in ["second name", "link", "directory"] {
        let roots = roots();
        let _fake = tmpfs(&roots.runtime, 64 * MIB);
        let store = directory(&roots, ID);
        std::fs::create_dir(&store).unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
        let wal = store.join("telemetry.sqlite-wal");
        match case {
            "second name" => {
                written(&store.join(FILE), MIB);
                std::fs::hard_link(store.join(FILE), &wal).unwrap();
            }
            "link" => {
                written(&roots.state.join("big"), MIB);
                std::os::unix::fs::symlink(roots.state.join("big"), &wal).unwrap();
            }
            _ => std::fs::create_dir(&wal).unwrap(),
        }
        assert!(
            matches!(
                mount::settle(&memory(&roots, 64, ID)),
                Err(Off::StoreFile { .. })
            ),
            "{case}"
        );
    }
}

/// The credit of a file: only a regular file of this user with one name, on the device of its
/// directory, in octets of 512 a block. Break: drop any one of the checks.
#[test]
fn a_file_is_credited_only_where_its_room_is_this_stores() {
    let ok = Entry {
        regular: true,
        link: false,
        device: 7,
        owner: 1000,
        links: 1,
        blocks: 8,
    };
    assert_eq!(mount::credit(&ok, 7, 1000), Ok(4096));
    for wrong in [
        Entry { device: 8, ..ok },
        Entry { owner: 0, ..ok },
        Entry { links: 2, ..ok },
        Entry {
            regular: false,
            link: true,
            ..ok
        },
        Entry {
            regular: false,
            ..ok
        },
        Entry {
            blocks: u64::MAX,
            ..ok
        },
    ] {
        assert!(mount::credit(&wrong, 7, 1000).is_err(), "{wrong:?}");
    }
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
