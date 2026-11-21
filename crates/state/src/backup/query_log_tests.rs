//! The plan of the query log of a restore (task 18c of `11-console-parity/04-logs-and-stats.md`,
//! decisions 717, 720 and 722, ADR-368): into the state root alone, and each refusal before the
//! mark.

use std::os::unix::fs::MetadataExt as _;

use super::tests::{a_server, placed};
use super::*;
use crate::telemetry::place_file::{self, Cleanup, Recorded};
use crate::telemetry::{OldCopy, Place, Root, Storage, StoreId};

const ID: StoreId = StoreId::from_bytes([0x42; 16]);

fn identity(path: &Path) -> (u64, u64) {
    let metadata = std::fs::metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

/// A state root of [`a_server`] with a query log, an archive that carries it, the staged archive,
/// and a runtime root beside the state root.
fn an_archive_with_a_query_log() -> (tempfile::TempDir, What, Staged, PathBuf) {
    let (dir, mut what) = a_server();
    drop(crate::TelemetryStore::open(&what.state_root, Default::default()).unwrap());
    what.telemetry = true;
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    // The query log of the archive is in it, so the one here can go.
    for side in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(
            what.state_root
                .join(format!("{}{side}", crate::telemetry::FILE)),
        );
    }
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let runtime = dir.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    (dir, what, staged, runtime)
}

/// `telemetry.place` naming the store in memory at `runtime/telemetry-<ID>`, made, with the
/// identity of that directory.
fn in_memory(state_root: &Path, runtime: &Path) -> Recorded {
    let directory = runtime.join(ID.directory_name());
    std::fs::create_dir_all(&directory).unwrap();
    let recorded = Recorded {
        place: Place::new(Root::Runtime, ID),
        identity: identity(&directory),
        boot: None,
        runtime_root: None,
        state_root: Some(identity(state_root)),
        cleanup: None,
    };
    place_file::write(state_root, &recorded).unwrap();
    recorded
}

fn plan(
    staged: &mut Staged,
    state_root: &Path,
    runtime: &Path,
    storage: Storage,
) -> Result<QueryLogPlan, StoreError> {
    plan_query_log(
        staged,
        &PinnedRoot::open(state_root).unwrap(),
        runtime,
        storage,
    )
}

/// The plan into the state root: with no `telemetry.place`, a new id for the state root; with one
/// that names the state root, no write; with one that names the runtime root over a state root with
/// no file of the query log, the state root with the same id, and the store in memory as the pending
/// record with the identity and the boot that the file held. Each record written by hand. Break:
/// record no pending record at a move.
#[test]
fn the_plan_into_the_state_root_names_the_place_to_write() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let QueryLogPlan::StateRoot {
        place: Some(first), ..
    } = plan(&mut staged, root, &runtime, Storage::Disk).unwrap()
    else {
        panic!("a missing file gives a place to write");
    };
    assert_eq!(first.place.root(), Root::State);
    assert_eq!(first.identity, identity(root));
    assert_eq!(first.cleanup, None);

    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::State, ID),
            identity: identity(root),
            boot: None,
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
    )
    .unwrap();
    assert_eq!(
        plan(&mut staged, root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot {
            place: None,
            old_copy: None,
            unkept: None,
        }
    );

    let memory = in_memory(root, &runtime);
    let QueryLogPlan::StateRoot {
        place: Some(moved), ..
    } = plan(&mut staged, root, &runtime, Storage::Disk).unwrap()
    else {
        panic!("a move gives a place to write");
    };
    assert_eq!(moved.place, Place::new(Root::State, ID));
    assert_eq!(moved.identity, identity(root));
    assert_eq!(
        moved.cleanup,
        Some(Cleanup {
            place: memory.place,
            identity: memory.identity,
            runtime_root: None,
            boot: None
        })
    );
}

/// The plan leaves the log out for a configuration that keeps it in memory, and for a
/// `telemetry.place` that does not read, and gives `NotCarried` for an archive with no log. Break:
/// take the disk whatever the configuration asks.
#[test]
fn the_plan_leaves_the_log_out_for_memory_and_for_a_damaged_file() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let QueryLogPlan::LeftOut(why) = plan(&mut staged, root, &runtime, Storage::Memory).unwrap()
    else {
        panic!("memory leaves the log out");
    };
    assert_eq!(
        why,
        "the restored configuration keeps the query log in memory, so the restore leaves the query log here as it is"
    );
    std::fs::write(root.join(place_file::PLACE_FILE), b"damaged\n").unwrap();
    let QueryLogPlan::LeftOut(why) = plan(&mut staged, root, &runtime, Storage::Disk).unwrap()
    else {
        panic!("a damaged file leaves the log out");
    };
    assert!(why.starts_with("telemetry.place is damaged"), "{why}");

    let (dir, what) = a_server();
    let archive = dir.path().join("plain.tar.gz");
    write(&what, &archive).unwrap();
    let mut plain = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert_eq!(
        plan(&mut plain, &what.state_root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::NotCarried
    );
}

/// A move to the state root refuses where the state root holds any file of the query log, a link
/// and a side file with no main file among them, and names each with its octets, before the mark;
/// once they are gone the plan goes on (decision 717, review PB-Q-006). Break: look at
/// `telemetry.sqlite` alone, and a side file with no main file passes.
#[test]
fn a_move_over_an_old_copy_in_the_state_root_refuses() {
    let (dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    in_memory(root, &runtime);
    for name in [
        "telemetry.sqlite",
        "telemetry.sqlite-wal",
        "telemetry.sqlite-journal",
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-shm",
    ] {
        std::fs::write(root.join(name), b"old rows").unwrap();
        let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err(name);
        assert!(
            error.to_string().contains(&format!(
                "holds an old copy of the query log: {name} (8 octets), 8 octets in all"
            )),
            "{name}: {error}"
        );
        std::fs::remove_file(root.join(name)).unwrap();
    }
    std::os::unix::fs::symlink(
        dir.path().join("elsewhere"),
        root.join("telemetry.sqlite-shm"),
    )
    .unwrap();
    let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err("a link");
    assert!(
        error.to_string().contains("telemetry.sqlite-shm"),
        "{error}"
    );
    std::fs::remove_file(root.join("telemetry.sqlite-shm")).unwrap();
    assert!(matches!(
        plan(&mut staged, root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot { place: Some(_), .. }
    ));
}

/// A store in memory that sits inside the state root, `STATE_ROOT/run/telemetry-<id>`, refuses the
/// move before the mark, since its old copy could never be reported (review PB-R-006). The control:
/// the same store in a runtime root outside the state root. Break: drop the look, and the move goes
/// on.
#[test]
fn a_store_in_memory_inside_the_state_root_refuses_the_move() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let nested = root.join("run");
    std::fs::create_dir(&nested).unwrap();
    in_memory(root, &nested);
    let error =
        plan(&mut staged, root, &nested, Storage::Disk).expect_err("a store inside the root");
    assert!(
        error
            .to_string()
            .contains("is, holds or sits inside the state root"),
        "{error}"
    );
    in_memory(root, &runtime);
    assert!(matches!(
        plan(&mut staged, root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot { place: Some(_), .. }
    ));
}

/// A file that a rewrite of the query log held aside in the state root refuses the restore, with
/// `telemetry.place` naming the state root and naming the runtime root (review PB-Q-003). A copy
/// with no aside does not refuse. Break: drop the look for the asides.
#[test]
fn an_aside_of_a_rewrite_in_the_state_root_refuses_the_restore() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let aside = root.join("telemetry.sqlite.rewrite-aside-1-2-3-0000");
    std::fs::write(&aside, b"aside").unwrap();
    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::State, ID),
            identity: identity(root),
            boot: None,
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
    )
    .unwrap();
    for case in ["the state root", "the runtime root"] {
        let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err(case);
        assert!(
            error.to_string().contains(
                "telemetry.sqlite.rewrite-aside-1-2-3-0000, which a rewrite of the query log left"
            ),
            "{case}: {error}"
        );
        in_memory(root, &runtime);
    }
    std::fs::remove_file(&aside).unwrap();
    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::State, ID),
            identity: identity(root),
            boot: None,
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
    )
    .unwrap();
    std::fs::write(root.join("telemetry.sqlite.rewrite"), b"a copy").unwrap();
    assert_eq!(
        plan(&mut staged, root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot {
            place: None,
            old_copy: None,
            unkept: None,
        }
    );
}

/// A query log held back stays in the archive: no put in place writes it and no listing names it,
/// and the query log here is left byte for byte. The write of the place writes the plan's record,
/// and nothing for a plan that leaves the log out. Break: put the held-back entry in place.
#[test]
fn a_held_back_query_log_stays_in_the_archive() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    std::fs::write(root.join(crate::telemetry::FILE), b"the log here").unwrap();
    staged.hold_back_query_log();
    assert!(!would_replace(&staged, root).contains(&root.join(crate::telemetry::FILE)));
    placed(&staged, root).unwrap();
    assert_eq!(
        std::fs::read(root.join(crate::telemetry::FILE)).unwrap(),
        b"the log here"
    );

    let pinned = PinnedRoot::open(root).unwrap();
    write_query_log_place(&QueryLogPlan::LeftOut(String::from("why")), &pinned).unwrap();
    assert_eq!(place_file::read(root), place_file::PlaceFile::Missing);
    let plan = plan(&mut staged, root, &runtime, Storage::Disk).unwrap();
    write_query_log_place(&plan, &pinned).unwrap();
    let QueryLogPlan::StateRoot {
        place: Some(place), ..
    } = plan
    else {
        panic!("a missing file gives a place");
    };
    assert_eq!(place_file::read(root), place_file::PlaceFile::Read(place));
}

/// A directory at `telemetry.place.new` would stop the write of the place after the mark at each
/// run, so the plan refuses where it writes the place, and names it (review PB-X-201). Where the
/// plan writes no place, the same directory does not refuse (the control). Break: drop the look,
/// and the plan goes on.
#[test]
fn a_directory_at_the_new_place_file_refuses_before_the_mark() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    std::fs::create_dir(root.join(place_file::PLACE_FILE_NEW)).unwrap();
    let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err("a directory");
    assert!(
        error.to_string().contains("telemetry.place.new is no file"),
        "{error}"
    );
    std::fs::remove_dir(root.join(place_file::PLACE_FILE_NEW)).unwrap();
    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::State, ID),
            identity: identity(root),
            boot: None,
            runtime_root: None,
            state_root: None,
            cleanup: None,
        },
    )
    .unwrap();
    std::fs::create_dir(root.join(place_file::PLACE_FILE_NEW)).unwrap();
    assert_eq!(
        plan(&mut staged, root, &runtime, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot {
            place: None,
            old_copy: None,
            unkept: None,
        }
    );
}

/// A store in memory whose runtime root is the state root under another path, as a bind mount
/// makes it, refuses the move: the identities of the directories on the canonical paths show the
/// store inside the state root, though no path is a prefix of the other (review PB-X-202). The
/// identity of the runtime root is given by the test. Break: compare the text of the paths, and the
/// move goes on.
#[test]
fn a_store_in_memory_inside_the_state_root_through_another_path_refuses() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    in_memory(root, &runtime);
    query_log::identities_for_tests::set(
        &std::fs::canonicalize(&runtime).unwrap(),
        identity(&std::fs::canonicalize(root).unwrap()),
    );
    let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err("a bind alias");
    assert!(
        error
            .to_string()
            .contains("is, holds or sits inside the state root"),
        "{error}"
    );
}

/// The write of the place goes through the descriptor of the pinned root: a root swapped for
/// another directory right before the write leaves the new directory as it was, and the pinned
/// one takes the place (review PB-X-203). Break: write by the path, and the replacement gets it.
#[test]
fn the_place_is_written_into_the_pinned_root_alone() {
    let (dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = what.state_root.clone();
    let pinned = PinnedRoot::open(&root).unwrap();
    let planned = plan_query_log(&mut staged, &pinned, &runtime, Storage::Disk).unwrap();
    let moved = dir.path().join("moved");
    let (from, to) = (root.clone(), moved.clone());
    query_log::BEFORE_THE_WRITE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::rename(&from, &to).unwrap();
            std::fs::create_dir(&from).unwrap();
        }));
    });
    write_query_log_place(&planned, &pinned).unwrap();
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    let QueryLogPlan::StateRoot {
        place: Some(place), ..
    } = planned
    else {
        panic!("a missing file gives a place");
    };
    assert_eq!(place_file::read(&moved), place_file::PlaceFile::Read(place));
}

/// The plan names the store in memory as an old copy only where it found one in this boot: not for
/// a directory that is missing, nor for an empty one, nor for another directory at its name, nor
/// for one of a record of another boot (reviews PB-X-204 and PB-Y-203). Since task 17f the plan
/// takes these from the look of the start. Breaks: name the recorded directory whatever is there;
/// drop the check of its identity.
#[cfg(debug_assertions)]
#[test]
fn the_plan_names_an_old_copy_only_where_one_is_found() {
    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let old_copy = |staged: &mut Staged| match plan(staged, root, &runtime, Storage::Disk).unwrap()
    {
        QueryLogPlan::StateRoot { old_copy, .. } => old_copy,
        other => panic!("{other:?}"),
    };
    let recorded = in_memory(root, &runtime);
    let directory = runtime.join(ID.directory_name());
    assert_eq!(old_copy(&mut staged), None, "an empty directory");
    std::fs::write(directory.join("telemetry.sqlite"), b"rows").unwrap();
    match old_copy(&mut staged) {
        Some(OldCopy::Left(left)) => {
            assert_eq!(left.directory, directory);
            assert_eq!(left.place, recorded.place);
        }
        other => panic!("{other:?}"),
    }
    // Move the directory aside rather than delete it: while it lives, the file system cannot give
    // its inode to the new directory, so the two identities differ whatever the load.
    let aside = runtime.join("aside");
    std::fs::rename(&directory, &aside).unwrap();
    assert_eq!(old_copy(&mut staged), None, "a missing directory");
    // Another directory at the name, in the same boot, with a file in it: the start takes it as
    // gone, so no old copy is named (review PB-Y-203).
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("telemetry.sqlite"), b"other rows").unwrap();
    assert_ne!(identity(&directory), recorded.identity);
    assert_eq!(old_copy(&mut staged), None, "another directory at the name");
    std::fs::remove_dir_all(&directory).unwrap();
    std::fs::remove_dir_all(&aside).unwrap();
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(directory.join("telemetry.sqlite"), b"rows").unwrap();
    crate::telemetry::placing::boot_for_tests::set(
        root,
        Some(crate::telemetry::place_file::BootId::from_bytes([2; 16])),
    );
    place_file::write(
        root,
        &Recorded {
            boot: Some(crate::telemetry::place_file::BootId::from_bytes([1; 16])),
            runtime_root: None,
            identity: identity(&directory),
            ..recorded
        },
    )
    .unwrap();
    assert_eq!(old_copy(&mut staged), None, "a record of another boot");
}

/// A restore over a store in memory of version 2, whose runtime root was swapped in one boot before
/// the restore (task 17d, reviews PI-A-101 and PI-X-102): the place that the restore writes keeps,
/// in its cleanup, the runtime root that held the store, not the one there now. A start on the disk
/// after it then keeps the record of the copy as unread, names no directory, and leaves the copy
/// aside byte for byte. The plan says the same as that start, by the same look (task 17f): an old
/// place that does not read, with no directory, as written here by hand. Breaks: drop the runtime
/// root from the cleanup that the restore writes, and the start ends the record; judge the plan by
/// the directory at the name alone, and it names no old copy.
#[cfg(debug_assertions)]
#[test]
fn a_restore_keeps_the_runtime_root_of_a_swapped_store_in_memory() {
    use crate::telemetry::place_file::BootId;
    use crate::telemetry::placing::boot_for_tests;

    let (dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let boot = BootId::from_bytes([3; 16]);
    boot_for_tests::set(root, Some(boot));
    let directory = runtime.join(ID.directory_name());
    std::fs::create_dir(&directory).unwrap();
    std::fs::write(
        directory.join("telemetry.sqlite"),
        b"rows of the store in memory",
    )
    .unwrap();
    let held = identity(&runtime);
    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::Runtime, ID),
            identity: identity(&directory),
            boot: Some(boot),
            runtime_root: Some(held),
            state_root: Some(identity(root)),
            cleanup: None,
        },
    )
    .unwrap();
    let aside = dir.path().join("run-aside");
    std::fs::rename(&runtime, &aside).unwrap();
    std::fs::create_dir(&runtime).unwrap();
    let copy = aside.join(ID.directory_name()).join("telemetry.sqlite");

    let pinned = PinnedRoot::open(root).unwrap();
    let planned = plan_query_log(&mut staged, &pinned, &runtime, Storage::Disk).unwrap();
    let QueryLogPlan::StateRoot {
        place: Some(place),
        old_copy,
        unkept,
    } = &planned
    else {
        panic!("{planned:?}");
    };
    let expected = crate::telemetry::OldCopy::Unread {
        place: Place::new(Root::Runtime, ID),
        directory: None,
        problem: String::from(
            "the runtime root is another directory than the one that held the copy, so the copy \
             can still be at its old path",
        ),
    };
    assert_eq!(old_copy.as_ref(), Some(&expected));
    assert_eq!(*unkept, None);
    assert_eq!(place.cleanup.unwrap().runtime_root, Some(held));
    write_query_log_place(&planned, &pinned).unwrap();
    let place_file::PlaceFile::Read(written) = place_file::read(root) else {
        panic!("{:?}", place_file::read(root));
    };
    assert_eq!(written.place, Place::new(Root::State, ID));
    assert_eq!(written.cleanup.unwrap().runtime_root, Some(held));

    let mut telemetry = crate::TelemetryStore::start_unplaced(crate::Retention::default());
    telemetry.writer.place(crate::telemetry::Asked {
        storage: Storage::Disk,
        room: crate::telemetry::Room::DEFAULT,
        id: crate::telemetry::IdFrom::PlaceFile,
        retention: crate::Retention::default(),
        state_root: root.clone(),
        runtime_root: runtime.clone(),
    });
    let began = std::time::Instant::now();
    while telemetry.store.lifecycle() == crate::telemetry::Lifecycle::Opening
        && began.elapsed() < std::time::Duration::from_secs(60)
    {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        telemetry.store.lifecycle(),
        crate::telemetry::Lifecycle::Ready
    );
    assert_eq!(telemetry.store.old_copy(), Some(expected));
    drop(telemetry);
    let place_file::PlaceFile::Read(after) = place_file::read(root) else {
        panic!("{:?}", place_file::read(root));
    };
    assert_eq!(after.cleanup, written.cleanup);
    assert_eq!(
        std::fs::read(&copy).unwrap(),
        b"rows of the store in memory"
    );
}

/// `telemetry.place` naming the store in memory at `runtime/telemetry-<ID>`, with files, that was
/// written for another state root, as in a copy of a state root (task 19a), or by a development
/// build before the binding, with no state root at all.
fn foreign(state_root: &Path, runtime: &Path, state_root_of_the_record: Option<(u64, u64)>) {
    let directory = runtime.join(ID.directory_name());
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join(crate::telemetry::FILE),
        b"rows of another server",
    )
    .unwrap();
    place_file::write(
        state_root,
        &Recorded {
            place: Place::new(Root::Runtime, ID),
            identity: identity(&directory),
            boot: None,
            runtime_root: None,
            state_root: state_root_of_the_record,
            cleanup: None,
        },
    )
    .unwrap();
}

/// A restore into a state root whose `telemetry.place` names a store in memory of another state
/// root: the state root takes a new id, with no pending record and no old copy, so the store of the
/// other is never reported. The same for a record of version 2 with no state root. Break: take the
/// pending record of a record that is not bound, and the plan names the store of the other as an
/// old copy.
#[test]
fn a_restore_under_a_record_of_another_state_root_names_no_old_copy() {
    for other in [Some((1, 1)), None] {
        let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
        let root = &what.state_root;
        foreign(root, &runtime, other);
        let QueryLogPlan::StateRoot {
            place: Some(place),
            old_copy,
            unkept,
        } = plan(&mut staged, root, &runtime, Storage::Disk).unwrap()
        else {
            panic!("a place to write");
        };
        assert_eq!(old_copy, None, "{other:?}");
        assert_eq!(unkept, None, "{other:?}");
        assert_eq!(place.place.root(), Root::State, "{other:?}");
        assert_ne!(place.place.id(), ID, "{other:?}");
        assert_eq!(place.identity, identity(root), "{other:?}");
        assert_eq!(place.cleanup, None, "{other:?}");
    }
}

/// A restore under a record of another state root keeps its refusal where the state root holds
/// files of the query log, so it never writes over rows on the disk (review SB-P-002): the main
/// file, a side file alone, the copy of a rewrite with its side file, and an aside of a rewrite.
/// Each file stays. Break: drop a record that is not bound before the refusals, and the plan goes
/// on.
#[test]
fn a_restore_under_a_record_of_another_state_root_refuses_over_files_of_the_query_log() {
    let cases: [(&[&str], &str); 4] = [
        (&["telemetry.sqlite"], "holds an old copy of the query log"),
        (
            &["telemetry.sqlite-wal"],
            "holds an old copy of the query log",
        ),
        (
            &["telemetry.sqlite.rewrite", "telemetry.sqlite.rewrite-wal"],
            "holds an old copy of the query log",
        ),
        (
            &["telemetry.sqlite.rewrite-aside-1-2-3-0000"],
            "which a rewrite of the query log left",
        ),
    ];
    for (names, words) in cases {
        let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
        let root = &what.state_root;
        foreign(root, &runtime, Some((1, 1)));
        for name in names {
            std::fs::write(root.join(name), name.as_bytes()).unwrap();
        }
        let error = plan(&mut staged, root, &runtime, Storage::Disk).expect_err(names[0]);
        assert!(error.to_string().contains(words), "{names:?}: {error}");
        for name in names {
            assert_eq!(std::fs::read(root.join(name)).unwrap(), name.as_bytes());
        }
    }
}

/// A store in memory inside the state root refuses the move where its record is bound, since its
/// old copy could then never be reported. Under a record of another state root nothing of that
/// store is reported, so the restore goes on. Break: drop the record that is not bound after the
/// check of where its store sits, and the restore refuses.
#[test]
fn a_store_of_another_state_root_inside_the_state_root_does_not_refuse() {
    let (_dir, what, mut staged, _) = an_archive_with_a_query_log();
    let root = &what.state_root;
    in_memory(root, root);
    let error = plan(&mut staged, root, root, Storage::Disk).expect_err("a bound store inside");
    assert!(
        error
            .to_string()
            .contains("is, holds or sits inside the state root"),
        "{error}"
    );
    let (_dir, what, mut staged, _) = an_archive_with_a_query_log();
    let root = &what.state_root;
    foreign(root, root, Some((1, 1)));
    assert!(matches!(
        plan(&mut staged, root, root, Storage::Disk).unwrap(),
        QueryLogPlan::StateRoot {
            place: Some(_),
            old_copy: None,
            unkept: None,
        }
    ));
}

/// What a restore says of the store in memory that it leaves, and what the start on the disk after
/// it reports, each written by hand (task 17f, reviews RE-P-004 and RE-X-102): the store at its
/// name, a runtime root that is missing, a record that holds an older copy in memory beside the
/// store, one whose older copy was deleted in this boot (review RE-A-102), and the old runtime root
/// back at its path. Breaks: judge the plan by the directory at the name alone, and the missing
/// root names no old copy; keep the older copy in the place written; drop the look of an older
/// copy, and the one at the name is not said, or the one deleted is.
#[cfg(debug_assertions)]
#[test]
fn a_restore_says_what_the_start_after_it_reports() {
    use crate::telemetry::place_file::BootId;
    use crate::telemetry::placing::boot_for_tests;

    let boot = BootId::from_bytes([4; 16]);
    let older = StoreId::from_bytes([0x43; 16]);
    let unread = |problem: &str| {
        Some(OldCopy::Unread {
            place: Place::new(Root::Runtime, ID),
            directory: None,
            problem: problem.to_owned(),
        })
    };
    let left = |directory: &Path| {
        let file = std::fs::symlink_metadata(directory.join("telemetry.sqlite")).unwrap();
        let bytes = file.blocks() * 512;
        Some(OldCopy::Left(crate::telemetry::Left {
            place: Place::new(Root::Runtime, ID),
            directory: directory.to_path_buf(),
            files: vec![crate::telemetry::LeftFile {
                name: String::from("telemetry.sqlite"),
                bytes: Some(bytes),
            }],
            bytes,
            boot_unknown: false,
        }))
    };
    for case in [
        "at its name",
        "a missing root",
        "an older copy",
        "an older copy deleted",
        "the old root back",
    ] {
        let (dir, what, mut staged, runtime) = an_archive_with_a_query_log();
        let root = &what.state_root;
        boot_for_tests::set(root, Some(boot));
        let store_under = |at: &Path, id: StoreId| {
            let directory = at.join(id.directory_name());
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(directory.join("telemetry.sqlite"), b"rows").unwrap();
            Cleanup {
                place: Place::new(Root::Runtime, id),
                identity: identity(&directory),
                boot: Some(boot),
                runtime_root: Some(identity(at)),
            }
        };
        let store = store_under(&runtime, ID);
        let first = match case {
            "an older copy deleted" => runtime.clone(),
            _ => dir.path().join("run-first"),
        };
        let older_copy = store_under(&first, older);
        let cleanup = match case {
            "an older copy" | "an older copy deleted" | "the old root back" => Some(older_copy),
            _ => None,
        };
        place_file::write(
            root,
            &Recorded {
                place: store.place,
                identity: store.identity,
                boot: Some(boot),
                runtime_root: store.runtime_root,
                state_root: Some(identity(root)),
                cleanup,
            },
        )
        .unwrap();
        let directory = runtime.join(ID.directory_name());
        let (want_copy, want_unkept) = match case {
            "at its name" => (left(&directory), None),
            "an older copy deleted" => {
                std::fs::remove_dir_all(runtime.join(older.directory_name())).unwrap();
                (left(&directory), None)
            }
            "a missing root" => {
                std::fs::rename(&runtime, dir.path().join("run-aside")).unwrap();
                (
                    unread("the runtime root is missing, so the copy can still be at its old path"),
                    None,
                )
            }
            "an older copy" => (left(&directory), Some(older_copy)),
            _ => {
                std::fs::rename(&runtime, dir.path().join("run-between")).unwrap();
                std::fs::rename(&first, &runtime).unwrap();
                (
                    unread(
                        "the runtime root is another directory than the one that held the copy, \
                         so the copy can still be at its old path",
                    ),
                    Some(older_copy),
                )
            }
        };
        let pinned = PinnedRoot::open(root).unwrap();
        let planned = plan_query_log(&mut staged, &pinned, &runtime, Storage::Disk).unwrap();
        let QueryLogPlan::StateRoot {
            place: Some(place),
            old_copy,
            unkept,
        } = &planned
        else {
            panic!("{case} {planned:?}");
        };
        assert_eq!(*old_copy, want_copy, "{case}");
        assert_eq!(*unkept, want_unkept, "{case}");
        assert_eq!(place.cleanup, Some(store), "{case}");
        write_query_log_place(&planned, &pinned).unwrap();
        let place_file::PlaceFile::Read(written) = place_file::read(root) else {
            panic!("{case} {:?}", place_file::read(root));
        };
        assert_eq!(written.cleanup, Some(store), "{case}");

        let mut telemetry = crate::TelemetryStore::start_unplaced(crate::Retention::default());
        telemetry.writer.place(crate::telemetry::Asked {
            storage: Storage::Disk,
            room: crate::telemetry::Room::DEFAULT,
            id: crate::telemetry::IdFrom::PlaceFile,
            retention: crate::Retention::default(),
            state_root: root.clone(),
            runtime_root: runtime.clone(),
        });
        let began = std::time::Instant::now();
        while telemetry.store.lifecycle() == crate::telemetry::Lifecycle::Opening
            && began.elapsed() < std::time::Duration::from_secs(60)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            telemetry.store.lifecycle(),
            crate::telemetry::Lifecycle::Ready,
            "{case}"
        );
        assert_eq!(telemetry.store.old_copy(), want_copy, "{case}");
    }
}

/// A record of a store in memory of another boot: the restore names no old copy, whatever stands at
/// its name, even a directory with the identity that the record keeps, as the system can give it
/// again after a reboot, and a read in it that fails (review RE-X-101). Break: read the old place
/// before the judgement of the boot, and the failure names that directory.
#[cfg(debug_assertions)]
#[test]
fn a_restore_names_no_copy_of_another_boot_on_a_read_that_fails() {
    use crate::telemetry::place_file::BootId;
    use crate::telemetry::placing::{Read, boot_for_tests, read_hook};

    let (_dir, what, mut staged, runtime) = an_archive_with_a_query_log();
    let root = &what.state_root;
    let directory = runtime.join(ID.directory_name());
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("telemetry.sqlite");
    std::fs::write(&file, b"rows").unwrap();
    place_file::write(
        root,
        &Recorded {
            place: Place::new(Root::Runtime, ID),
            identity: identity(&directory),
            boot: Some(BootId::from_bytes([1; 16])),
            runtime_root: Some(identity(&runtime)),
            state_root: Some(identity(root)),
            cleanup: None,
        },
    )
    .unwrap();
    boot_for_tests::set(root, Some(BootId::from_bytes([2; 16])));
    read_hook::fail_read_at(&file, Read::Entry);
    let planned = plan(&mut staged, root, &runtime, Storage::Disk);
    read_hook::clear(&file);
    match planned.unwrap() {
        QueryLogPlan::StateRoot {
            old_copy, unkept, ..
        } => {
            assert_eq!(old_copy, None);
            assert_eq!(unkept, None);
        }
        other => panic!("{other:?}"),
    }
}
