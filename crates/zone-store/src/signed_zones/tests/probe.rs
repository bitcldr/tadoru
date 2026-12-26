//! The proof that a zone can be signed on its file system, before a key is made.

use super::*;

/// What a file system or a system with no rename that keeps a taken name says.
const CODES: [Errno; 5] = [
    Errno::INVAL,
    Errno::NOSYS,
    Errno::NOTSUP,
    Errno::OPNOTSUPP,
    Errno::PERM,
];

/// The probe on a file system of `kind`.
fn probed_on(root: &Path, kind: NoExclusive) -> Result<(), PlaceError> {
    NO_EXCLUSIVE.with(|file_system| file_system.set(Some(kind)));
    let probed = can_sign_here(root, &id());
    NO_EXCLUSIVE.with(|file_system| file_system.set(None));
    probed
}

fn no_rename(probed: Result<(), PlaceError>) {
    let refused = probed.unwrap_err();
    assert!(
        matches!(refused, PlaceError::NoExclusiveRename(_)),
        "{refused}"
    );
}

#[test]
fn a_good_file_system_passes_and_keeps_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // With the directory of the zone made, and with the one that is there.
    for _ in 0..2 {
        can_sign_here(root, &id()).unwrap();
        assert!(root.join("zones/corp").is_dir());
        assert_eq!(held(root), []);
    }
    prepared(root, 5, 100);
}

/// The system says "taken" itself, so only a rename to a free name asks the file system. Break:
/// leave out the first rename, or make its name first.
#[test]
fn a_file_system_that_refuses_a_free_name_alone_is_refused() {
    for errno in CODES {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        no_rename(probed_on(root, NoExclusive::Refuses(errno)));
        assert_eq!(held(root), [], "{errno}");
        // The real write says the same.
        NO_EXCLUSIVE.with(|file_system| file_system.set(Some(NoExclusive::Refuses(errno))));
        let refused = prepare(root, &id(), &encoded(5, 100), &made()).unwrap_err();
        NO_EXCLUSIVE.with(|file_system| file_system.set(None));
        assert!(matches!(refused, PrepareError::NoSafeReplace), "{refused}");
    }
}

/// Break: leave out the second rename.
#[test]
fn a_file_system_that_ignores_the_flag_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    no_rename(probed_on(root, NoExclusive::Ignores));
    assert_eq!(held(root), []);
}

/// A version that waits, one that is written now and the committed one stay, whatever the probe
/// says. Break: delete each temporary file of the directory, or do not delete what a cut left.
#[test]
fn a_probe_deletes_its_own_files_alone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    committed(root, 5, 100);
    prepared(root, 6, 101);
    std::fs::write(file(root, &temporary_name()), "a version is written now").unwrap();
    std::fs::write(file(root, ".signed.next.1.2.tmp"), "").unwrap();
    std::fs::write(file(root, ".secondary.zone.1.2.tmp"), "").unwrap();
    let before = held(root);
    let left_by_a_cut = || {
        for name in PROBE {
            std::fs::write(file(root, name), "").unwrap();
        }
    };
    left_by_a_cut();
    can_sign_here(root, &id()).unwrap();
    assert_eq!(held(root), before);
    for errno in CODES {
        left_by_a_cut();
        no_rename(probed_on(root, NoExclusive::Refuses(errno)));
        assert_eq!(held(root), before, "{errno}");
    }
    left_by_a_cut();
    no_rename(probed_on(root, NoExclusive::Ignores));
    assert_eq!(held(root), before);
}

/// The same while [`prepare`] is between its temporary file and its rename: the version arrives.
#[test]
fn a_probe_runs_while_a_version_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let mut probed = false;
    let probed_root = root.clone();
    SYNCED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
            // On another thread, as the hooks of this one are in use.
            if !probed && path.extension().is_some_and(|extension| extension == "tmp") {
                probed = true;
                let root = probed_root.clone();
                std::thread::spawn(move || can_sign_here(&root, &id()).unwrap())
                    .join()
                    .unwrap();
            }
        }));
    });
    let header = prepared(&root, 5, 100);
    SYNCED.with(|hook| hook.borrow_mut().take());
    assert_eq!(header_at(&root, Which::Next), Some(header));
    assert_eq!(held(&root).len(), 1);
}

/// A start deletes what a cut probe left at each zone, and nothing else, and syncs that. Break: no
/// sync, also where the other file stays, or a refusal that stops the zones after it.
#[test]
fn a_start_deletes_the_files_of_a_probe_at_each_zone() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert!(remove_probes(root).unwrap().is_empty());
    prepared(root, 5, 100);
    let before = held(root);
    let other = root.join("zones/unsigned");
    let blocked = root.join("zones/blocked");
    for directory in [&other, &blocked.join(PROBE[0])] {
        std::fs::create_dir_all(directory).unwrap();
    }
    std::fs::write(blocked.join(PROBE[1]), "").unwrap();
    std::fs::write(other.join("zone.db"), "kept").unwrap();
    std::fs::write(other.join(PROBE[1]), "").unwrap();
    for name in PROBE {
        std::fs::write(file(root, name), "").unwrap();
    }
    let disk = Disk::watch(root);
    let failed = remove_probes(root).unwrap();
    let after = disk.borrow().cut(root);
    SYNCED.with(|hook| hook.borrow_mut().take());
    assert!(matches!(
        failed.as_slice(),
        [(id, PlaceError::Directory(_))] if id.as_str() == "blocked"
    ));
    assert_eq!(held(after.path()), before);
    // The one that could go is gone for good, though the other one stays.
    let kept = after.path().join("zones/blocked");
    assert!(kept.join(PROBE[0]).is_dir() && !kept.join(PROBE[1]).exists());
    let left: Vec<_> = std::fs::read_dir(after.path().join("zones/unsigned"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["zone.db"]);
}

/// Each step that fails once is an error of its own, and leaves no file. Break: return at the
/// first error, with no deletion.
#[test]
fn a_step_that_fails_leaves_no_file() {
    // The step, and how many files of the probe are synced before it.
    for (step, after) in [
        (Fail::Write, 0),
        (Fail::FileSync, 0),
        (Fail::Rename, 1),
        (Fail::Write, 1),
        (Fail::FileSync, 1),
        (Fail::Rename, 2),
        (Fail::Sync, 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        can_sign_here(root, &id()).unwrap();
        let arm = move || FAIL.with(|next| *next.borrow_mut() = Some(step));
        if after == 0 {
            arm();
        }
        let mut synced = 0;
        SYNCED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |path: &Path| {
                if path.extension().is_some_and(|extension| extension == "tmp") {
                    synced += 1;
                    if synced == after {
                        arm();
                    }
                }
            }));
        });
        let refused = can_sign_here(root, &id());
        SYNCED.with(|hook| hook.borrow_mut().take());
        assert!(FAIL.with(|next| next.borrow_mut().take()).is_none());
        assert!(
            matches!(refused, Err(PlaceError::Io { .. })),
            "{step:?} {after}: {refused:?}"
        );
        assert_eq!(held(root), [], "{step:?} {after}");
    }
}

/// No `openat2`, a mount at the directory of the zone and a link there: nothing is written.
#[test]
fn a_directory_that_cannot_be_opened_safely_gets_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let beneath =
        |name: &str, errno| BENEATH.with(|next| *next.borrow_mut() = Some((name.into(), errno)));
    beneath(".", Errno::NOSYS);
    let refused = can_sign_here(root, &id()).unwrap_err();
    assert!(matches!(refused, PlaceError::NoBeneath(_)), "{refused}");
    assert!(std::fs::read_dir(root).unwrap().next().is_none());

    beneath("corp", Errno::XDEV);
    let refused = can_sign_here(root, &id()).unwrap_err();
    assert!(matches!(refused, PlaceError::MountPoint(_)), "{refused}");
    assert_eq!(held(root), []);

    let other = tempfile::tempdir().unwrap();
    std::fs::remove_dir(root.join("zones/corp")).unwrap();
    std::os::unix::fs::symlink(other.path(), root.join("zones/corp")).unwrap();
    can_sign_here(root, &id()).unwrap_err();
    assert!(std::fs::read_dir(other.path()).unwrap().next().is_none());
}

/// The same on a file system of the kernel: `TADORU_PROBED_ROOT` names a state root on NFS, or on
/// another file system with no rename that keeps a taken name.
#[test]
#[ignore = "needs a file system with no rename that keeps a taken name"]
fn a_real_file_system_with_no_exclusive_rename_is_refused() {
    let root = std::env::var_os("TADORU_PROBED_ROOT").expect("TADORU_PROBED_ROOT");
    let root = Path::new(&root);
    let probed = can_sign_here(root, &id());
    let written = prepare(root, &id(), &encoded(5, 100), &made());
    match (probed, written) {
        (Err(PlaceError::NoExclusiveRename(_)), Err(PrepareError::NoSafeReplace)) => {}
        (Ok(()), Ok(_)) => {
            discard_next(root, &id()).unwrap();
            panic!("the file system has the rename");
        }
        (Ok(()), Err(error)) => panic!("the probe passed, and the write refused: {error}"),
        (Err(error), written) => panic!("the probe: {error}. The write: {written:?}"),
    }
    assert_eq!(held(root), []);
}
