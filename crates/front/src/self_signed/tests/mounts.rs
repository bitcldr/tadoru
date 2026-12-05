//! What another mount, or another directory, at the name of a directory of the store does: the
//! store crosses no mount when it opens `pki/`, its own directory, a new directory or one that it
//! removes, leaves a mount point as an entry that it does not make, and removes the files of a
//! failed write only from the directory that the write made. The tests of a mount run in a child of this test binary, as root
//! of a user and mount namespace of its own, where it may mount. They skip where this user makes
//! no such namespace.

use std::process::Command;

use super::*;

/// The variable that names the mark of a child, and tells it that it is the child.
const MARK: &str = "TADORU_STORE_NAMESPACE_MARK";

/// Whether this user can make a user and mount namespace of its own, where it may mount.
fn namespaces_work() -> bool {
    Command::new("unshare")
        .args(["-Urm", "true"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Run `check` in a child of this test binary, as root of a user and mount namespace of its own,
/// under `umask`, where `test` is the full name of the test that calls this. In the child, `check`
/// runs and a mark is written after it, so a child that ran no test fails the parent.
pub(crate) fn in_a_namespace(test: &str, umask: &str, check: impl FnOnce()) {
    if let Some(mark) = std::env::var_os(MARK) {
        check();
        std::fs::write(mark, "ran\n").unwrap();
        return;
    }
    if !namespaces_work() {
        eprintln!("skipped: this user makes no user and mount namespace of its own");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("mark");
    let status = Command::new("unshare")
        .arg("-Urm")
        .arg("sh")
        .arg("-c")
        .arg(format!(
            "umask {umask} && exec \"$0\" --exact \"$1\" --test-threads 1 --quiet"
        ))
        .arg(std::env::current_exe().unwrap())
        .arg(test)
        .env(MARK, &mark)
        .status()
        .unwrap();
    assert!(status.success(), "the child said {status}");
    assert!(mark.exists(), "the child ran no test");
}

/// Mount `source` over `target`, in the namespace of the child.
fn bind(source: &Path, target: &Path) {
    let status = Command::new("mount")
        .arg("--bind")
        .arg(source)
        .arg(target)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "mount over {}: {status}",
        target.display()
    );
}

/// Take the mount at `target` away.
fn unbind(target: &Path) {
    let status = Command::new("umount").arg(target).status().unwrap();
    assert!(status.success(), "umount {}: {status}", target.display());
}

/// A directory outside the store, of `mode`, with one file in it.
fn sentinel(mode: u32) -> tempfile::TempDir {
    let sentinel = tempfile::tempdir().unwrap();
    std::fs::write(sentinel.path().join("kept"), "kept").unwrap();
    std::fs::set_permissions(sentinel.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    sentinel
}

/// The one new `pki/` in `root`, before its rename into place.
fn fresh_pki(root: &Path) -> PathBuf {
    let found: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with(".pki.") && name.ends_with(".new")
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0].clone()
}

/// A mount of a directory of mode 0500 at a new directory, `pki/` or that of a generation, before
/// the store opens it: the write is refused, and the mounted directory keeps its mode and its
/// file. Break: a new directory opened with a mount crossed, so `fchmod` gives the mounted one
/// 0700.
#[test]
fn a_mount_at_a_new_directory_gets_no_mode_and_is_refused() {
    in_a_namespace(
        "self_signed::tests::mounts::a_mount_at_a_new_directory_gets_no_mode_and_is_refused",
        "077",
        || {
            for step in [Step::MakeDirectory, Step::MakeGeneration] {
                let root = tempfile::tempdir().unwrap();
                let outside = sentinel(0o500);
                let faults = Faults::default();
                let (reached, release) = faults.pause(step);
                let (store, _) = Store::open_with_faults(root.path(), LOCK_BOUND, faults).unwrap();
                let key = rcgen::KeyPair::generate().unwrap();
                let writing = {
                    let store = store.clone();
                    std::thread::spawn(move || {
                        let (key, chain) = pair(&key, A);
                        store.write(store.stamp(1).unwrap(), &key, &chain).map(drop)
                    })
                };
                reached.recv_timeout(AT_MOST).unwrap();
                let at = match step {
                    Step::MakeDirectory => fresh_pki(root.path()),
                    _ => store_of(root.path()).join("0a01"),
                };
                bind(outside.path(), &at);
                release.send(()).unwrap();
                let answer = joined(writing);
                assert_eq!(mode(outside.path()), 0o500, "{step:?}: {answer:?}");
                assert!(
                    matches!(&answer, Err(StoreError::Refused { reason, .. }) if reason.contains("is a mount point")),
                    "{step:?}: {answer:?}"
                );
                unbind(&at);
                assert_eq!(
                    std::fs::read_to_string(outside.path().join("kept")).unwrap(),
                    "kept",
                    "{step:?}"
                );
            }
        },
    );
}

/// A mount of the generation in force over the directory of a new one, before the store opens it:
/// the write is refused, its clean-up removes nothing of the generation in force, and a restart
/// serves it whole. Break: a new directory opened with a mount crossed, and a clean-up that opens
/// it so too, so the clean-up of the failed write unlinks the key and the certificate in force.
#[test]
fn a_mount_of_the_generation_in_force_over_a_new_one_removes_none_of_its_files() {
    in_a_namespace(
        "self_signed::tests::mounts::a_mount_of_the_generation_in_force_over_a_new_one_removes_none_of_its_files",
        "077",
        || {
            let root = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let (store, _) =
                Store::open_with_faults(root.path(), LOCK_BOUND, Faults::default()).unwrap();
            commit(&store, 1, &key, A);
            let (reached, release) = store.faults().pause(Step::MakeGeneration);
            let writing = {
                let store = store.clone();
                std::thread::spawn(move || {
                    let (key, chain) = pair(&key, B);
                    store.write(store.stamp(2).unwrap(), &key, &chain).map(drop)
                })
            };
            reached.recv_timeout(AT_MOST).unwrap();
            let in_force = store_of(root.path()).join("0a01");
            let new = store_of(root.path()).join("0b01");
            bind(&in_force, &new);
            release.send(()).unwrap();
            let answer = joined(writing);
            unbind(&new);
            for file in ["key.pem", "chain.pem"] {
                assert!(in_force.join(file).exists(), "{file}: {answer:?}");
            }
            assert!(answer.is_err(), "{answer:?}");
            drop(store);
            let (_again, opened) = Store::open(root.path()).unwrap();
            assert_eq!(opened.serving.unwrap().serial, serial(A));
        },
    );
}

/// A mount of a directory of the user that runs the server, of mode 0700, with one file, over the
/// directory of an old generation: a start leaves it as an entry that the store does not make,
/// and so does the prune of a commit, and its file stays. Break: a listing that takes a mount
/// point for a generation.
#[test]
fn a_mount_over_an_old_generation_is_left_by_a_start_and_a_prune() {
    in_a_namespace(
        "self_signed::tests::mounts::a_mount_over_an_old_generation_is_left_by_a_start_and_a_prune",
        "077",
        || {
            let root = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let (store, _) = Store::open(root.path()).unwrap();
            commit(&store, 1, &key, A);
            drop(store);
            let old = store_of(root.path()).join("0b01");
            std::fs::create_dir(&old).unwrap();
            std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).unwrap();
            let outside = sentinel(0o700);
            bind(outside.path(), &old);
            let (store, opened) = Store::open(root.path()).unwrap();
            assert!(
                opened
                    .left
                    .iter()
                    .any(|(name, why)| name == "0b01" && why.contains("mount point")),
                "{:?}",
                opened.left
            );
            assert!(opened.removed.is_empty(), "{:?}", opened.removed);
            commit(&store, 2, &key, C);
            assert_eq!(
                std::fs::read_to_string(old.join("kept")).unwrap(),
                "kept",
                "after the prune"
            );
            unbind(&old);
            assert_eq!(
                std::fs::read_to_string(outside.path().join("kept")).unwrap(),
                "kept"
            );
        },
    );
}

/// A write whose new directory another one, of the same user and with a key and a certificate,
/// takes the place of after the write opened it: the write fails, and its clean-up unlinks
/// nothing in the other directory, because it is not the one that the write made. Break: a
/// clean-up that does not check the directory that the write made.
#[test]
fn a_write_that_finds_another_directory_at_its_name_removes_nothing_in_it() {
    let root = tempfile::tempdir().unwrap();
    let faults = Faults::default();
    let (reached, release) = faults.pause(Step::WriteKey);
    faults.strike(Step::WriteChain, Fault::Fail, None);
    let (store, _) = Store::open_with_faults(root.path(), LOCK_BOUND, faults).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let writing = {
        let store = store.clone();
        std::thread::spawn(move || {
            let (key, chain) = pair(&key, A);
            store.write(store.stamp(1).unwrap(), &key, &chain).map(drop)
        })
    };
    reached.recv_timeout(AT_MOST).unwrap();
    let new = store_of(root.path()).join("0a01");
    let other = root.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
    for file in ["key.pem", "chain.pem"] {
        std::fs::write(other.join(file), "another").unwrap();
    }
    std::fs::rename(&new, root.path().join("aside")).unwrap();
    std::fs::rename(&other, &new).unwrap();
    release.send(()).unwrap();
    let answer = joined(writing);
    assert!(answer.is_err(), "{answer:?}");
    for file in ["key.pem", "chain.pem"] {
        assert_eq!(
            std::fs::read_to_string(new.join(file)).unwrap(),
            "another",
            "{file}"
        );
    }
}

/// Each file under `path`, with its mode and its bytes, in the order of its name.
fn picture(path: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let mut found = Vec::new();
    let mut next = vec![path.to_path_buf()];
    while let Some(directory) = next.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap().path();
            if entry.is_dir() {
                next.push(entry.clone());
                found.push((entry.clone(), mode(&entry), Vec::new()));
            } else {
                found.push((entry.clone(), mode(&entry), std::fs::read(&entry).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// The store of the self-signed certificate, with two generations, mounted over the directory of
/// the client identity: the start of the client identity, or a replace after it, is refused as a
/// mount point, and the store of the self-signed certificate keeps both generations and its
/// `current`. Break: `pki/` and the directory of a store opened with a mount crossed, so the
/// client identity takes the store of the other kind for its own.
#[test]
fn the_store_of_the_other_kind_mounted_over_this_one_is_refused() {
    in_a_namespace(
        "self_signed::tests::mounts::the_store_of_the_other_kind_mounted_over_this_one_is_refused",
        "077",
        || {
            let root = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let (store, _) = Store::open(root.path()).unwrap();
            commit(&store, 1, &key, A);
            commit(&store, 2, &key, B);
            drop(store);
            let own = store_of(root.path());
            let before = picture(&own);
            for serial in ["0a01", "0b01"] {
                assert!(own.join(serial).join("key.pem").exists(), "{before:?}");
            }
            let other = root.path().join("pki").join("transfer-client");
            std::fs::create_dir(&other).unwrap();
            std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
            bind(&own, &other);
            let refusal = match Store::open_kind(Kind::TransferClient, root.path(), LOCK_BOUND) {
                Err(error) => error.to_string(),
                Ok((client, _)) => {
                    let (chain_key, chain) = pair(&key, C);
                    match client.write(client.stamp(3).unwrap(), &chain_key, &chain) {
                        Err(error) => error.to_string(),
                        Ok(pending) => format!("{:?}", client.commit(&pending)),
                    }
                }
            };
            unbind(&other);
            assert_eq!(picture(&own), before, "{refusal}");
            assert!(refusal.contains("is a mount point"), "{refusal}");
        },
    );
}

/// A directory outside the store, with a `lock`, no `current` and one directory of mode 0700 with
/// a file, mounted over the directory of the client identity: the start is refused as a mount
/// point, and the file stays. Break: the directory of a store opened with a mount crossed, so a
/// start that finds no `current` removes each directory in it.
#[test]
fn a_mount_over_the_directory_of_a_store_is_refused_at_the_start() {
    in_a_namespace(
        "self_signed::tests::mounts::a_mount_over_the_directory_of_a_store_is_refused_at_the_start",
        "077",
        || {
            let root = tempfile::tempdir().unwrap();
            let pki = root.path().join("pki");
            let own = pki.join("transfer-client");
            for directory in [&pki, &own] {
                std::fs::create_dir(directory).unwrap();
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
            }
            let outside = tempfile::tempdir().unwrap();
            std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::write(outside.path().join(LOCK), "").unwrap();
            std::fs::set_permissions(
                outside.path().join(LOCK),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let old = outside.path().join("0b01");
            std::fs::create_dir(&old).unwrap();
            std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(old.join("kept"), "kept").unwrap();
            bind(outside.path(), &own);
            let answer = Store::open_kind(Kind::TransferClient, root.path(), LOCK_BOUND).map(drop);
            unbind(&own);
            assert_eq!(
                std::fs::read_to_string(old.join("kept")).unwrap(),
                "kept",
                "{answer:?}"
            );
            assert!(
                matches!(&answer, Err(StoreError::Refused { reason, .. }) if reason.contains("is a mount point")),
                "{answer:?}"
            );
        },
    );
}

/// A mount of a directory of the user that runs the server, of mode 0700, with one file, over an
/// old generation that no pointer names, after the prune of a commit listed it and before it
/// removes it: the removal is refused, and the file stays. Break: a removal that opens the
/// directory with a mount crossed.
#[test]
fn a_mount_after_the_listing_of_a_prune_keeps_its_file() {
    in_a_namespace(
        "self_signed::tests::mounts::a_mount_after_the_listing_of_a_prune_keeps_its_file",
        "077",
        || {
            let root = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let (store, _) = Store::open(root.path()).unwrap();
            commit(&store, 1, &key, A);
            let old = store_of(root.path()).join("0d01");
            std::fs::create_dir(&old).unwrap();
            std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).unwrap();
            let outside = sentinel(0o700);
            let (reached, release) = store.faults().pause(Step::List);
            let committing = {
                let store = store.clone();
                std::thread::spawn(move || {
                    let key = rcgen::KeyPair::generate().unwrap();
                    commit(&store, 2, &key, B);
                })
            };
            reached.recv_timeout(AT_MOST).unwrap();
            bind(outside.path(), &old);
            release.send(()).unwrap();
            joined(committing);
            assert_eq!(
                std::fs::read_to_string(old.join("kept")).unwrap(),
                "kept",
                "after the prune"
            );
            unbind(&old);
            assert_eq!(
                std::fs::read_to_string(outside.path().join("kept")).unwrap(),
                "kept"
            );
        },
    );
}

/// The words of a system with no `openat2`, or one whose filter of system calls refuses it.
const NO_BENEATH: &str = "the system has no openat2, or a filter of system calls refuses it";

/// A start whose open of `pki/` with no mount crossed gives `ENOSYS` or `EPERM` fails with the
/// words that name `openat2`. Break: `EPERM` taken for another failure.
#[test]
fn a_start_with_no_openat2_says_so() {
    for errno in [Errno::NOSYS, Errno::PERM] {
        let root = tempfile::tempdir().unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let (store, _) = Store::open(root.path()).unwrap();
        commit(&store, 1, &key, A);
        drop(store);
        let faults = Faults::default();
        faults.refuse_beneath("pki", 0, errno);
        let answer = Store::open_with_faults(root.path(), LOCK_BOUND, faults).map(drop);
        assert!(
            matches!(&answer, Err(StoreError::Failed { detail, .. }) if detail.contains(NO_BENEATH)),
            "{errno:?}: {answer:?}"
        );
    }
}

/// An old generation that a listing cannot open with no mount crossed, for `ENOSYS` or `EPERM`,
/// is left with its own reason, and one that the removal alone cannot open so stays, with a
/// warning in those words. Break: `EPERM` taken for another failure.
#[test]
fn a_listing_and_a_removal_with_no_openat2_leave_the_generation() {
    for errno in [Errno::NOSYS, Errno::PERM] {
        for skip in [0, 1] {
            let root = tempfile::tempdir().unwrap();
            let key = rcgen::KeyPair::generate().unwrap();
            let (store, _) = Store::open(root.path()).unwrap();
            commit(&store, 1, &key, A);
            drop(store);
            let old = store_of(root.path()).join("0b01");
            std::fs::create_dir(&old).unwrap();
            std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).unwrap();
            let faults = Faults::default();
            faults.refuse_beneath("0b01", skip, errno);
            let mut opened = None;
            let logged = crate::outbound_ways::tests::logged(|| {
                opened = Some(
                    Store::open_with_faults(root.path(), LOCK_BOUND, faults)
                        .unwrap()
                        .1,
                );
            });
            let opened = opened.unwrap();
            assert!(old.exists(), "{errno:?} {skip}");
            assert!(
                opened.removed.is_empty(),
                "{errno:?} {skip}: {:?}",
                opened.removed
            );
            match skip {
                0 => assert!(
                    opened
                        .left
                        .iter()
                        .any(|(name, why)| name == "0b01" && why.contains("openat2")),
                    "{errno:?}: {:?}",
                    opened.left
                ),
                _ => assert!(logged.contains(NO_BENEATH), "{errno:?}: {logged}"),
            }
        }
    }
}
