//! A backup of the store beside the changes of the store: the hold of its lock against a commit
//! and its prune, a lock replaced while a change waits or while a backup copies, and an unresolved
//! store. The tests that stop a backup at a point
//! of its copy need a build with debug assertions, which alone has the points.

use super::*;
use tadoru_core::Revision;

/// The passphrase of the backups of these tests.
fn passphrase() -> tadoru_core::Secret {
    tadoru_core::Secret::new("a long enough passphrase")
}

/// Back the state root `root` up into `archive`, as `tadoru backup` does beside a running server,
/// with its running revision 1 of one file, which a backup carries before its rename.
fn back_up(root: &Path, archive: &Path) -> Result<state::backup::Backed, state::StoreError> {
    state::prune_lock::PruneLock::make(root).unwrap();
    std::fs::create_dir_all(root.join("generations/1")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    let what = state::backup::What {
        state_root: root.to_path_buf(),
        carry: state::backup::Carry::These(vec![state::backup::Wanted {
            revision: Revision::new(1),
            files: vec![std::path::PathBuf::from("server.toml")],
        }]),
        telemetry: false,
        passphrase: Some(passphrase()),
        revision: Revision::new(1),
        version: String::from("0.1.0"),
        witness: false,
    };
    state::backup::write(&what, archive)
}

/// A new state root with `archive` restored into it.
fn restored(archive: &Path) -> tempfile::TempDir {
    let target = tempfile::tempdir().unwrap();
    let staged = state::backup::stage(archive, "0.1.0", Some(&passphrase())).unwrap();
    let pinned = state::backup::PinnedRoot::open(target.path()).unwrap();
    state::backup::put_in_place(&staged, &pinned).unwrap();
    target
}

#[cfg(debug_assertions)]
/// The paths of the store in the manifest of `backed`.
fn archived(backed: &state::backup::Backed) -> Vec<String> {
    backed
        .manifest
        .entries
        .iter()
        .filter_map(|entry| entry.path.strip_prefix("pki/self-signed").ok())
        .map(|path| path.display().to_string())
        .collect()
}

#[cfg(debug_assertions)]
/// Whether a shared hold, as a backup's, holds the flock of `lock`, and no exclusive one, as a
/// change's: an exclusive try of a new descriptor fails, and a shared one passes. So a change that
/// took the lock as soon as the backup let it go does not pass for the backup.
fn held(lock: &Path) -> bool {
    let exclusive = std::fs::File::open(lock).unwrap();
    let shared = std::fs::File::open(lock).unwrap();
    rustix::fs::flock(&exclusive, FlockOperation::NonBlockingLockExclusive)
        == Err(Errno::WOULDBLOCK)
        && rustix::fs::flock(&shared, FlockOperation::NonBlockingLockShared).is_ok()
}

#[cfg(debug_assertions)]
/// A backup paused after its listing, while a commit of C runs and its prune would remove A. The
/// commit waits for the backup, which holds the lock from its listing to its last read. The archive
/// holds the store as it was, and no lock: a restore of it serves B, keeps A, and the start removes
/// C, which nothing named, and makes the lock again. Then the commit ends: C serves, and A is gone.
/// Break: no hold, or a hold taken after the listing, or let go before the last read. The commit
/// then runs in the pause, removes A, and the backup fails to read it, or a probe finds the lock
/// free.
#[test]
fn a_backup_paused_after_its_listing_holds_a_commit_and_its_prune_off() {
    use state::backup::self_signed::hooks::{Point, run_at};
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    drop(commit(&store, 2, &key, B));
    let (key_c, chain_c) = pair(&key, C);
    let mut c = Some(
        store
            .write(store.stamp(3).unwrap(), &key_c, &chain_c)
            .unwrap(),
    );
    let lock = store_of(root.path()).join(LOCK);
    let (finished, result) = mpsc::channel();
    let (spawned, writer) = mpsc::channel();
    let (probed, probes) = mpsc::channel();
    let (hook_store, probe) = (store.clone(), lock.clone());
    run_at(Some(Box::new(move |point: Point<'_>| {
        if matches!(point, Point::Pki | Point::Store | Point::Opening(_)) {
            return;
        }
        probed.send(held(&probe)).unwrap();
        // Only at the first read: a drop of C at another point would wait for the lock on the
        // thread of the backup that holds it.
        if point == Point::Listing {
            return;
        }
        let Some(c) = c.take() else {
            return;
        };
        let locked = hook_store.faults().tell_locked();
        let (store, finished) = (hook_store.clone(), finished.clone());
        spawned
            .send(std::thread::spawn(move || {
                let committed = store
                    .commit(&c)
                    .map(|generation| generation.serial.to_string());
                finished.send(committed).unwrap();
            }))
            .unwrap();
        locked
            .recv_timeout(AT_MOST)
            .expect("the commit waits for the lock that the backup holds");
    })));
    let archives = tempfile::tempdir().unwrap();
    let archive = archives.path().join("archive.tar.gz");
    let backed = back_up(root.path(), &archive);
    run_at(None);
    let backed = backed.unwrap();
    let probes: Vec<bool> = probes.try_iter().collect();
    // The listing and the reads of two generations, C and `current`.
    assert_eq!(probes, vec![true; 8], "the lock is held at each point");
    let committed = result.recv_timeout(AT_MOST).expect("the commit ends");
    writer.recv().unwrap().join().unwrap();
    assert_eq!(committed.unwrap(), "0c01");
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0b01\n"));
    assert!(
        !store_of(root.path()).join("0a01").exists(),
        "the prune removed A"
    );
    let mut files = vec![String::from("current")];
    for serial in ["0a01", "0b01", "0c01"] {
        files.extend(["chain.pem", "key.pem"].map(|file| format!("{serial}/{file}")));
    }
    files.sort();
    assert_eq!(archived(&backed), files);
    let target = restored(&archive);
    assert!(!store_of(target.path()).join(LOCK).exists());
    let (serving, previous, _, removed) = opened(target.path());
    assert_eq!(
        (serving.as_deref(), previous.as_deref()),
        (Some("0b01"), Some("0a01"))
    );
    assert_eq!(removed, vec![String::from("0c01")]);
    assert!(
        store_of(target.path()).join(LOCK).exists(),
        "the start makes the lock"
    );
}

/// A change that waited for its lock, while another file took the name, opens the name again and
/// waits for the hold of that file too, as a backup takes it: it does not change the store through
/// the inode that it locked first. Break: no check of the name after the wait.
#[test]
fn a_change_that_waited_while_the_lock_was_replaced_waits_for_the_new_one() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let lock = store_of(root.path()).join(LOCK);
    let first = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&first, FlockOperation::LockExclusive).unwrap();
    let locked = store.faults().tell_locked();
    let (finished, result) = mpsc::channel();
    let writer = {
        let store = store.clone();
        let (key_b, chain_b) = pair(&key, B);
        std::thread::spawn(move || {
            let written = store.write(store.stamp(2).unwrap(), &key_b, &chain_b);
            finished.send(written).unwrap();
        })
    };
    locked.recv_timeout(AT_MOST).expect("the change waits");
    // Another file under the name, held shared, as a backup holds it.
    let fresh = store_of(root.path()).join("lock.fresh");
    std::fs::write(&fresh, "").unwrap();
    std::fs::rename(&fresh, &lock).unwrap();
    let second = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&second, FlockOperation::LockShared).unwrap();
    let locked = store.faults().tell_locked();
    drop(first);
    locked
        .recv_timeout(AT_MOST)
        .expect("the change waits for the file under the name");
    assert!(!listing(root.path()).contains(&String::from("0b01/")));
    drop(second);
    let written = result
        .recv_timeout(AT_MOST)
        .expect("the change ends")
        .unwrap();
    writer.join().unwrap();
    assert!(listing(root.path()).contains(&String::from("0b01/")));
    drop(written);
}

/// A backup of an unresolved store carries the `current` that the disk holds, which names the
/// generation of the commit that failed, whole. A restore of it serves that generation, with the
/// one before it kept (`manual/server/backup.md`).
#[test]
fn a_backup_of_an_unresolved_store_restores_the_current_on_the_disk() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let (key_b, chain_b) = pair(&key, B);
    let b = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    store
        .faults()
        .strike(Step::SyncRename, Fault::Fail, Some(1));
    // The first staging is B's, and the second is the restore of A, which fails.
    store
        .faults()
        .strike_after(Step::StagePointer, Fault::Fail, 1, Some(1));
    assert!(matches!(store.commit(&b), Err(CommitError::Unresolved(_))));
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
    let archives = tempfile::tempdir().unwrap();
    let archive = archives.path().join("archive.tar.gz");
    back_up(root.path(), &archive).unwrap();
    let target = restored(&archive);
    let (serving, previous, _, _) = opened(target.path());
    assert_eq!(
        (serving.as_deref(), previous.as_deref()),
        (Some("0b01"), Some("0a01"))
    );
    drop(b);
}

#[cfg(debug_assertions)]
/// A lock replaced after the listing of a backup lets the real writer take the new file and
/// commit C over B while the copy goes on. The backup refuses at its next read, names the lock, and
/// writes no archive. Break: no check of the lock after the hold,
/// and the refusal then comes later, at `current`, with other words.
#[test]
fn a_lock_replaced_while_a_backup_copies_refuses_the_backup() {
    use state::backup::self_signed::hooks::{Point, run_at};
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, B));
    let (key_c, chain_c) = pair(&key, C);
    let mut c = Some(
        store
            .write(store.stamp(2).unwrap(), &key_c, &chain_c)
            .unwrap(),
    );
    let lock = store_of(root.path()).join(LOCK);
    let (finished, result) = mpsc::channel();
    let hook_store = store.clone();
    run_at(Some(Box::new(move |point: Point<'_>| {
        let Point::Reading(_) = point else { return };
        let Some(c) = c.take() else { return };
        let fresh = lock.with_extension("fresh");
        std::fs::write(&fresh, "").unwrap();
        std::fs::rename(&fresh, &lock).unwrap();
        let (store, finished) = (hook_store.clone(), finished.clone());
        std::thread::spawn(move || {
            let committed = store
                .commit(&c)
                .map(|generation| generation.serial.to_string());
            finished.send(committed).unwrap();
        });
        // The new file is free, so the commit runs while the backup holds the old one.
        let committed = result.recv_timeout(AT_MOST).expect("the commit ends");
        assert_eq!(committed.unwrap(), "0c01");
    })));
    let archives = tempfile::tempdir().unwrap();
    let archive = archives.path().join("archive.tar.gz");
    let backed = back_up(root.path(), &archive);
    run_at(None);
    let refused = backed.expect_err("the lock was replaced");
    assert!(
        refused
            .to_string()
            .contains("pki/self-signed/lock: changed while the backup copied"),
        "{refused}"
    );
    assert!(!archive.exists());
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0b01\n"));
}
