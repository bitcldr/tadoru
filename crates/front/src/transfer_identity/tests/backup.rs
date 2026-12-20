//! A backup of the client identity beside a make: the hold of its lock against a replace, a
//! restore that keeps the pin, and an old key that a failed clean-up leaves for a backup to carry.
//! The tests that stop a backup at a point of its copy need a build with debug assertions, which
//! alone has the points.

use std::sync::mpsc;

use super::*;
use tadoru_core::Revision;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(10);

fn passphrase() -> tadoru_core::Secret {
    tadoru_core::Secret::new("a long enough passphrase")
}

/// What a backup beside a running server copies, with its running revision 1 of one file, which a
/// backup carries before its rename.
fn what(root: &Path) -> state::backup::What {
    state::prune_lock::PruneLock::make(root).unwrap();
    std::fs::create_dir_all(root.join("generations/1")).unwrap();
    std::fs::write(root.join("generations/1/server.toml"), "max_retries = 4\n").unwrap();
    state::backup::What {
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
    }
}

/// Back the state root `root` up into `archive`, as `tadoru backup` does beside a running server.
fn back_up(root: &Path, archive: &Path) -> state::backup::Backed {
    state::backup::write(&what(root), archive).unwrap()
}

/// A new state root with `archive` restored into it.
fn restored(archive: &Path) -> tempfile::TempDir {
    let target = tempfile::tempdir().unwrap();
    let staged = state::backup::stage(archive, "0.1.0", Some(&passphrase())).unwrap();
    let pinned = state::backup::PinnedRoot::open(target.path()).unwrap();
    state::backup::put_in_place(&staged, &pinned).unwrap();
    target
}

/// The paths of the store of the identity in the manifest of `backed`.
fn archived(backed: &state::backup::Backed) -> Vec<String> {
    let mut paths: Vec<String> = backed
        .manifest
        .entries
        .iter()
        .filter_map(|entry| entry.path.strip_prefix("pki/transfer-client").ok())
        .map(|path| path.display().to_string())
        .collect();
    paths.sort();
    paths
}

fn whole(serial: &str) -> Vec<String> {
    let mut paths = vec![
        String::from("current"),
        format!("{serial}/chain.pem"),
        format!("{serial}/key.pem"),
    ];
    paths.sort();
    paths
}

/// A restore onto a new machine brings back `current` with its generation and the modes of a
/// secret, and the identity reads there with the same pin. No archive holds the lock.
#[test]
fn a_restore_onto_a_new_root_keeps_the_pin() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let backed = back_up(root.path(), &archive);
    assert_eq!(archived(&backed), whole(&made.serial));
    let target = restored(&archive);
    let store = store_of(target.path());
    assert_eq!(mode(&store), 0o700);
    assert_eq!(mode(&store.join(&made.serial).join("key.pem")), 0o600);
    let again = open(target.path());
    let read = ready(&again);
    assert_eq!(pin(&read), pin(&made));
    assert_eq!(read.certificate, made.certificate);
}

#[cfg(debug_assertions)]
/// A backup paused at its first read of the store, while a replace waits for the flock that the
/// backup holds shared. The archive holds the identity of before, whole, and a restore of it serves
/// that pin. Then the replace ends with its new pin. Break: no hold, or a hold let go before the
/// last read: the replace runs in the pause, and the archive holds a part of each generation.
#[test]
fn a_backup_during_a_replace_holds_the_old_generation_whole() {
    use state::backup::self_signed::hooks::{Point, run_at};
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    let locked = identity.store().unwrap().faults().tell_locked();
    let (spawned, replace) = mpsc::channel();
    let hook = identity.clone();
    let mut started = false;
    run_at(Some(Box::new(move |point: Point<'_>| {
        let Point::Reading(path) = point else {
            return;
        };
        if started || !path.starts_with("pki/transfer-client") {
            return;
        }
        started = true;
        let identity = hook.clone();
        spawned
            .send(std::thread::spawn(move || identity.make(None, true)))
            .unwrap();
        // The replace found the flock held, so it waits for this backup.
        locked.recv_timeout(AT_MOST).unwrap();
    })));
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let backed = back_up(root.path(), &archive);
    run_at(None);
    assert_eq!(archived(&backed), whole(&first.serial));
    let made = replace
        .recv_timeout(AT_MOST)
        .unwrap()
        .join()
        .unwrap()
        .unwrap();
    assert_ne!(pin(&made.identity), pin(&first));
    let target = restored(&archive);
    assert_eq!(pin(&ready(&open(target.path()))), pin(&first));
}

/// A replace that holds the flock, paused before its rename, while a backup waits for the flock.
/// The backup holds the new identity, whole, and not the old one, which the replace removed before
/// it let the flock go. Break: a backup that takes no hold, which copies the store mid-make.
#[test]
fn a_backup_that_waits_for_a_replace_holds_the_new_generation_whole() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    let (reached, release) = identity.store().unwrap().faults().pause(Step::StagePointer);
    let replacing = {
        let identity = identity.clone();
        std::thread::spawn(move || identity.make(None, true))
    };
    reached.recv_timeout(AT_MOST).unwrap();
    let (waits, waiting) = mpsc::channel();
    let path = root.path().to_path_buf();
    let backing = std::thread::spawn(move || {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("archive.tar.gz");
        let backed = state::backup::write_reporting(&what(&path), &archive, &mut |lock| {
            waits.send(lock.to_path_buf()).unwrap();
        })
        .unwrap();
        (archived(&backed), restored(&archive))
    });
    let lock = waiting.recv_timeout(AT_MOST).unwrap();
    assert_eq!(lock, store_of(root.path()).join("lock"));
    release.send(()).unwrap();
    let made = replacing.join().unwrap().unwrap();
    let (paths, target) = backing.join().unwrap();
    assert_eq!(paths, whole(&made.identity.serial));
    assert_ne!(pin(&made.identity), pin(&first));
    assert_eq!(pin(&ready(&open(target.path()))), pin(&made.identity));
}

/// A replace whose removal of the old directory fails still commits, warns that the old key stays
/// on the disk and goes into each backup, and a backup then carries it. The next start removes it.
/// A removal whose sync fails warns that it may come back. Break: a prune that says nothing, or one
/// whose failure fails the replace after the rename.
#[test]
fn a_failed_clean_up_leaves_the_old_key_for_a_backup_and_says_so() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    identity
        .store()
        .unwrap()
        .faults()
        .strike(Step::Remove, Fault::Fail, None);
    let mut made = None;
    let logged = crate::outbound_ways::tests::logged(|| made = Some(identity.make(None, true)));
    let made = made.unwrap().unwrap();
    assert!(
        logged.contains("an old generation of the client identity of transfers stays until the next commit or start, and until then its key stays on the disk and goes into each backup"),
        "{logged}"
    );
    let mut both = vec![first.serial.clone(), made.identity.serial.clone()];
    both.sort();
    assert_eq!(generations(root.path()), both);
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let backed = back_up(root.path(), &archive);
    assert!(
        archived(&backed).contains(&format!("{}/key.pem", first.serial)),
        "the backup carries the old key until a clean-up works"
    );
    identity.store().unwrap().faults().clear();
    drop(identity);
    let again = open(root.path());
    assert_eq!(pin(&ready(&again)), pin(&made.identity));
    assert_eq!(generations(root.path()), vec![made.identity.serial.clone()]);
    again
        .store()
        .unwrap()
        .faults()
        .strike(Step::SyncRemoval, Fault::Fail, None);
    let mut third = None;
    let logged = crate::outbound_ways::tests::logged(|| third = Some(again.make(None, true)));
    let third = third.unwrap().unwrap();
    assert!(
        logged.contains("a removal of an old generation may come back after a crash"),
        "{logged}"
    );
    assert_eq!(
        generations(root.path()),
        vec![third.identity.serial.clone()]
    );
}
