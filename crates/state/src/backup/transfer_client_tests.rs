//! A backup holds the lock of the store of the client identity of transfers shared, from the
//! listing of the store to its last read, as it holds the store of the certificate that the node
//! makes, one store after the other, and leaves each lock out of the archive.

use std::sync::mpsc;

use super::hooks::{self, Point};
use super::{DIRECTORY, LOCK, Server, TRANSFER_CLIENT};
use crate::backup::tests::a_server;
use crate::backup::{Backed, Carry, What, write};
use crate::error::StoreError;
use std::path::{Path, PathBuf};

/// A store named `directory` under the state root of `what`: `current`, one generation and the
/// lock.
fn a_store(what: &What, directory: &str) -> PathBuf {
    let store = what.state_root.join("pki").join(directory);
    std::fs::create_dir_all(store.join("0a01")).unwrap();
    std::fs::write(store.join("0a01").join("key.pem"), "key 0a01").unwrap();
    std::fs::write(store.join("0a01").join("chain.pem"), "chain 0a01").unwrap();
    std::fs::write(store.join("current"), "0a01\n").unwrap();
    std::fs::write(store.join(LOCK), "").unwrap();
    store
}

/// Whether a shared hold, as the backup's, holds the flock of `lock`, and no exclusive one.
fn held(lock: &Path) -> bool {
    use rustix::fs::FlockOperation;
    let shared = std::fs::File::open(lock).unwrap();
    !free(lock) && rustix::fs::flock(&shared, FlockOperation::NonBlockingLockShared).is_ok()
}

/// Whether no hold at all holds the flock of `lock`: an exclusive try of a new descriptor passes.
/// It lets the lock go with an unlock, so no copy of the descriptor in a child of another test keeps
/// it for the next look.
fn free(lock: &Path) -> bool {
    use rustix::fs::FlockOperation;
    let exclusive = std::fs::File::open(lock).unwrap();
    match rustix::fs::flock(&exclusive, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            rustix::fs::flock(&exclusive, FlockOperation::Unlock).unwrap();
            true
        }
        Err(error) => {
            assert_eq!(error, rustix::io::Errno::WOULDBLOCK);
            false
        }
    }
}

/// The paths of the archive under `pki/`.
fn carried(backed: &Backed) -> Vec<String> {
    backed
        .manifest
        .entries
        .iter()
        .filter(|entry| entry.path.starts_with("pki"))
        .map(|entry| entry.path.display().to_string())
        .collect()
}

/// The paths of a store of [`a_store`] named `directory`, in the order that the backup reads them.
fn the_store(directory: &str) -> Vec<String> {
    ["0a01/chain.pem", "0a01/key.pem", "current"]
        .iter()
        .map(|file| format!("pki/{directory}/{file}"))
        .collect()
}

/// The hold of the lock of the identity covers its listing and each read, and goes with the
/// backup, which carries each file of the store once and no lock. Breaks: no hold of this store,
/// or a hold let go before its last read, or the lock in the archive.
#[test]
fn the_lock_of_the_identity_is_held_from_its_listing_to_its_last_read() {
    let (dir, what) = a_server();
    let store = a_store(&what, TRANSFER_CLIENT);
    let lock = store.join(LOCK);
    std::fs::write(store.join("0a01").join("lock"), "a file of a generation").unwrap();
    let (told, points) = mpsc::channel();
    let probe = lock.clone();
    hooks::run_at(Some(Box::new(move |point: Point<'_>| {
        let named = match point {
            Point::Pki | Point::Store | Point::Opening(_) => return,
            Point::Listing => String::from("listing"),
            Point::Reading(path) => path.display().to_string(),
        };
        told.send((named, held(&probe))).unwrap();
    })));
    let backed = write(&what, &dir.path().join("archive.tar.gz"));
    hooks::run_at(None);
    let backed = backed.unwrap();
    let points: Vec<(String, bool)> = points.try_iter().collect();
    let mut files = the_store(TRANSFER_CLIENT);
    files.push(format!("pki/{TRANSFER_CLIENT}/0a01/lock"));
    files.sort();
    let mut expected = vec![(String::from("listing"), true)];
    expected.extend(files.iter().map(|file| (file.clone(), true)));
    assert_eq!(points, expected);
    crate::free_lock::await_free(&lock);
    assert!(!held(&lock), "the backup let the lock go");
    assert_eq!(carried(&backed), files);
}

/// A store of the identity with no lock file is refused beside a running server, in the words of
/// its own store, and nothing is written. With the lock of the state root no server runs, and the
/// store goes in without it.
#[test]
fn a_store_of_the_identity_with_no_lock_is_refused_beside_a_running_server() {
    let (dir, mut what) = a_server();
    let store = a_store(&what, TRANSFER_CLIENT);
    std::fs::remove_file(store.join(LOCK)).unwrap();
    let offline = write(&what, &dir.path().join("offline.tar.gz")).unwrap();
    assert_eq!(carried(&offline), the_store(TRANSFER_CLIENT));
    what.carry = Carry::These(Vec::new());
    let archive = dir.path().join("online.tar.gz");
    let refused = write(&what, &archive).expect_err("no lock beside a server");
    assert!(
        refused.to_string().contains(
            "pki/transfer-client/lock: is missing, so nothing holds the store of the client \
             identity of transfers still"
        ),
        "{refused}"
    );
    assert!(!archive.exists());
    assert!(!store.join(LOCK).exists(), "a backup makes no lock");
}

/// A name in `pki/` that spells the store of the identity in another case is the store, where the
/// volume ignores case, or a directory of its own that the archive does not carry, which the copy
/// names among the names left out of that store and not of the other. Break: compare the name of
/// the store exactly, which carries the other directory as a loose part of `pki/`.
#[test]
fn a_name_of_the_identity_in_another_case_is_the_store_or_is_left_out() {
    let (dir, what) = a_server();
    let store = a_store(&what, TRANSFER_CLIENT);
    a_store(&what, DIRECTORY);
    let alias = what.state_root.join("pki/Transfer-Client");
    std::fs::create_dir_all(&alias).unwrap();
    std::fs::write(alias.join("x"), "beside").unwrap();
    let same = {
        use std::os::unix::fs::MetadataExt as _;
        let (a, b) = (
            std::fs::metadata(&alias).unwrap(),
            std::fs::metadata(&store).unwrap(),
        );
        (a.dev(), a.ino()) == (b.dev(), b.ino())
    };
    let backed = write(&what, &dir.path().join("archive.tar.gz")).unwrap();
    let mut files = the_store(DIRECTORY);
    files.extend(the_store(TRANSFER_CLIENT));
    if same {
        files.push(format!("pki/{TRANSFER_CLIENT}/x"));
    }
    files.sort();
    let mut archived = carried(&backed);
    archived.sort();
    assert_eq!(archived, files);
    assert!(backed.self_signed_left_out.is_empty());
    match same {
        true => assert!(backed.transfer_client_left_out.is_empty()),
        false => assert_eq!(backed.transfer_client_left_out, vec![alias.clone()]),
    }
    let copied = super::copy(
        &what.state_root,
        Server::Stopped,
        &mut |_| {},
        &mut |_, _| Ok(()),
    )
    .unwrap();
    assert!(copied.left_out.is_empty());
    match same {
        true => assert!(copied.transfer_client_left_out.is_empty()),
        false => assert_eq!(copied.transfer_client_left_out, vec![alias]),
    }
}

/// A swap of the store of the identity, or of the directory of its generation, after its listing
/// refuses the backup in the words of its own store, and no archive is written. Break: check only
/// the store of the certificate that the node makes.
#[test]
fn a_swap_of_the_identity_after_its_listing_refuses_the_backup() {
    for swap in ["pki/transfer-client", "pki/transfer-client/0a01"] {
        let (dir, what) = a_server();
        a_store(&what, TRANSFER_CLIENT);
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("key.pem"), "outside").unwrap();
        let at = what.state_root.join(swap);
        let mut done = false;
        hooks::run_at(Some(Box::new(move |point: Point<'_>| {
            if matches!(point, Point::Reading(_)) && !done {
                done = true;
                let mut aside = at.clone().into_os_string();
                aside.push(".aside");
                std::fs::rename(&at, &aside).unwrap();
                std::os::unix::fs::symlink(&outside, &at).unwrap();
            }
        })));
        let archive = dir.path().join("swapped.tar.gz");
        let refused = write(&what, &archive);
        hooks::run_at(None);
        let refused: StoreError = refused.expect_err(swap);
        assert!(
            refused
                .to_string()
                .contains("changed while the backup copied the client identity of transfers"),
            "{swap}: {refused}"
        );
        assert!(!archive.exists(), "{swap}");
    }
}

/// The two holds come one after the other: while the backup copies one store, the lock of the
/// other is free, so a change of the other store does not wait for the whole copy of both. Break:
/// take both holds before the first listing.
#[test]
fn the_two_holds_come_one_after_the_other() {
    let (dir, what) = a_server();
    let signed = a_store(&what, DIRECTORY).join(LOCK);
    let client = a_store(&what, TRANSFER_CLIENT).join(LOCK);
    let (told, points) = mpsc::channel();
    let (probe_signed, probe_client) = (signed.clone(), client.clone());
    hooks::run_at(Some(Box::new(move |point: Point<'_>| {
        let Point::Reading(path) = point else {
            return;
        };
        let store = path.components().nth(1).unwrap().as_os_str().to_owned();
        if store == TRANSFER_CLIENT {
            // The backup let this one go right before it took the other.
            crate::free_lock::await_free(&probe_signed);
        }
        told.send((
            store.into_string().unwrap(),
            held(&probe_signed),
            free(&probe_signed),
            held(&probe_client),
            free(&probe_client),
        ))
        .unwrap();
    })));
    let backed = write(&what, &dir.path().join("archive.tar.gz"));
    hooks::run_at(None);
    backed.unwrap();
    let points: Vec<_> = points.try_iter().collect();
    let mut expected = vec![(String::from(DIRECTORY), true, false, false, true); 3];
    expected.extend(vec![
        (
            String::from(TRANSFER_CLIENT),
            false,
            true,
            true,
            false
        );
        3
    ]);
    assert_eq!(points, expected);
    crate::free_lock::await_free(&signed);
    crate::free_lock::await_free(&client);
    assert!(free(&signed) && free(&client), "the backup let both go");
}
