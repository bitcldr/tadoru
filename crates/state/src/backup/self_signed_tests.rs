//! A backup holds the lock of the store of the certificate that the node makes shared, from the
//! listing of the store to its last read, reads it through the descriptors of the listing, and
//! leaves the lock out of the archive (task 16a of `11-console-parity/07-web-service.md`, review
//! SS-P-003 and the plan pass BL-P).

use std::sync::mpsc;
use std::time::Duration;

use super::self_signed::hooks::{self, Point};
use super::tests::{a_server, placed};
use super::*;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(10);

/// The store under the state root of `what`: `current`, two generations and the lock.
fn a_store(what: &What) -> PathBuf {
    let store = what.state_root.join("pki").join(self_signed::DIRECTORY);
    for serial in ["0a01", "0b01"] {
        std::fs::create_dir_all(store.join(serial)).unwrap();
        std::fs::write(store.join(serial).join("key.pem"), format!("key {serial}")).unwrap();
        std::fs::write(
            store.join(serial).join("chain.pem"),
            format!("chain {serial}"),
        )
        .unwrap();
    }
    std::fs::write(store.join("current"), "0b01\n0a01\n").unwrap();
    std::fs::write(store.join(self_signed::LOCK), "").unwrap();
    store
}

/// Whether a shared hold, as the backup's, holds the flock of `lock`, and no exclusive one: an
/// exclusive try of a new descriptor fails, and a shared one passes.
fn held(lock: &Path) -> bool {
    use rustix::fs::FlockOperation;
    let exclusive = std::fs::File::open(lock).unwrap();
    let shared = std::fs::File::open(lock).unwrap();
    rustix::fs::flock(&exclusive, FlockOperation::NonBlockingLockExclusive)
        == Err(rustix::io::Errno::WOULDBLOCK)
        && rustix::fs::flock(&shared, FlockOperation::NonBlockingLockShared).is_ok()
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

/// The paths of the store, in the order that the backup reads them.
fn the_store() -> Vec<String> {
    [
        "0a01/chain.pem",
        "0a01/key.pem",
        "0b01/chain.pem",
        "0b01/key.pem",
        "current",
    ]
    .iter()
    .map(|file| format!("pki/self-signed/{file}"))
    .collect()
}

/// The hold covers the listing and each read, the last one included, and goes with the backup.
/// The archive carries each file of the store once and no lock, also not one spelled in another
/// case at the top of the store, while a file of that name deeper in goes in. Breaks: take the
/// lock after the listing, let it go before the last read, carry the lock, or compare its name
/// exactly.
#[test]
fn the_lock_is_held_from_the_listing_to_the_last_read_and_no_archive_holds_it() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let lock = store.join(self_signed::LOCK);
    // On a volume that ignores case this is the lock itself.
    std::fs::write(store.join("LOCK"), "").unwrap();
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
    let mut expected = vec![(String::from("listing"), true)];
    let mut files = the_store();
    files.push(String::from("pki/self-signed/0a01/lock"));
    files.sort();
    expected.extend(files.iter().map(|file| (file.clone(), true)));
    assert_eq!(points, expected);
    assert!(!held(&lock), "the backup let the lock go");
    assert_eq!(carried(&backed), files);
}

/// A store with no lock file is refused beside a running server, which makes it, and nothing is
/// written. With the lock of the state root no server runs, and the store goes in without it.
#[test]
fn a_store_with_no_lock_is_refused_beside_a_running_server_and_goes_in_offline() {
    let (dir, mut what) = a_server();
    let store = a_store(&what);
    std::fs::remove_file(store.join(self_signed::LOCK)).unwrap();
    let offline = write(&what, &dir.path().join("offline.tar.gz")).unwrap();
    assert_eq!(carried(&offline), the_store());
    what.carry = Carry::These(Vec::new());
    let archive = dir.path().join("online.tar.gz");
    let refused = write(&what, &archive).expect_err("no lock beside a server");
    assert!(
        refused
            .to_string()
            .contains("pki/self-signed/lock: is missing, so nothing holds the store"),
        "{refused}"
    );
    assert!(!archive.exists());
    assert!(
        !store.join(self_signed::LOCK).exists(),
        "a backup makes no lock"
    );
}

/// A link at the lock is refused.
#[test]
fn a_link_at_the_lock_is_refused() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, "").unwrap();
    std::fs::remove_file(store.join(self_signed::LOCK)).unwrap();
    std::os::unix::fs::symlink(&target, store.join(self_signed::LOCK)).unwrap();
    let refused = write(&what, &dir.path().join("archive.tar.gz")).expect_err("a link");
    assert!(refused.to_string().contains("is a link"), "{refused}");
}

/// Swap `at` for what `put` makes, at the first read of the store, during the backup of `what`.
fn swapped(what: &What, at: PathBuf, put: impl Fn(&Path) + 'static) -> Result<Backed, StoreError> {
    let mut done = false;
    hooks::run_at(Some(Box::new(move |point: Point<'_>| {
        if matches!(point, Point::Reading(_)) && !done {
            done = true;
            let mut aside = at.clone().into_os_string();
            aside.push(".aside");
            std::fs::rename(&at, &aside).unwrap();
            put(&at);
        }
    })));
    let archive = what.state_root.with_file_name("swapped.tar.gz");
    let backed = write(what, &archive);
    hooks::run_at(None);
    if backed.is_err() {
        assert!(!archive.exists());
    }
    backed
}

/// A swap of `pki/`, of the store, or of the directory of a generation after the listing refuses
/// the backup, which writes no archive. Break: check only the path of the store, or none.
#[test]
fn a_swap_after_the_listing_refuses_the_backup() {
    for swap in ["pki", "pki/self-signed", "pki/self-signed/0a01"] {
        let (dir, what) = a_server();
        a_store(&what);
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("key.pem"), "outside").unwrap();
        let refused = swapped(&what, what.state_root.join(swap), move |at| {
            std::os::unix::fs::symlink(&outside, at).unwrap();
        })
        .expect_err(swap);
        assert!(
            refused
                .to_string()
                .contains("changed while the backup copied"),
            "{swap}: {refused}"
        );
    }
}

/// The reads go through the descriptors that the listing opened: a generation swapped for a link
/// after the listing and put back before the end reads as it was, and nothing of the link's
/// target goes in. Break: read by the path.
#[test]
fn the_reads_go_through_the_descriptors_of_the_listing() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    for file in ["key.pem", "chain.pem"] {
        std::fs::write(outside.join(file), "outside").unwrap();
    }
    let generation = store.join("0a01");
    let aside = store.join("0a01.aside");
    hooks::run_at(Some(Box::new(move |point: Point<'_>| {
        let Point::Reading(path) = point else { return };
        if path.ends_with("0a01/chain.pem") {
            std::fs::rename(&generation, &aside).unwrap();
            std::os::unix::fs::symlink(&outside, &generation).unwrap();
        }
        if path.ends_with("current") {
            std::fs::remove_file(&generation).unwrap();
            std::fs::rename(&aside, &generation).unwrap();
        }
    })));
    let archive = dir.path().join("archive.tar.gz");
    let backed = write(&what, &archive);
    hooks::run_at(None);
    backed.unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.path().join("restored");
    placed(&staged, &target).unwrap();
    let restored = target.join("pki/self-signed/0a01");
    assert_eq!(
        std::fs::read(restored.join("key.pem")).unwrap(),
        b"key 0a01"
    );
    assert_eq!(
        std::fs::read(restored.join("chain.pem")).unwrap(),
        b"chain 0a01"
    );
}

/// A backup waits for a change that holds the lock, tells its caller once before the wait with the
/// path of the lock, and writes its archive after the change lets go. Break: take the lock with
/// no wait, or say nothing.
#[test]
fn a_backup_waits_for_a_change_and_says_so() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let lock = store.join(self_signed::LOCK);
    let change = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&change, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let (told, waits) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let backup = {
        let (what, archive) = (what.clone(), archive.clone());
        std::thread::spawn(move || {
            let backed = write_reporting(&what, &archive, &mut |path| {
                told.send(path.to_path_buf()).unwrap();
            });
            finished.send(backed.map(|_| ())).unwrap();
        })
    };
    assert_eq!(waits.recv_timeout(AT_MOST).unwrap(), lock);
    assert!(!archive.exists(), "the backup waits for the change");
    drop(change);
    result.recv_timeout(AT_MOST).unwrap().unwrap();
    backup.join().unwrap();
    assert!(archive.exists());
    assert!(waits.try_recv().is_err(), "it said so once");
}

/// A name in `pki/` that spells the store in another case is skipped by the walk of the secrets.
/// Where it is another directory, the backup leaves it out and says so; where the volume ignores
/// case, it is the store, which goes in once.
#[test]
fn a_name_of_the_store_in_another_case_is_the_store_or_is_left_out() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let alias = what.state_root.join("pki/Self-Signed");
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
    let mut files = the_store();
    if same {
        assert!(backed.self_signed_left_out.is_empty());
        files.push(String::from("pki/self-signed/x"));
        files.sort();
    } else {
        assert_eq!(backed.self_signed_left_out, vec![alias]);
    }
    assert_eq!(carried(&backed), files);
}

/// Replace the file at `at` with another regular file, of other bytes, under the same name.
fn replace(at: &Path) {
    let fresh = at.with_extension("fresh");
    std::fs::write(&fresh, "another file").unwrap();
    std::fs::rename(&fresh, at).unwrap();
}

/// Run `run` at each point of the backup of `what` into `archive`, and answer the backup.
fn backed_with(
    what: &What,
    archive: &Path,
    run: impl FnMut(Point<'_>) + 'static,
) -> Result<Backed, StoreError> {
    hooks::run_at(Some(Box::new(run)));
    let backed = write(what, archive);
    hooks::run_at(None);
    backed
}

/// A file of the store replaced by another regular file between the listing and its read is
/// refused, and so is one replaced after its read, before the end: `current`, a key and a
/// certificate. No archive is written (review BL-X-001). Break: read any regular file under the
/// name, or check only the directories at the end.
#[test]
fn a_file_of_the_store_replaced_after_the_listing_refuses_the_backup() {
    for (file, at_its_read) in [
        ("current", true),
        ("0a01/key.pem", true),
        ("0b01/chain.pem", true),
        ("0a01/chain.pem", false),
    ] {
        let (dir, what) = a_server();
        let store = a_store(&what);
        let target = store.join(file);
        let archive = dir.path().join("archive.tar.gz");
        let mut done = false;
        let refused = backed_with(&what, &archive, move |point| {
            let Point::Reading(path) = point else { return };
            // At its own read, or at the read of `current`, the last, for one already read.
            let now = match at_its_read {
                true => path.ends_with(file),
                false => path.ends_with("current"),
            };
            if now && !done {
                done = true;
                replace(&target);
            }
        })
        .expect_err(file);
        assert!(
            refused
                .to_string()
                .contains("changed while the backup copied"),
            "{file}: {refused}"
        );
        assert!(
            refused.to_string().contains(file),
            "{file}: names the file: {refused}"
        );
        assert!(!archive.exists(), "{file}");
    }
}

/// A key replaced at its read and put back before the next read: the backup reads the file that
/// the listing opened, so the archive holds the key as the listing found it, and at the end the
/// name names that file again (reviews BL-X-001 and BL-Y-001). Break: read the file by its name.
#[test]
fn a_file_swapped_at_its_read_and_back_reads_as_the_listing_found_it() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let key = store.join("0a01/key.pem");
    let aside = store.join("0a01/key.aside");
    let archive = dir.path().join("archive.tar.gz");
    backed_with(&what, &archive, move |point| {
        let Point::Reading(path) = point else { return };
        if path.ends_with("0a01/key.pem") {
            std::fs::rename(&key, &aside).unwrap();
            std::fs::write(&key, "another file").unwrap();
        }
        if path.ends_with("0b01/chain.pem") {
            std::fs::rename(&aside, &key).unwrap();
        }
    })
    .unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.path().join("restored");
    placed(&staged, &target).unwrap();
    assert_eq!(
        std::fs::read(target.join("pki/self-signed/0a01/key.pem")).unwrap(),
        b"key 0a01"
    );
}

/// The inode of `path`.
fn inode(path: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).unwrap().ino()
}

/// Make a new file at `at` with the inode `wanted` where the file system gives it, which it does
/// for an inode that no open file holds on a volume such as ext4. Answers whether it did. The other
/// files that it makes on the way go again.
fn reuse(at: &Path, wanted: u64) -> bool {
    for attempt in 0..64 {
        let fresh = at.with_extension(format!("fresh{attempt}"));
        std::fs::write(&fresh, "0c01\n").unwrap();
        if inode(&fresh) == wanted {
            std::fs::rename(&fresh, at).unwrap();
            return true;
        }
        std::fs::remove_file(&fresh).unwrap();
    }
    std::fs::write(at, "0c01\n").unwrap();
    false
}

/// Whether this process holds open a file that was at `path` and is unlinked: on Linux, a link in
/// `/proc/self/fd` that reads as the path and ` (deleted)`. `None` elsewhere.
fn holds_unlinked(path: &Path) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let wanted = format!("{} (deleted)", path.display());
    Some(
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
            .any(|target| target.as_os_str() == wanted.as_str()),
    )
}

/// `current` unlinked after the listing and made again, which names a generation that the archive
/// does not hold, refuses the backup, also where the file system gives the new file the inode of
/// the old one, as ext4 does for an inode that nothing holds (review BL-Y-001). The backup holds
/// the old file open from its listing, so the old inode stays its own: on Linux the test sees the
/// open file of the unlinked `current`, whether or not another file took the inode meanwhile, so
/// it does not hang on the reuse. Break: let the listed file go after its `stat`, read by the name
/// and compare inodes by number.
#[test]
fn current_unlinked_and_made_again_refuses_the_backup() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let current = store.join("current");
    let original = inode(&current);
    let archive = dir.path().join("archive.tar.gz");
    let (told, seen) = mpsc::channel();
    let mut done = false;
    let refused = backed_with(&what, &archive, move |point| {
        if matches!(point, Point::Reading(_)) && !done {
            done = true;
            std::fs::remove_file(&current).unwrap();
            let held = holds_unlinked(&current);
            let reused = reuse(&current, original);
            told.send((held, reused)).unwrap();
        }
    })
    .expect_err("a current made again");
    assert!(
        refused
            .to_string()
            .contains("current: changed while the backup copied"),
        "{refused}"
    );
    assert!(!archive.exists());
    let (held, reused) = seen.try_recv().unwrap();
    if let Some(held) = held {
        assert!(held, "the backup holds the listed current open");
    }
    assert!(
        !reused || held == Some(false),
        "a held inode went to the new current"
    );
}

/// A generation swapped for another directory between the `stat` of the listing and its open is
/// refused, and nothing of the other directory goes in (review BL-Y-002). Break: no check of the
/// open directory against the `stat`.
#[test]
fn a_generation_swapped_between_its_stat_and_its_open_refuses_the_backup() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let generation = store.join("0a01");
    let aside = store.join("0a01.aside");
    let archive = dir.path().join("archive.tar.gz");
    let mut done = false;
    let refused = backed_with(&what, &archive, move |point| {
        let Point::Opening(path) = point else { return };
        if path.ends_with("0a01") && !done {
            done = true;
            std::fs::rename(&generation, &aside).unwrap();
            std::fs::create_dir(&generation).unwrap();
            for file in ["key.pem", "chain.pem"] {
                std::fs::write(generation.join(file), "planted").unwrap();
            }
        }
    })
    .expect_err("a generation swapped");
    assert!(
        refused
            .to_string()
            .contains("0a01: changed while the backup copied"),
        "{refused}"
    );
    assert!(!archive.exists());
}

/// A lock replaced after the listing holds no change off, so the backup refuses at the next read
/// and names the lock, and writes no archive (review BL-X-002). Break: no check of the lock after
/// the hold.
#[test]
fn a_lock_replaced_after_the_listing_refuses_the_backup() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let lock = store.join(self_signed::LOCK);
    let archive = dir.path().join("archive.tar.gz");
    let mut done = false;
    let refused = backed_with(&what, &archive, move |point| {
        if matches!(point, Point::Reading(_)) && !done {
            done = true;
            replace(&lock);
        }
    })
    .expect_err("a lock replaced");
    assert!(
        refused
            .to_string()
            .contains("pki/self-signed/lock: changed while the backup copied"),
        "{refused}"
    );
    assert!(!archive.exists());
}

/// `pki/` is opened once: swapped for a link to another directory right after its open and put
/// back before the store is opened, so after its listing and its reads, the archive holds the files of `pki/` as they were, and
/// nothing of the other directory (review BL-X-003). Break: list or read `pki/` by its path.
#[test]
fn a_swap_of_pki_and_its_restore_send_no_read_elsewhere() {
    let (dir, what) = a_server();
    a_store(&what);
    let pki = what.state_root.join("pki");
    std::fs::create_dir_all(pki.join("acme")).unwrap();
    std::fs::write(pki.join("acme/account.key"), "inside").unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(outside.join("acme")).unwrap();
    std::fs::write(outside.join("acme/account.key"), "outside").unwrap();
    std::fs::write(outside.join("planted.key"), "outside").unwrap();
    let aside = what.state_root.join("pki.aside");
    let archive = dir.path().join("archive.tar.gz");
    let backed = backed_with(&what, &archive, move |point| match point {
        Point::Pki => {
            std::fs::rename(&pki, &aside).unwrap();
            std::os::unix::fs::symlink(&outside, &pki).unwrap();
        }
        Point::Store => {
            std::fs::remove_file(&pki).unwrap();
            std::fs::rename(&aside, &pki).unwrap();
        }
        _ => {}
    })
    .unwrap();
    let mut files = the_store();
    files.push(String::from("pki/acme/account.key"));
    files.sort();
    let mut found = carried(&backed);
    found.sort();
    assert_eq!(found, files);
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let target = dir.path().join("restored");
    placed(&staged, &target).unwrap();
    assert_eq!(
        std::fs::read(target.join("pki/acme/account.key")).unwrap(),
        b"inside"
    );
}

/// A store that the listing of `pki/` found, and that is gone at its open, refuses the backup,
/// rather than leaving the store out as if it never was (review BL-A-003). Break: copy no store
/// where its open finds none.
#[test]
fn a_store_gone_after_the_listing_of_pki_refuses_the_backup() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let aside = what.state_root.join("pki/self-signed.aside");
    let archive = dir.path().join("archive.tar.gz");
    let refused = backed_with(&what, &archive, move |point| {
        if point == Point::Store {
            std::fs::rename(&store, &aside).unwrap();
        }
    })
    .expect_err("the store went");
    assert!(
        refused
            .to_string()
            .contains("pki/self-signed: changed while the backup copied"),
        "{refused}"
    );
    assert!(!archive.exists());
}

/// A backup that waits for the lock, and finds another file under its name, held too, waits for
/// that one, and says that it waits once (review BL-X-004). Break: call the caller at each wait.
#[test]
fn a_backup_says_once_that_it_waits_also_for_a_replaced_lock() {
    let (dir, what) = a_server();
    let store = a_store(&what);
    let lock = store.join(self_signed::LOCK);
    let first = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&first, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let archive = dir.path().join("archive.tar.gz");
    let (told, waits) = mpsc::channel();
    let (blocked, blocks) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let backup = {
        let (what, archive) = (what.clone(), archive.clone());
        std::thread::spawn(move || {
            let backed = write_reporting(&what, &archive, &mut |path| {
                told.send(path.to_path_buf()).unwrap();
                // Told when this hold finds the next file busy too.
                let blocked = blocked.clone();
                crate::flock::BLOCKED.with(|cell| *cell.borrow_mut() = Some(blocked));
            });
            finished.send(backed.map(|_| ())).unwrap();
        })
    };
    assert_eq!(waits.recv_timeout(AT_MOST).unwrap(), lock);
    // Another file under the name, held, then the first one let go.
    replace(&lock);
    let second = std::fs::File::open(&lock).unwrap();
    rustix::fs::flock(&second, rustix::fs::FlockOperation::LockExclusive).unwrap();
    drop(first);
    blocks
        .recv_timeout(AT_MOST)
        .expect("the backup waits for the file under the name");
    assert!(!archive.exists());
    drop(second);
    result.recv_timeout(AT_MOST).unwrap().unwrap();
    backup.join().unwrap();
    assert!(waits.try_recv().is_err(), "it said so once");
}
