//! The store of the self-signed certificate, on a real directory, with faults for the steps that a
//! test process cannot make fail, and fixtures for what a power loss leaves.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use super::*;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(10);

/// The code of an injected failure: EIO.
const INJECTED: Errno = Errno::IO;

/// What an injected fault does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The step fails, and the store cleans up as it does after a real failure.
    Fail,
    /// The process stops at the step: it fails, every later step fails, and no clean-up runs, not
    /// even in a drop. What the disk holds is what a stopped process leaves.
    Crash,
    /// The step does its work, and then gives an error, as a call of the system can.
    FailAfter,
}

/// One faulty step: its fault, how many of its runs it lets pass first, and how many more times
/// it strikes after them, where `None` strikes each time.
#[derive(Debug)]
struct Strike {
    step: Step,
    fault: Fault,
    skip: u32,
    times: Option<u32>,
}

/// The faults of one store.
#[derive(Debug, Default)]
pub(crate) struct Faults {
    failing: Mutex<Vec<Strike>>,
    dead: AtomicBool,
    /// Told when a change finds the flock of `lock` held, before it waits for it.
    locked: Mutex<Option<mpsc::Sender<()>>>,
    /// A step that tells the test it was reached, and waits until the test lets it go.
    paused: Mutex<Option<Paused>>,
    /// A name whose open with no mount crossed gives an errno, after a number of opens that pass.
    beneath: Mutex<Option<(String, u32, Errno)>>,
    /// The deadline of the wait for the flock of each start and each lock, in order.
    deadlines: Mutex<Vec<std::time::Instant>>,
    /// What the next change runs where it finds the flock of `lock` held, before it waits.
    when_locked: Hook,
    /// What the next failed lock runs once it let go of every flock that it took, before the
    /// caller reads the failure.
    after_a_failed_lock: Hook,
    /// How far the clock of the deadlines runs ahead of the real one, and the jump that the next
    /// sleep of a wait for the flock adds to it, once.
    shift: Mutex<Duration>,
    jump: Mutex<Option<Duration>>,
    /// The flocks of `lock` that the store took, for each start and each lock.
    flocks: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// A step after whose work the store panics, once.
    panics: Mutex<Option<Step>>,
}

/// A closure that a step runs once, with a `Debug` that names no closure.
#[derive(Default)]
struct Hook(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl std::fmt::Debug for Hook {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Hook")
    }
}

/// A held step: the step, who hears that it was reached, and the release that it waits for.
type Paused = (Step, mpsc::Sender<()>, mpsc::Receiver<()>);

impl Faults {
    /// Keep `deadline`, the deadline of a wait for the flock.
    pub(super) fn waited_until(&self, deadline: std::time::Instant) {
        self.deadlines.lock().unwrap().push(deadline);
    }

    /// The deadlines of the waits for the flock, in order: the start of the store first.
    pub(crate) fn deadlines(&self) -> Vec<std::time::Instant> {
        self.deadlines.lock().unwrap().clone()
    }

    /// Each open of `name` with no mount crossed gives `errno`, after `skip` opens that pass.
    pub(crate) fn refuse_beneath(&self, name: &str, skip: u32, errno: Errno) {
        *self.beneath.lock().unwrap() = Some((name.to_owned(), skip, errno));
    }

    pub(super) fn beneath(&self, name: &str) -> Option<Errno> {
        let mut beneath = self.beneath.lock().unwrap();
        let (_, skip, errno) = beneath.as_mut().filter(|(refused, ..)| refused == name)?;
        if *skip > 0 {
            *skip -= 1;
            return None;
        }
        Some(*errno)
    }

    pub(crate) fn strike(&self, step: Step, fault: Fault, times: Option<u32>) {
        self.strike_after(step, fault, 0, times);
    }

    /// As [`Faults::strike`], after `skip` runs of the step that pass.
    pub(crate) fn strike_after(&self, step: Step, fault: Fault, skip: u32, times: Option<u32>) {
        self.failing.lock().unwrap().push(Strike {
            step,
            fault,
            skip,
            times,
        });
    }

    /// Whether `step` strikes now with one of `faults`, counting the run.
    fn strikes(&self, step: Step, faults: &[Fault]) -> Option<Fault> {
        let mut failing = self.failing.lock().unwrap();
        let strike = failing.iter_mut().find(|strike| {
            strike.step == step && faults.contains(&strike.fault) && strike.times != Some(0)
        })?;
        if strike.skip > 0 {
            strike.skip -= 1;
            return None;
        }
        if let Some(times) = &mut strike.times {
            *times -= 1;
        }
        Some(strike.fault)
    }

    pub(crate) fn clear(&self) {
        self.failing.lock().unwrap().clear();
    }

    pub(super) fn before(&self, step: Step) -> Result<(), StoreError> {
        let injected = || Err(StoreError::system(step, Path::new("injected"), INJECTED));
        if self.dead.load(Ordering::SeqCst) {
            return injected();
        }
        match self.strikes(step, &[Fault::Fail, Fault::Crash]) {
            None => Ok(()),
            Some(fault) => {
                if fault == Fault::Crash {
                    self.dead.store(true, Ordering::SeqCst);
                }
                injected()
            }
        }
    }

    pub(super) fn after_fails(&self, step: Step) -> Result<(), StoreError> {
        match self.strikes(step, &[Fault::FailAfter]) {
            None => Ok(()),
            Some(_) => Err(StoreError::system(step, Path::new("injected"), INJECTED)),
        }
    }

    pub(super) fn after(&self, step: Step) {
        let planted = {
            let mut panics = self.panics.lock().unwrap();
            match *panics {
                Some(at) if at == step => panics.take(),
                _ => None,
            }
        };
        if let Some(at) = planted {
            panic!("a planted panic after {at:?}");
        }
        let taken = {
            let mut paused = self.paused.lock().unwrap();
            match paused.as_ref() {
                Some((at, _, _)) if *at == step => paused.take(),
                _ => None,
            }
        };
        if let Some((_, reached, release)) = taken {
            reached.send(()).unwrap();
            release
                .recv_timeout(AT_MOST)
                .expect("the test lets the step go");
        }
    }

    pub(super) fn alive(&self) -> bool {
        !self.dead.load(Ordering::SeqCst)
    }

    pub(super) fn found_locked(&self) {
        if let Some(locked) = self.locked.lock().unwrap().take() {
            let _ = locked.send(());
        }
        // Taken out first, so that the mutex of the hook is not held while the hook runs.
        let run = self.when_locked.0.lock().unwrap().take();
        if let Some(run) = run {
            run();
        }
    }

    /// Run `run` once, where the next change finds the flock of `lock` held, before it waits.
    pub(crate) fn run_when_locked(&self, run: Box<dyn FnOnce() + Send>) {
        *self.when_locked.0.lock().unwrap() = Some(run);
    }

    pub(super) fn failed_lock(&self) {
        let run = self.after_a_failed_lock.0.lock().unwrap().take();
        if let Some(run) = run {
            run();
        }
    }

    /// Run `run` once, where the next lock fails, after it let go of every flock that it took and
    /// before its caller reads the failure.
    pub(crate) fn run_after_a_failed_lock(&self, run: Box<dyn FnOnce() + Send>) {
        *self.after_a_failed_lock.0.lock().unwrap() = Some(run);
    }

    /// The time `now` as the store reads it against a deadline.
    pub(super) fn shifted(&self, now: std::time::Instant) -> std::time::Instant {
        now + *self.shift.lock().unwrap()
    }

    /// Move the clock of the deadlines ahead by `by` now.
    pub(crate) fn shift(&self, by: Duration) {
        *self.shift.lock().unwrap() += by;
    }

    /// Move the clock of the deadlines ahead by `by` right after the next sleep of a wait for the
    /// flock, once: so a flock taken on the next try is taken past a deadline that the check
    /// before the sleep did not reach.
    pub(crate) fn jump_after_the_sleep(&self, by: Duration) {
        *self.jump.lock().unwrap() = Some(by);
    }

    pub(super) fn slept(&self) {
        if let Some(by) = self.jump.lock().unwrap().take() {
            self.shift(by);
        }
    }

    pub(super) fn took_flock(&self) {
        self.flocks.fetch_add(1, Ordering::SeqCst);
    }

    /// The count of the flocks that the store took, which stays readable after the store goes.
    pub(crate) fn flocks(&self) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        std::sync::Arc::clone(&self.flocks)
    }

    /// Told once, when the next change finds the flock of `lock` held.
    pub(crate) fn tell_locked(&self) -> mpsc::Receiver<()> {
        let (locked, told) = mpsc::channel();
        *self.locked.lock().unwrap() = Some(locked);
        told
    }

    /// Panic in the next run of `step`, after it did its work, as a bug of the store would.
    pub(crate) fn panic_after(&self, step: Step) {
        *self.panics.lock().unwrap() = Some(step);
    }

    /// Hold the next run of `step` after it did its work: the first receiver tells when it is
    /// reached, and a send on the sender lets it go.
    pub(crate) fn pause(&self, step: Step) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (reached, told) = mpsc::channel();
        let (release, held) = mpsc::channel();
        *self.paused.lock().unwrap() = Some((step, reached, held));
        (told, release)
    }
}

/// The result of `handle` once its thread ends, within [`AT_MOST`], or a failed test: a store that
/// waits where it must not fails rather than hangs.
fn joined<T>(handle: std::thread::JoinHandle<T>) -> T {
    let deadline = std::time::Instant::now() + AT_MOST;
    while !handle.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the thread ends within its deadline"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    handle.join().unwrap()
}

/// A key and a certificate of `serial` for it, both PEM.
fn pair(key: &rcgen::KeyPair, serial: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut params = rcgen::CertificateParams::new(vec![String::from("node.test")]).unwrap();
    params.serial_number = Some(rcgen::SerialNumber::from_slice(serial));
    let certificate = params.self_signed(key).unwrap();
    (
        key.serialize_pem().into_bytes(),
        certificate.pem().into_bytes(),
    )
}

/// The serial numbers of the tests, each a name of its directory.
const A: &[u8] = &[0x0a, 0x01];
const B: &[u8] = &[0x0b, 0x01];
const C: &[u8] = &[0x0c, 0x01];
const D: &[u8] = &[0x0d, 0x01];
const E: &[u8] = &[0x0e, 0x01];

fn serial(octets: &[u8]) -> Serial {
    Serial::of_octets(octets).unwrap()
}

fn store_of(root: &Path) -> PathBuf {
    root.join("pki").join("self-signed")
}

/// Write and commit a generation of `serial` under `revision`.
fn commit(store: &Store, revision: u64, key: &rcgen::KeyPair, serial: &[u8]) -> Pending {
    let (key, chain) = pair(key, serial);
    let pending = store
        .write(store.stamp(revision).unwrap(), &key, &chain)
        .unwrap();
    store.commit(&pending).unwrap();
    pending
}

/// Write generations and leave them, as a process that stopped after the writes leaves them.
fn leave(root: &Path, key: &rcgen::KeyPair, serials: &[&[u8]]) {
    let (other, _) = Store::open(root).unwrap();
    let mut written = Vec::new();
    for serial in serials {
        let (key, chain) = pair(key, serial);
        written.push(other.write(other.stamp(0).unwrap(), &key, &chain).unwrap());
    }
    other.faults().dead.store(true, Ordering::SeqCst);
    drop(written);
}

/// Every entry under `pki/self-signed/`, one level into each directory, sorted.
pub(crate) fn listing(root: &Path) -> Vec<String> {
    let store = store_of(root);
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir(&store) else {
        return names;
    };
    for entry in entries {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            for inner in std::fs::read_dir(entry.path()).unwrap() {
                names.push(format!(
                    "{name}/{}",
                    inner.unwrap().file_name().into_string().unwrap()
                ));
            }
            names.push(format!("{name}/"));
        } else {
            names.push(name);
        }
    }
    names.sort();
    names
}

/// The files of one whole generation, for [`tree`].
fn whole(serial: &str) -> [String; 3] {
    [
        format!("{serial}/"),
        format!("{serial}/chain.pem"),
        format!("{serial}/key.pem"),
    ]
}

fn tree(parts: &[&[String]], more: &[&str]) -> Vec<String> {
    let mut names: Vec<String> = parts.iter().flat_map(|part| part.iter().cloned()).collect();
    names.extend(more.iter().map(|name| String::from(*name)));
    names.sort();
    names
}

pub(crate) fn pointer_text(root: &Path) -> Option<String> {
    std::fs::read_to_string(store_of(root).join("current")).ok()
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// A generation written by hand, as a fixture of what a power loss leaves.
fn fixture(root: &Path, key: &rcgen::KeyPair, octets: &[u8]) -> PathBuf {
    let store = store_of(root);
    for directory in [root.join("pki"), store.clone()] {
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let directory = store.join(serial(octets).as_str());
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (key, chain) = pair(key, octets);
    for (name, bytes) in [("key.pem", &key), ("chain.pem", &chain)] {
        std::fs::write(directory.join(name), bytes).unwrap();
        std::fs::set_permissions(directory.join(name), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    directory
}

fn put_current(root: &Path, text: &str) {
    let path = store_of(root).join("current");
    std::fs::write(&path, text).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// What a start of a fresh store finds: the serial that serves, the one before it, and the key
/// bytes of the one that serves.
fn opened(root: &Path) -> (Option<String>, Option<String>, Option<Vec<u8>>, Vec<String>) {
    let (_, opened) = Store::open(root).unwrap();
    let serving = opened
        .serving
        .as_ref()
        .map(|generation| generation.serial.to_string());
    let key = opened.serving.map(|generation| generation.key.to_vec());
    let removed = opened.removed.iter().map(ToString::to_string).collect();
    (
        serving,
        opened.previous.map(|serial| serial.to_string()),
        key,
        removed,
    )
}

fn refused_at(result: Result<(Store, Opened), StoreError>) -> (PathBuf, String) {
    match result {
        Err(StoreError::Refused { path, reason }) => (path, reason),
        other => panic!("a refusal, not {other:?}"),
    }
}

fn damaged_at(result: Result<(Store, Opened), StoreError>) -> (PathBuf, String) {
    match result {
        Err(StoreError::Damaged { path, reason }) => (path, reason),
        other => panic!("damage, not {other:?}"),
    }
}

#[test]
fn a_commit_serves_the_generation_and_a_start_reads_it_back() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let (key_pem, chain) = pair(&key, A);
    let pending = store
        .write(store.stamp(1).unwrap(), &key_pem, &chain)
        .unwrap();
    // Written whole, and nothing names it yet.
    assert_eq!(pointer_text(root.path()), None);
    assert_eq!(listing(root.path()), tree(&[&whole("0a01")], &["lock"]));
    assert_eq!(pending.serial().as_str(), "0a01");
    let generation = store.commit(&pending).unwrap();
    assert_eq!(generation.serial.as_str(), "0a01");
    // What serves is the leaf that the disk holds.
    let leaf = rustls::pki_types::CertificateDer::pem_slice_iter(&chain)
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(generation.loaded.leaf(), leaf);
    assert_eq!(generation.key.as_slice(), key_pem.as_slice());
    assert_eq!(generation.chain, chain);
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    assert_eq!(
        opened(root.path()),
        (Some(String::from("0a01")), None, Some(key_pem), Vec::new())
    );
}

#[test]
fn the_tree_holds_the_modes_of_a_secret() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _pending = commit(&store, 1, &key, A);
    let store_path = store_of(root.path());
    for directory in [
        root.path().join("pki"),
        store_path.clone(),
        store_path.join("0a01"),
    ] {
        assert_eq!(mode(&directory), 0o700, "{}", directory.display());
    }
    for file in [
        store_path.join("current"),
        store_path.join("0a01/key.pem"),
        store_path.join("0a01/chain.pem"),
    ] {
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
}

#[test]
fn exactly_two_generations_stay_after_three_commits() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    for (revision, octets) in [(1, A), (2, B), (3, C)] {
        drop(commit(&store, revision, &key, octets));
    }
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0b01\n"));
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0b01"), &whole("0c01")], &["current", "lock"])
    );
}

#[test]
fn a_start_with_four_directories_keeps_the_two_that_current_names() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    drop(commit(&store, 2, &key, B));
    leave(root.path(), &key, &[C, D]);
    let (serving, previous, _, removed) = opened(root.path());
    assert_eq!(
        (serving.as_deref(), previous.as_deref()),
        (Some("0b01"), Some("0a01"))
    );
    assert_eq!(removed, ["0c01", "0d01"]);
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01"), &whole("0b01")], &["current", "lock"])
    );
}

#[test]
fn a_stale_renewal_after_a_newer_one_keeps_current() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    // The renewal starts under revision 1, and the preflight of revision 2 after it.
    let renewal_stamp = store.stamp(1).unwrap();
    let (key_pem, chain) = pair(&key, A);
    let renewal = store.write(renewal_stamp, &key_pem, &chain).unwrap();
    let newer = commit(&store, 2, &key, B);
    assert_eq!(store.commit(&renewal).err(), Some(CommitError::Stale));
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n"));
    // Its drop removes nothing, and the sweep removes the directory that nothing names.
    drop(renewal);
    store
        .lock(false, AT_MOST)
        .unwrap()
        .unwrap()
        .sweep()
        .unwrap();
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0b01")], &["current", "lock"])
    );
    drop(newer);
}

#[test]
fn a_lower_revision_with_a_higher_ticket_is_stale() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let higher = store.stamp(5).unwrap();
    let lower = store.stamp(4).unwrap();
    let (key_a, chain_a) = pair(&key, A);
    let (key_b, chain_b) = pair(&key, B);
    let first = store.write(higher, &key_a, &chain_a).unwrap();
    let second = store.write(lower, &key_b, &chain_b).unwrap();
    store.commit(&first).unwrap();
    assert_eq!(store.commit(&second).err(), Some(CommitError::Stale));
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
}

#[test]
fn a_reversed_completion_in_one_revision_is_stale_and_the_order_of_the_tickets_is_not() {
    let key = rcgen::KeyPair::generate().unwrap();
    for reversed in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(root.path()).unwrap();
        let earlier = store.stamp(3).unwrap();
        let later = store.stamp(3).unwrap();
        let (key_a, chain_a) = pair(&key, A);
        let (key_b, chain_b) = pair(&key, B);
        let early = store.write(earlier, &key_a, &chain_a).unwrap();
        let late = store.write(later, &key_b, &chain_b).unwrap();
        match reversed {
            true => {
                store.commit(&late).unwrap();
                assert_eq!(store.commit(&early).err(), Some(CommitError::Stale));
                assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n"));
            }
            false => {
                store.commit(&early).unwrap();
                store.commit(&late).unwrap();
                assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
            }
        }
    }
}

#[test]
fn an_equal_stamp_is_stale_once_its_commit_settled() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let pending = commit(&store, 1, &key, A);
    assert_eq!(store.commit(&pending).err(), Some(CommitError::Stale));
}

#[test]
fn a_failed_rename_keeps_the_old_current_and_a_retry_commits() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _old = commit(&store, 1, &key, A);
    let (key_b, chain_b) = pair(&key, B);
    let pending = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    store.faults().strike(Step::Rename, Fault::Fail, None);
    match store.commit(&pending) {
        Err(CommitError::Failed(StoreError::Failed {
            step: Step::Rename, ..
        })) => {}
        other => panic!("a failed rename, not {other:?}"),
    }
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    assert!(!store_of(root.path()).join(".current.tmp").exists());
    store.faults().clear();
    store.commit(&pending).unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
}

#[test]
fn a_failed_sync_restores_the_old_current_and_a_retry_of_the_same_stamp_commits() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _old = commit(&store, 1, &key, A);
    let (key_b, chain_b) = pair(&key, B);
    let pending = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    // The sync of the rename fails once, and the sync of the restore works.
    store
        .faults()
        .strike(Step::SyncRename, Fault::Fail, Some(1));
    match store.commit(&pending) {
        Err(CommitError::Failed(StoreError::Failed {
            step: Step::SyncRename,
            ..
        })) => {}
        other => panic!("a failed sync, not {other:?}"),
    }
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    // The stamp of the rename is the last one, and its retry passes the check.
    store.commit(&pending).unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
    assert_eq!(store.commit(&pending).err(), Some(CommitError::Stale));
}

#[test]
fn a_first_commit_whose_sync_fails_leaves_no_current() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let (key_a, chain_a) = pair(&key, A);
    let pending = store
        .write(store.stamp(1).unwrap(), &key_a, &chain_a)
        .unwrap();
    store
        .faults()
        .strike(Step::SyncRename, Fault::Fail, Some(1));
    assert!(matches!(
        store.commit(&pending),
        Err(CommitError::Failed(StoreError::Failed {
            step: Step::SyncRename,
            ..
        }))
    ));
    assert_eq!(pointer_text(root.path()), None);
}

/// Two prepared generations and two syncs that fail: every pointer that a crash could leave
/// names a generation that is still there, and the prune waits for a sync that works.
#[test]
fn a_failed_sync_keeps_every_generation_that_a_pointer_left_by_a_crash_names() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_b, chain_b) = pair(&key, B);
    let (key_c, chain_c) = pair(&key, C);
    let b = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    let c = store
        .write(store.stamp(3).unwrap(), &key_c, &chain_c)
        .unwrap();
    // Each sync of the store fails: of each rename, and of each restore.
    store.faults().strike(Step::SyncRename, Fault::Fail, None);
    assert!(matches!(
        store.commit(&b),
        Err(CommitError::Unresolved(StoreError::Failed {
            step: Step::SyncRename,
            ..
        }))
    ));
    // An unresolved store tries to put current back first, and does nothing else.
    assert!(matches!(
        store.commit(&c),
        Err(CommitError::Unresolved(StoreError::Failed {
            step: Step::SyncRename,
            ..
        }))
    ));
    // A drop while the store is unresolved removes nothing.
    drop(b);
    let all = tree(
        &[&whole("0a01"), &whole("0b01"), &whole("0c01")],
        &["current", "lock"],
    );
    assert_eq!(listing(root.path()), all);
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    // Each pointer that a power loss can leave: the durable one, and the one written since.
    for (text, serving, previous) in [
        ("0a01\n", "0a01", None),
        ("0b01\n0a01\n", "0b01", Some("0a01")),
    ] {
        let copy = tempfile::tempdir().unwrap();
        copy_tree(root.path(), copy.path());
        put_current(copy.path(), text);
        let (found, before, _, _) = opened(copy.path());
        assert_eq!(
            (found.as_deref(), before.as_deref()),
            (Some(serving), previous),
            "{text:?}"
        );
    }
    // A sync that works puts current back and settles it, and the prune then runs.
    store.faults().clear();
    store.commit(&c).unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0a01\n"));
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01"), &whole("0c01")], &["current", "lock"])
    );
}

/// Copy the store of `from` to `to`, with its modes.
fn copy_tree(from: &Path, to: &Path) {
    fn copy(from: &Path, to: &Path) {
        let metadata = std::fs::symlink_metadata(from).unwrap();
        if metadata.is_dir() {
            std::fs::create_dir(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                copy(&entry.path(), &to.join(entry.file_name()));
            }
        } else {
            std::fs::copy(from, to).unwrap();
        }
        std::fs::set_permissions(to, metadata.permissions()).unwrap();
    }
    copy(&from.join("pki"), &to.join("pki"));
}

/// A write paused after its directory: a commit on another thread waits for the flock that the
/// write holds, so no prune runs between the directory and its note as pending.
#[test]
fn a_commit_waits_for_a_write_between_its_directory_and_its_note() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_c, chain_c) = pair(&key, C);
    let c = store
        .write(store.stamp(2).unwrap(), &key_c, &chain_c)
        .unwrap();
    let (reached, release) = store.faults().pause(Step::MakeGeneration);
    let writer = {
        let store = store.clone();
        let (key_b, chain_b) = pair(&key, B);
        std::thread::spawn(move || store.write(store.stamp(3).unwrap(), &key_b, &chain_b))
    };
    reached
        .recv_timeout(AT_MOST)
        .expect("the write reaches its directory");
    let locked = store.faults().tell_locked();
    let committer = {
        let store = store.clone();
        std::thread::spawn(move || {
            let result = store.commit(&c).map(|generation| generation.serial.clone());
            (result, c)
        })
    };
    locked
        .recv_timeout(AT_MOST)
        .expect("the commit finds the flock held by the write");
    release.send(()).unwrap();
    let b = joined(writer).unwrap();
    let (committed, _c) = joined(committer);
    assert_eq!(committed.unwrap().as_str(), "0c01");
    // The commit of C pruned nothing of B, which is whole, and commits.
    assert!(listing(root.path()).contains(&String::from("0b01/key.pem")));
    store.commit(&b).unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0c01\n"));
}

/// A dropped generation does no work on the tree: its directory stays until a sweep, which
/// removes it, and `current` does not move.
#[test]
fn a_dropped_generation_goes_at_the_sweep_and_current_does_not_move() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_b, chain_b) = pair(&key, B);
    let refused = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    assert!(listing(root.path()).contains(&String::from("0b01/key.pem")));
    drop(refused);
    assert!(
        listing(root.path()).contains(&String::from("0b01/key.pem")),
        "the drop removes nothing"
    );
    store
        .lock(false, AT_MOST)
        .unwrap()
        .unwrap()
        .sweep()
        .unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01")], &["current", "lock"])
    );
}

#[test]
fn a_serial_in_use_and_a_pair_that_does_not_serve_write_nothing() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_a, chain_a) = pair(&key, A);
    assert_eq!(
        store
            .write(store.stamp(2).unwrap(), &key_a, &chain_a)
            .unwrap_err(),
        StoreError::SerialTaken(serial(A))
    );
    let (_, chain_b) = pair(&key, B);
    let (key_other, _) = pair(&other, B);
    assert!(matches!(
        store.write(store.stamp(3).unwrap(), &key_other, &chain_b),
        Err(StoreError::Unfit(_))
    ));
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01")], &["current", "lock"])
    );
}

/// A process that stops at each step of a write and a commit, with a generation that serves and
/// with none. The disk keeps what the steps did, and the next start serves the exact one it names.
#[test]
fn a_stopped_process_at_each_step_leaves_a_store_that_the_start_serves() {
    use Step::*;
    let key = rcgen::KeyPair::generate().unwrap();
    let new_key = rcgen::KeyPair::generate().unwrap();
    let (old_key, _) = pair(&key, A);
    let (new_key_pem, _) = pair(&new_key, B);
    for before in [true, false] {
        for step in [
            MakeDirectory,
            SyncRoot,
            SyncPki,
            MakeGeneration,
            WriteKey,
            WriteChain,
            SyncGeneration,
            SyncStore,
            StagePointer,
            Rename,
            SyncRename,
        ] {
            let root = tempfile::tempdir().unwrap();
            if before {
                drop(commit(&Store::open(root.path()).unwrap().0, 1, &key, A));
            }
            let (store, _) = Store::open(root.path()).unwrap();
            store.faults().strike(step, Fault::Crash, None);
            let (key_b, chain_b) = pair(&new_key, B);
            let failed = match store.write(store.stamp(2).unwrap(), &key_b, &chain_b) {
                Err(error) => CommitError::from(error),
                Ok(pending) => store.commit(&pending).expect_err("the process stopped"),
            };
            // The stop of the process is the error of its step. A stop at or after the rename
            // leaves a `current` that the store could not put back.
            let at = |error: &StoreError| matches!(error, StoreError::Failed { step: found, .. } if *found == step);
            match (&failed, step) {
                (CommitError::Unresolved(error), Rename | SyncRename) => {
                    assert!(at(error), "{step:?}: {failed:?}")
                }
                (CommitError::Failed(error), _) if !matches!(step, Rename | SyncRename) => {
                    assert!(at(error), "{step:?}: {failed:?}")
                }
                _ => panic!("{step:?}: {failed:?}"),
            }
            drop(store);
            let found = opened(root.path());
            let renamed = step == SyncRename;
            let expected = match (renamed, before) {
                (true, true) => (
                    Some("0b01"),
                    Some("0a01"),
                    Some(&new_key_pem),
                    Vec::<&str>::new(),
                ),
                (true, false) => (Some("0b01"), None, Some(&new_key_pem), Vec::new()),
                // Before its rename the new directory goes, where the step made it.
                (false, true) => (Some("0a01"), None, Some(&old_key), made_b(step)),
                (false, false) => (None, None, None, made_b(step)),
            };
            assert_eq!(
                (
                    found.0.as_deref(),
                    found.1.as_deref(),
                    found.2.as_ref(),
                    found.3.iter().map(String::as_str).collect::<Vec<_>>()
                ),
                expected,
                "{step:?}, with a generation before: {before}"
            );
            let kept: Vec<String> = match (renamed, before) {
                (true, true) => tree(&[&whole("0a01"), &whole("0b01")], &["current", "lock"]),
                (true, false) => tree(&[&whole("0b01")], &["current", "lock"]),
                (false, true) => tree(&[&whole("0a01")], &["current", "lock"]),
                // A stop before `pki/self-signed/` was made leaves no store for the start to lock.
                (false, false) if matches!(step, MakeDirectory | SyncRoot) => Vec::new(),
                (false, false) => tree(&[], &["lock"]),
            };
            assert_eq!(
                listing(root.path()),
                kept,
                "{step:?}, with a generation before: {before}"
            );
        }
    }
}

/// The directory of B that a stopped write left, which a start removes: every step from the
/// first file on, since `mkdirat` ran.
fn made_b(step: Step) -> Vec<&'static str> {
    match step {
        Step::MakeDirectory | Step::SyncRoot | Step::SyncPki | Step::MakeGeneration => Vec::new(),
        _ => vec!["0b01"],
    }
}

/// After a power loss: the rename may or may not have lasted, and each pointer serves.
#[test]
fn after_a_power_loss_in_the_rename_either_pointer_serves() {
    let key = rcgen::KeyPair::generate().unwrap();
    for (text, serving, previous, removed) in [
        (
            Some("0b01\n0a01\n"),
            Some("0b01"),
            Some("0a01"),
            Vec::<&str>::new(),
        ),
        (Some("0a01\n"), Some("0a01"), None, vec!["0b01"]),
        // The first generation, whose pointer did not last.
        (None, None, None, vec!["0b01"]),
    ] {
        let root = tempfile::tempdir().unwrap();
        if text.is_some() {
            fixture(root.path(), &key, A);
        }
        fixture(root.path(), &key, B);
        if let Some(text) = text {
            put_current(root.path(), text);
        }
        let (found, before, _, gone) = opened(root.path());
        assert_eq!(
            (
                found.as_deref(),
                before.as_deref(),
                gone.iter().map(String::as_str).collect::<Vec<_>>()
            ),
            (serving, previous, removed),
            "{text:?}"
        );
    }
}

/// A crash before the prune, or in the middle of it, leaves an old directory, whole or in part. The
/// start removes it and keeps the two that `current` names, byte for byte.
#[test]
fn after_a_crash_in_the_prune_the_start_keeps_the_two_named_generations() {
    let key = rcgen::KeyPair::generate().unwrap();
    for half in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let old = fixture(root.path(), &key, A);
        if half {
            std::fs::remove_file(old.join("key.pem")).unwrap();
        }
        fixture(root.path(), &key, B);
        let named = fixture(root.path(), &key, C);
        let before = std::fs::read(named.join("key.pem")).unwrap();
        put_current(root.path(), "0c01\n0b01\n");
        let (serving, previous, served_key, removed) = opened(root.path());
        assert_eq!(
            (serving.as_deref(), previous.as_deref()),
            (Some("0c01"), Some("0b01"))
        );
        assert_eq!(served_key, Some(before));
        assert_eq!(removed, ["0a01"], "half: {half}");
        assert_eq!(
            listing(root.path()),
            tree(&[&whole("0b01"), &whole("0c01")], &["current", "lock"])
        );
    }
}

#[test]
fn a_current_that_does_not_read_stops_the_start_and_touches_nothing() {
    let key = rcgen::KeyPair::generate().unwrap();
    let first = "names no serial number on its first line";
    let second = "names no serial number on its second line";
    let long = "0a01\n".repeat(16 * 1024 / 5);
    for (text, reason) in [
        ("0a01\n0b01\n0c01\n", "holds more than two lines"),
        ("0a01", "does not end with a new line"),
        ("0A01\n", first),
        ("0a0\n", first),
        ("0a01\n0a01\n", "names the same serial number twice"),
        ("\n", first),
        ("0a01\n\n", second),
        ("0a01\nzz\n", second),
        ("0a01\r\n", first),
        (long.as_str(), "is longer than 82 bytes"),
    ] {
        let root = tempfile::tempdir().unwrap();
        fixture(root.path(), &key, A);
        fixture(root.path(), &key, D);
        put_current(root.path(), text);
        std::fs::write(store_of(root.path()).join(".current.tmp"), "0d01\n").unwrap();
        let before = listing(root.path());
        let (path, said) = damaged_at(Store::open(root.path()));
        assert_eq!(
            (path, said.as_str()),
            (store_of(root.path()).join("current"), reason),
            "{text:?}"
        );
        let mut after = listing(root.path());
        after.retain(|name| name != "lock");
        assert_eq!(after, before, "{text:?}");
    }
}

#[test]
fn a_current_that_names_a_missing_or_wrong_generation_stops_the_start() {
    let key = rcgen::KeyPair::generate().unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    // No directory of the serial that serves.
    let root = tempfile::tempdir().unwrap();
    fixture(root.path(), &key, A);
    put_current(root.path(), "0d01\n0a01\n");
    let (path, reason) = damaged_at(Store::open(root.path()));
    assert_eq!(
        (path, reason.as_str()),
        (
            store_of(root.path()).join("0d01"),
            "is missing, and current names it"
        )
    );
    assert!(store_of(root.path()).join("0a01").exists());
    // A directory that holds the certificate of another serial.
    let root = tempfile::tempdir().unwrap();
    let wrong = fixture(root.path(), &key, A);
    std::fs::rename(&wrong, store_of(root.path()).join("0e01")).unwrap();
    put_current(root.path(), "0e01\n");
    let (path, reason) = damaged_at(Store::open(root.path()));
    assert_eq!(
        (path, reason.as_str()),
        (
            store_of(root.path()).join("0e01"),
            "holds a certificate of the serial number 0a01"
        )
    );
    // A key that is not the key of its certificate.
    let root = tempfile::tempdir().unwrap();
    let mismatched = fixture(root.path(), &key, A);
    let (other_key, _) = pair(&other, A);
    std::fs::write(mismatched.join("key.pem"), other_key).unwrap();
    put_current(root.path(), "0a01\n");
    let (path, reason) = damaged_at(Store::open(root.path()));
    assert_eq!(path, store_of(root.path()).join("0a01"));
    assert!(reason.starts_with("does not serve: "), "{reason}");
}

#[test]
fn a_previous_generation_that_does_not_read_leaves_current_and_the_start_serves() {
    let key = rcgen::KeyPair::generate().unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    // Missing, broken, of a wrong mode, and, as the control, whole.
    for case in ["missing", "broken", "mode", "whole"] {
        let root = tempfile::tempdir().unwrap();
        fixture(root.path(), &key, B);
        if case != "missing" {
            let previous = fixture(root.path(), &key, A);
            if case == "broken" {
                std::fs::write(previous.join("key.pem"), pair(&other, A).0).unwrap();
            }
            if case == "mode" {
                std::fs::set_permissions(
                    previous.join("key.pem"),
                    std::fs::Permissions::from_mode(0o640),
                )
                .unwrap();
            }
        }
        put_current(root.path(), "0b01\n0a01\n");
        let (_, opened) = Store::open(root.path()).unwrap();
        assert_eq!(
            opened
                .serving
                .map(|generation| generation.serial.to_string())
                .as_deref(),
            Some("0b01")
        );
        match case {
            "whole" => {
                assert_eq!(opened.previous, Some(serial(A)));
                assert_eq!((&opened.dropped, &opened.unread), (&None, &None));
                assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
            }
            // A mode can be put right: current keeps the line, and the directory stays.
            "mode" => {
                assert_eq!(opened.previous, None);
                assert_eq!(opened.dropped, None);
                assert_eq!(
                    opened.unread,
                    Some(StoreError::Refused {
                        path: store_of(root.path()).join("0a01/key.pem"),
                        reason: String::from("does not have mode 0600"),
                    })
                );
                assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
                assert_eq!(
                    listing(root.path()),
                    tree(&[&whole("0a01"), &whole("0b01")], &["current", "lock"])
                );
            }
            _ => {
                assert_eq!(opened.previous, None, "{case}");
                assert!(
                    matches!(opened.dropped, Some(StoreError::Damaged { .. })),
                    "{case}"
                );
                assert_eq!(
                    pointer_text(root.path()).as_deref(),
                    Some("0b01\n"),
                    "{case}"
                );
                assert_eq!(
                    listing(root.path()),
                    tree(&[&whole("0b01")], &["current", "lock"]),
                    "{case}"
                );
            }
        }
    }
}

#[test]
fn a_store_with_no_current_removes_every_generation_and_is_empty() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    fixture(root.path(), &key, A);
    fixture(root.path(), &key, B);
    std::fs::write(store_of(root.path()).join(".current.tmp"), "0b01\n").unwrap();
    assert_eq!(
        opened(root.path()),
        (
            None,
            None,
            None,
            vec![String::from("0a01"), String::from("0b01")]
        )
    );
    assert_eq!(listing(root.path()), ["lock"]);
    // No store at all.
    let empty = tempfile::tempdir().unwrap();
    assert_eq!(opened(empty.path()), (None, None, None, Vec::new()));
    assert!(!empty.path().join("pki").exists());
}

/// The way out of a start that stops: remove the store, and the next start finds none. A new
/// generation then serves, with a new key.
#[test]
fn removing_the_store_is_the_way_out_of_a_start_that_stops() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    let broken = fixture(root.path(), &key, A);
    std::fs::write(broken.join("key.pem"), pair(&other, A).0).unwrap();
    put_current(root.path(), "0a01\n");
    assert!(matches!(
        Store::open(root.path()),
        Err(StoreError::Damaged { .. })
    ));
    std::fs::remove_dir_all(store_of(root.path())).unwrap();
    let (store, opened) = Store::open(root.path()).unwrap();
    assert!(opened.serving.is_none());
    let fresh = rcgen::KeyPair::generate().unwrap();
    let generation = {
        let (key_pem, chain) = pair(&fresh, B);
        let pending = store
            .write(store.stamp(1).unwrap(), &key_pem, &chain)
            .unwrap();
        store.commit(&pending).unwrap()
    };
    let spki = |chain: &[u8]| {
        let der = rustls::pki_types::CertificateDer::pem_slice_iter(chain)
            .next()
            .unwrap()
            .unwrap();
        let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
        ring::digest::digest(
            &ring::digest::SHA256,
            parsed.tbs_certificate.subject_pki.raw,
        )
        .as_ref()
        .to_vec()
    };
    assert_ne!(spki(&generation.chain), spki(&pair(&key, A).1));
    assert_eq!(spki(&generation.chain), spki(&pair(&fresh, C).1));
}

/// A FIFO opens with no wait and is refused, at `current` and at a key.
#[test]
fn a_fifo_stops_the_start_without_a_wait() {
    let key = rcgen::KeyPair::generate().unwrap();
    for at in ["current", "0a01/key.pem"] {
        let root = tempfile::tempdir().unwrap();
        fixture(root.path(), &key, A);
        put_current(root.path(), "0a01\n");
        let path = store_of(root.path()).join(at);
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());
        let (done, told) = mpsc::channel();
        let opening = root.path().to_path_buf();
        std::thread::spawn(move || done.send(refused_at(Store::open(&opening))));
        let (refused, reason) = told
            .recv_timeout(AT_MOST)
            .expect("the start does not wait on a FIFO");
        assert_eq!(
            (refused, reason.as_str()),
            (path, "is not a regular file"),
            "{at}"
        );
    }
}

/// A link at each name that the store opens is refused, and what it points at stays as it is.
#[test]
fn a_link_anywhere_in_the_store_is_refused_and_its_target_stays() {
    let key = rcgen::KeyPair::generate().unwrap();
    for at in [
        "pki",
        "pki/self-signed",
        "pki/self-signed/current",
        "pki/self-signed/0a01",
        "pki/self-signed/0a01/key.pem",
        "pki/self-signed/0a01/chain.pem",
    ] {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fixture(root.path(), &key, A);
        put_current(root.path(), "0a01\n");
        let path = root.path().join(at);
        let target = outside.path().join("moved");
        std::fs::rename(&path, &target).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let before = listing_of(outside.path());
        let (refused, reason) = refused_at(Store::open(root.path()));
        assert_eq!(
            (refused, reason.as_str()),
            (path, "is a symbolic link, and the store follows none"),
            "{at}"
        );
        assert_eq!(listing_of(outside.path()), before, "{at}");
    }
}

/// Every file under `root` with its bytes.
pub(crate) fn listing_of(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut steps = vec![root.to_path_buf()];
    while let Some(step) = steps.pop() {
        for entry in std::fs::read_dir(&step).unwrap() {
            let path = entry.unwrap().path();
            match std::fs::symlink_metadata(&path).unwrap().is_dir() {
                true => steps.push(path),
                false => found.push((path.clone(), std::fs::read(&path).unwrap_or_default())),
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_wrong_mode_stops_the_start() {
    let key = rcgen::KeyPair::generate().unwrap();
    for (at, wrong, reason) in [
        ("pki", 0o755, "does not have mode 0700"),
        ("pki/self-signed", 0o750, "does not have mode 0700"),
        ("pki/self-signed/current", 0o644, "does not have mode 0600"),
        ("pki/self-signed/0a01", 0o755, "does not have mode 0700"),
        (
            "pki/self-signed/0a01/key.pem",
            0o640,
            "does not have mode 0600",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        fixture(root.path(), &key, A);
        put_current(root.path(), "0a01\n");
        let path = root.path().join(at);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(wrong)).unwrap();
        let (refused, said) = refused_at(Store::open(root.path()));
        assert_eq!((refused, said.as_str()), (path, reason), "{at}");
    }
}

/// The entries that the store does not make stay, with what links point at, through a start, a
/// prune and a drop.
#[test]
fn entries_that_the_store_does_not_make_stay_and_so_do_their_targets() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let sentinel = outside.path().join("sentinel");
    std::fs::write(&sentinel, "keep").unwrap();
    std::fs::create_dir(outside.path().join("directory")).unwrap();
    std::fs::write(outside.path().join("directory/inside"), "keep too").unwrap();
    fixture(root.path(), &key, A);
    put_current(root.path(), "0a01\n");
    let store_path = store_of(root.path());
    std::os::unix::fs::symlink(&sentinel, store_path.join("notes")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("directory"), store_path.join("0f01")).unwrap();
    let wide = store_path.join("0e01");
    std::fs::create_dir(&wide).unwrap();
    std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();
    // A directory of ours that nothing names, with a link in it.
    let unnamed = fixture(root.path(), &key, D);
    std::os::unix::fs::symlink(&sentinel, unnamed.join("extra")).unwrap();
    let before = listing_of(outside.path());

    let (store, opened) = Store::open(root.path()).unwrap();
    assert_eq!(opened.removed, [serial(D)]);
    assert_eq!(
        opened.left,
        [
            (
                String::from("0e01"),
                "is not a directory of mode 0700 that the store made"
            ),
            (
                String::from("0f01"),
                "is not a directory of mode 0700 that the store made"
            ),
            (String::from("notes"), "is not a name of the store"),
        ]
    );
    // A prune of three commits, and the drop of a write.
    let _b = commit(&store, 1, &key, B);
    let _c = commit(&store, 2, &key, C);
    let (key_d, chain_d) = pair(&key, D);
    drop(
        store
            .write(store.stamp(3).unwrap(), &key_d, &chain_d)
            .unwrap(),
    );
    assert_eq!(listing_of(outside.path()), before);
    for name in ["notes", "0f01", "0e01"] {
        assert!(
            std::fs::symlink_metadata(store_path.join(name)).is_ok(),
            "{name}"
        );
    }
}

#[test]
fn a_serial_is_two_to_forty_lowercase_digits() {
    for good in ["00", "0a01", &"f".repeat(40)] {
        assert_eq!(
            Serial::parse(good)
                .map(|serial| serial.to_string())
                .as_deref(),
            Some(good)
        );
    }
    for bad in [
        "",
        "0",
        "0a0",
        "0A01",
        "0g01",
        &"a".repeat(42),
        "0a/1",
        "..",
        "0a01\n",
    ] {
        assert_eq!(Serial::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Serial::of_octets(&[0x00, 0xff]).unwrap().as_str(), "00ff");
    assert_eq!(Serial::of_octets(&[]), None);
    assert_eq!(Serial::of_octets(&[1; 21]), None);
    assert_eq!(Serial::of_octets(&[1; 20]).unwrap().as_str().len(), 40);
}

#[test]
fn a_store_commits_only_what_it_wrote() {
    let key = rcgen::KeyPair::generate().unwrap();
    let one = tempfile::tempdir().unwrap();
    let two = tempfile::tempdir().unwrap();
    let (first, _) = Store::open(one.path()).unwrap();
    let (second, _) = Store::open(two.path()).unwrap();
    let (key_a, chain_a) = pair(&key, A);
    let pending = first
        .write(first.stamp(1).unwrap(), &key_a, &chain_a)
        .unwrap();
    assert!(matches!(
        second.commit(&pending),
        Err(CommitError::Failed(StoreError::Refused { .. }))
    ));
    assert_eq!(pointer_text(two.path()), None);
    assert_eq!(pointer_text(one.path()), None);
    first.commit(&pending).unwrap();
    assert_eq!(pointer_text(one.path()).as_deref(), Some("0a01\n"));
}

/// A rename that takes and still gives an error, then a look that fails: nothing tells which
/// pointer the disk holds. Both generations stay, the guard moves as if the rename took, and an
/// older commit cannot win.
#[test]
fn a_rename_of_unknown_outcome_keeps_both_generations_and_moves_the_guard() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_d, chain_d) = pair(&key, D);
    let older = store
        .write(store.stamp(2).unwrap(), &key_d, &chain_d)
        .unwrap();
    let (key_b, chain_b) = pair(&key, B);
    let b = store
        .write(store.stamp(3).unwrap(), &key_b, &chain_b)
        .unwrap();
    store
        .faults()
        .strike(Step::Rename, Fault::FailAfter, Some(1));
    store.faults().strike(Step::Look, Fault::Fail, None);
    // The restore renames, and its sync fails, so the store stays unresolved.
    store.faults().strike(Step::SyncRename, Fault::Fail, None);
    assert!(matches!(
        store.commit(&b),
        Err(CommitError::Unresolved(StoreError::Failed {
            step: Step::Rename,
            ..
        }))
    ));
    drop(b);
    assert!(listing(root.path()).contains(&String::from("0b01/key.pem")));
    assert_eq!(store.commit(&older).err(), Some(CommitError::Stale));
    // Once a sync works, a newer commit puts current back first, and then commits.
    store.faults().clear();
    let _c = commit(&store, 4, &key, C);
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0a01\n"));
    drop(older);
    store
        .lock(false, AT_MOST)
        .unwrap()
        .unwrap()
        .sweep()
        .unwrap();
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01"), &whole("0c01")], &["current", "lock"])
    );
}

/// A parent whose sync failed is synced again at the next write, which fails until the sync
/// works.
#[test]
fn a_parent_whose_sync_failed_is_synced_again_at_each_write() {
    let key = rcgen::KeyPair::generate().unwrap();
    for step in [Step::SyncRoot, Step::SyncPki] {
        let root = tempfile::tempdir().unwrap();
        let (store, _) = Store::open(root.path()).unwrap();
        store.faults().strike(step, Fault::Fail, None);
        let (key_a, chain_a) = pair(&key, A);
        for attempt in 0..2 {
            match store.write(store.stamp(1).unwrap(), &key_a, &chain_a) {
                Err(StoreError::Failed { step: found, .. }) if found == step => {}
                other => panic!("{step:?}, attempt {attempt}: {other:?}"),
            }
        }
        store.faults().clear();
        let pending = store
            .write(store.stamp(1).unwrap(), &key_a, &chain_a)
            .unwrap();
        store.commit(&pending).unwrap();
        assert_eq!(
            pointer_text(root.path()).as_deref(),
            Some("0a01\n"),
            "{step:?}"
        );
    }
}

/// A start syncs the store before it trusts `current`, which a stopped process may have renamed
/// without a sync. A sync that fails stops the start with every directory kept.
#[test]
fn a_start_syncs_the_store_before_it_trusts_current_or_removes_anything() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    // The pointers that a crash can leave: A, then B and A, then C and B.
    fixture(root.path(), &key, A);
    fixture(root.path(), &key, B);
    fixture(root.path(), &key, C);
    put_current(root.path(), "0c01\n0b01\n");
    std::fs::write(store_of(root.path()).join(".current.tmp"), "0c01\n0b01\n").unwrap();
    let before = listing(root.path());
    let faults = Faults::default();
    faults.strike(Step::SyncOpen, Fault::Fail, None);
    match Store::open_with(
        Kind::SelfSigned,
        root.path(),
        Instant::now() + LOCK_BOUND,
        Entering::Start,
        faults,
    ) {
        Err(StoreError::Failed {
            step: Step::SyncOpen,
            ..
        }) => {}
        other => panic!("a failed sync, not {other:?}"),
    }
    let mut after = listing(root.path());
    after.retain(|name| name != "lock");
    assert_eq!(after, before);
    // The control: with a sync that works, the start removes what nothing names.
    let (serving, previous, _, removed) = opened(root.path());
    assert_eq!(
        (serving.as_deref(), previous.as_deref(), removed),
        (Some("0c01"), Some("0b01"), vec![String::from("0a01")])
    );
}

/// B's sync fails, and the restore of A fails at its staging, so the disk shows B while A
/// serves. A write of C syncs the store, so it puts A back first, and does nothing while it
/// cannot.
#[test]
fn an_unresolved_store_puts_current_back_before_a_write_syncs_the_store() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    let (key_b, chain_b) = pair(&key, B);
    let b = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    store
        .faults()
        .strike(Step::SyncRename, Fault::Fail, Some(1));
    // The first staging is B's, and the second is the restore of A.
    store
        .faults()
        .strike_after(Step::StagePointer, Fault::Fail, 1, Some(1));
    assert!(matches!(
        store.commit(&b),
        Err(CommitError::Unresolved(StoreError::Failed {
            step: Step::SyncRename,
            ..
        }))
    ));
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
    // A later commit that fails before it can put current back, at its open or at its lock,
    // still says that the store is unresolved, and keeps both generations.
    for step in [Step::OpenRoot, Step::Lock] {
        store.faults().strike(step, Fault::Fail, Some(1));
        match store.commit(&b) {
            Err(CommitError::Unresolved(StoreError::Failed { step: found, .. }))
                if found == step => {}
            other => panic!("{step:?}: {other:?}"),
        }
        let listed = listing(root.path());
        for file in ["0a01/key.pem", "0b01/key.pem"] {
            assert!(listed.contains(&String::from(file)), "{step:?}: {file}");
        }
        assert_eq!(pointer_text(root.path()).as_deref(), Some("0b01\n0a01\n"));
    }
    // While the restore keeps failing, the write makes no directory and syncs nothing.
    store.faults().strike(Step::StagePointer, Fault::Fail, None);
    let (key_c, chain_c) = pair(&key, C);
    assert!(matches!(
        store.write(store.stamp(3).unwrap(), &key_c, &chain_c),
        Err(StoreError::Unresolved(..))
    ));
    assert!(!listing(root.path()).contains(&String::from("0c01/")));
    store.faults().clear();
    let c = store
        .write(store.stamp(3).unwrap(), &key_c, &chain_c)
        .unwrap();
    // The durable pointer names the generation that serves.
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    let copy = tempfile::tempdir().unwrap();
    copy_tree(root.path(), copy.path());
    assert_eq!(opened(copy.path()).0.as_deref(), Some("0a01"));
    store.commit(&c).unwrap();
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0c01\n0a01\n"));
    drop(b);
}

/// A generation that holds a directory is one that the store never made: the prune leaves it
/// whole, with a warning, and goes on to the next.
#[test]
fn a_prune_goes_on_past_a_generation_that_it_cannot_remove() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    leave(root.path(), &key, &[D, E]);
    std::fs::create_dir(store_of(root.path()).join("0d01/inner")).unwrap();
    let _b = commit(&store, 2, &key, B);
    assert_eq!(
        listing(root.path()),
        tree(
            &[&whole("0a01"), &whole("0b01"), &whole("0d01")],
            &["0d01/inner", "current", "lock"]
        )
    );
}

/// A removal that fails does not end the prune: of two generations that nothing names, the one
/// whose removal fails stays, and the other goes, whichever the listing gives first.
#[test]
fn a_prune_removes_the_rest_after_a_removal_that_fails() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    let _a = commit(&store, 1, &key, A);
    leave(root.path(), &key, &[D, E]);
    store.faults().strike(Step::Remove, Fault::Fail, Some(1));
    let _b = commit(&store, 2, &key, B);
    let listed = listing(root.path());
    let stayed: Vec<&str> = ["0d01/", "0e01/"]
        .into_iter()
        .filter(|name| listed.contains(&String::from(*name)))
        .collect();
    assert_eq!(stayed.len(), 1, "{listed:?}");
    for named in ["0a01/key.pem", "0b01/key.pem"] {
        assert!(listed.contains(&String::from(named)), "{named}");
    }
}

/// A backup of the store, beside the changes of the store.
mod backup;

/// The new directories that a make renames into place.
mod fresh;

/// The make of `lock` under a name of its own, and its mode under any umask.
mod lock;

/// The deadline of a caller, a deadline of admission: no work starts past it.
mod admission;

/// What another mount or directory at the name of a directory of the store does.
pub(crate) mod mounts;

/// A shared hold of `lock`, as a backup takes it, until the file drops. The hold waits for an
/// exclusive flock that is still there, within [`AT_MOST`]: a change of the test dropped its
/// `Locked`, but a child that another test forks in that moment holds a copy of the descriptor
/// until its `exec`, and a loaded machine stretches that gap.
fn shared_hold(root: &Path) -> std::fs::File {
    let file = std::fs::File::open(store_of(root).join("lock")).unwrap();
    within(move || {
        rustix::fs::flock(&file, FlockOperation::LockShared).unwrap();
        file
    })
}

/// The store held by a [`Store::try_lock`] that finds the flock free, within [`AT_MOST`]. A single
/// try after a drop can still find the flock, for the reason that [`shared_hold`] gives, so this
/// tries again until its deadline.
fn tried_until_free(store: &Store) -> Locked {
    let deadline = Instant::now() + AT_MOST;
    loop {
        if let Some(locked) = store.try_lock().unwrap() {
            return locked;
        }
        assert!(Instant::now() < deadline, "the flock goes in its time");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Run `work` on its own thread, and give its result within [`AT_MOST`], or fail the test.
fn within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sent, got) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sent.send(work());
    });
    got.recv_timeout(AT_MOST)
        .expect("the work ends without a wait")
}

/// A shared hold that meets an exclusive flock still held waits for it to go, and then holds. The
/// straggler is a second descriptor that goes after a delay of the test, which forces the gap
/// that a forked child leaves. Break: a hold that fails at the first refusal.
#[test]
fn a_shared_hold_waits_for_an_exclusive_flock_that_is_still_there() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let straggler = tried_until_free(&store);
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(straggler);
    });
    let hold = shared_hold(root.path());
    release.join().unwrap();
    assert!(store.try_lock().unwrap().is_none(), "the hold holds");
    drop(hold);
    drop(tried_until_free(&store));
}

/// A change waits for a shared hold, as a backup's, until its one deadline, then gives `Busy`.
/// Once the hold goes, a call takes the flock. Break: a blocking `flock`, or a
/// deadline that each new try of the name starts again.
#[test]
fn a_change_waits_for_a_shared_hold_until_its_deadline() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let hold = shared_hold(root.path());
    let started = Instant::now();
    let bound = Duration::from_millis(200);
    let waited = within({
        let store = store.clone();
        move || store.lock(false, bound).map(|locked| locked.is_some())
    });
    assert!(matches!(waited, Err(StoreError::Busy { .. })), "{waited:?}");
    assert!(started.elapsed() >= bound, "it waited for its deadline");
    drop(hold);
    assert!(store.lock(false, AT_MOST).unwrap().is_some());
}

/// A try under a shared hold answers `None` at once, and the try of a change of this process
/// finds the flock that another `Locked` of it holds. Break: a try that waits.
#[test]
fn a_try_does_not_wait_for_a_hold() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let hold = shared_hold(root.path());
    let tried = within({
        let store = store.clone();
        move || store.try_lock().map(|locked| locked.is_some())
    });
    assert_eq!(tried, Ok(false));
    drop(hold);
    let locked = tried_until_free(&store);
    let again = within({
        let store = store.clone();
        move || store.try_lock().map(|locked| locked.is_some())
    });
    assert_eq!(
        again,
        Ok(false),
        "a flock is per open file, so this process finds its own"
    );
    drop(locked);
}

/// A pending generation dropped while a backup holds the store returns at once, and leaves its
/// directory, which the sweep after the hold removes. Break: a drop that takes the flock.
#[test]
fn a_drop_under_a_hold_waits_for_nothing() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let (key_b, chain_b) = pair(&key, B);
    let pending = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    let hold = shared_hold(root.path());
    within(move || drop(pending));
    assert!(listing(root.path()).contains(&String::from("0b01/key.pem")));
    drop(hold);
    store
        .lock(false, AT_MOST)
        .unwrap()
        .unwrap()
        .sweep()
        .unwrap();
    assert_eq!(
        listing(root.path()),
        tree(&[&whole("0a01")], &["current", "lock"])
    );
}

/// A pair put in the directory of a pending generation after its write, valid and of the same
/// serial, is refused by the commit before `current` moves. Break: the check of
/// the content after the rename, or none.
#[test]
fn a_pair_swapped_in_after_the_write_does_not_commit() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    drop(commit(&store, 1, &key, A));
    let (key_b, chain_b) = pair(&key, B);
    let pending = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    let other = rcgen::KeyPair::generate().unwrap();
    let (other_key, other_chain) = pair(&other, B);
    let directory = store_of(root.path()).join("0b01");
    for (name, bytes) in [("key.pem", &other_key), ("chain.pem", &other_chain)] {
        std::fs::write(directory.join(name), bytes).unwrap();
    }
    match store.commit(&pending) {
        Err(CommitError::Failed(StoreError::Damaged { reason, .. })) => {
            assert!(reason.contains("another pair"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(pointer_text(root.path()).as_deref(), Some("0a01\n"));
    assert_eq!(store.serving().unwrap().serial.as_str(), "0a01");
}

/// A `Locked` commits only what its own store wrote. Break: no check of the store.
#[test]
fn a_locked_store_commits_only_what_it_wrote() {
    let first_root = tempfile::tempdir().unwrap();
    let second_root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (first, _) = Store::open(first_root.path()).unwrap();
    let (second, _) = Store::open(second_root.path()).unwrap();
    let (key_a, chain_a) = pair(&key, A);
    let pending = second
        .write(second.stamp(1).unwrap(), &key_a, &chain_a)
        .unwrap();
    let locked = first.lock(true, AT_MOST).unwrap().unwrap();
    assert!(matches!(
        locked.commit(&pending),
        Err(CommitError::Failed(StoreError::Refused { .. }))
    ));
    assert!(pointer_text(first_root.path()).is_none());
}

/// `serving` is the generation that the durable `current` names: none before, the start's after
/// a start, and the newest after a commit, also after a failed one.
#[test]
fn serving_is_what_the_durable_current_names() {
    let root = tempfile::tempdir().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    assert!(store.serving().is_none());
    drop(commit(&store, 1, &key, A));
    assert_eq!(store.serving().unwrap().serial.as_str(), "0a01");
    let (key_b, chain_b) = pair(&key, B);
    let pending = store
        .write(store.stamp(2).unwrap(), &key_b, &chain_b)
        .unwrap();
    store.faults().strike(Step::Rename, Fault::Fail, Some(1));
    assert!(store.commit(&pending).is_err());
    assert_eq!(store.serving().unwrap().serial.as_str(), "0a01");
    drop(store);
    let (store, _) = Store::open(root.path()).unwrap();
    assert_eq!(store.serving().unwrap().serial.as_str(), "0a01");
}
