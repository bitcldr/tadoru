//! The deadline of a caller is a deadline of admission: the store checks it at the start of a
//! start and of a lock, before each try to publish a directory or the lock file, and right after
//! it takes the flock. No work starts past it. The tests move the clock of the deadlines rather
//! than wait for it, so no wait of a test depends on the scheduler.

use std::time::Instant;

use super::*;

/// A deadline that no test reaches by the real clock.
const FAR: Duration = Duration::from_secs(60);

/// A jump of the clock of the deadlines past [`FAR`].
const PAST: Duration = Duration::from_secs(120);

/// A store of generations A and B, with `current` naming A and a stale `.current.tmp`: a start
/// that runs its clean-up removes B and the temporary file. The lock file is there, held
/// exclusive by the descriptor that this gives back, as another change holds it.
fn held_store(root: &Path) -> std::fs::File {
    let key = rcgen::KeyPair::generate().unwrap();
    fixture(root, &key, A);
    fixture(root, &key, B);
    put_current(root, "0a01\n");
    let store = store_of(root);
    for name in [".current.tmp", "lock"] {
        std::fs::write(store.join(name), "0b01\n").unwrap();
        std::fs::set_permissions(store.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let held = std::fs::File::open(store.join("lock")).unwrap();
    rustix::fs::flock(&held, FlockOperation::LockExclusive).unwrap();
    held
}

/// The faults of a store whose first try of the flock finds it held: the hook drops the flock of
/// the test inside that try, so the next try takes it. With `jump`, the clock of the deadlines
/// moves past the deadline right after the one sleep between the two tries.
fn freed_after_one_sleep(held: std::fs::File, jump: bool) -> Faults {
    let faults = Faults::default();
    faults.run_when_locked(Box::new(move || drop(held)));
    if jump {
        faults.jump_after_the_sleep(PAST);
    }
    faults
}

/// A flock that frees in the last sleep before the deadline is taken past it, and the start then
/// gives `Busy` and runs no clean-up. Control: with no jump of the clock, the same start takes the
/// flock once and cleans. Breaks: read the real clock in the check after the flock; drop that check.
#[test]
fn a_flock_taken_past_the_deadline_starts_no_clean_up() {
    for jump in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let held = held_store(root.path());
        let before = listing(root.path());
        let faults = freed_after_one_sleep(held, jump);
        let flocks = faults.flocks();
        let opened = Store::open_kind_with_faults(
            Kind::SelfSigned,
            root.path(),
            Instant::now() + FAR,
            faults,
        );
        assert_eq!(flocks.load(Ordering::SeqCst), 1, "{jump}");
        match jump {
            true => {
                assert!(matches!(opened, Err(StoreError::Busy { .. })), "{opened:?}");
                assert_eq!(listing(root.path()), before, "no clean-up ran");
            }
            false => {
                assert!(opened.is_ok(), "{opened:?}");
                let left = listing(root.path());
                assert!(!left.contains(&String::from(".current.tmp")), "{left:?}");
                assert!(!left.contains(&String::from("0b01/")), "{left:?}");
            }
        }
    }
}

/// A start that comes past its deadline removes nothing, not even a new directory that a stopped
/// make left. Control: a start in time removes it. Break: drop the check at the start of `start`.
#[test]
fn a_start_past_its_deadline_removes_nothing() {
    for late in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let pki = root.path().join("pki");
        let fresh = pki.join(".self-signed.1-1.new");
        std::fs::create_dir_all(&fresh).unwrap();
        std::fs::set_permissions(&pki, std::fs::Permissions::from_mode(0o700)).unwrap();
        let deadline = match late {
            true => Instant::now(),
            false => Instant::now() + FAR,
        };
        let opened =
            Store::open_kind_until(Kind::SelfSigned, root.path(), deadline, Entering::Start);
        match late {
            true => assert!(matches!(opened, Err(StoreError::Busy { .. })), "{opened:?}"),
            false => assert!(opened.is_ok(), "{opened:?}"),
        }
        assert_eq!(fresh.exists(), late, "{late}");
    }
}

/// A change of an open store whose flock frees in its last sleep is `Busy`, and the tree is as it
/// was. Break: drop the check after the flock.
#[test]
fn a_lock_taken_past_the_deadline_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let held = held_store(root.path());
    drop(held);
    let (store, _) = Store::open(root.path()).unwrap();
    let before = listing(root.path());
    let held = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&held, FlockOperation::LockExclusive).unwrap();
    store.faults().run_when_locked(Box::new(move || drop(held)));
    store.faults().jump_after_the_sleep(PAST);
    let flocks = store.faults().flocks();
    let taken = flocks.load(Ordering::SeqCst);
    let locked = store.lock_until(true, Instant::now() + FAR);
    assert!(matches!(locked, Err(StoreError::Busy { .. })), "{locked:?}");
    assert_eq!(flocks.load(Ordering::SeqCst), taken + 1);
    assert_eq!(listing(root.path()), before);
}

/// A lock that comes past its deadline is `Busy` before it opens anything: an injected failure of
/// the open of the state root never comes. Then, in time, the same lock meets the failure, which
/// shows that it was armed, and the next one makes the store. No lock was held, so the words of
/// the refusal claim no backup. Breaks: drop the gate at the start of `locked`; words that say a
/// process held the lock.
#[test]
fn a_lock_past_its_deadline_makes_no_directory() {
    let root = tempfile::tempdir().unwrap();
    let (store, _) = Store::open(root.path()).unwrap();
    store.faults().strike(Step::OpenRoot, Fault::Fail, Some(1));
    let late = store.lock_until(true, Instant::now());
    assert!(matches!(late, Err(StoreError::Busy { .. })), "{late:?}");
    let words = late.unwrap_err().to_string();
    assert!(
        words.contains("ran out before the store could take the lock and start its work, such as while a backup or another change held it"),
        "{words}"
    );
    assert!(!words.contains("held it until"), "{words}");
    assert!(!root.path().join("pki").exists());
    let armed = store.lock_until(true, Instant::now() + FAR);
    assert!(
        matches!(
            &armed,
            Err(StoreError::Failed {
                step: Step::OpenRoot,
                ..
            })
        ),
        "{armed:?}"
    );
    assert!(
        store
            .lock_until(true, Instant::now() + FAR)
            .unwrap()
            .is_some()
    );
    assert!(store_of(root.path()).join("lock").exists());
}

/// The publish of `pki/` is held after its make while the deadline passes: the walk publishes no
/// store directory after it, and makes no lock file. Then, with `pki/` there, the publish of the
/// store directory is held the same way: no lock file follows, under its name or its own. Breaks:
/// drop the check before each publish of a directory; drop the check before each publish of the
/// lock file.
#[test]
fn a_slow_walk_publishes_nothing_past_the_deadline() {
    for pki_first in [true, false] {
        let root = tempfile::tempdir().unwrap();
        if !pki_first {
            let pki = root.path().join("pki");
            std::fs::create_dir(&pki).unwrap();
            std::fs::set_permissions(&pki, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let (store, _) = Store::open(root.path()).unwrap();
        let (reached, release) = store.faults().pause(Step::MakeDirectory);
        let walking = store.clone();
        let locked =
            std::thread::spawn(move || walking.lock_until(true, Instant::now() + FAR).map(drop));
        reached
            .recv_timeout(AT_MOST)
            .expect("the walk makes a directory");
        store.faults().shift(PAST);
        release.send(()).unwrap();
        let locked = joined(locked);
        assert!(
            matches!(locked, Err(StoreError::Busy { .. })),
            "{pki_first}: {locked:?}"
        );
        assert!(root.path().join("pki").is_dir(), "{pki_first}");
        let store_path = store_of(root.path());
        assert_eq!(store_path.exists(), !pki_first, "{pki_first}");
        if !pki_first {
            let names: Vec<String> = std::fs::read_dir(&store_path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert!(names.is_empty(), "no lock file: {names:?}");
        }
    }
}
