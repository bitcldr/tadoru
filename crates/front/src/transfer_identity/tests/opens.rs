//! The opens of the store by one handle: an open that fails after another one opened the store,
//! an open that failed and is tried again, and the one deadline of a call.

use std::sync::Mutex;

use rustix::fs::FlockOperation;

use super::*;

/// A pause before the turn of an open, short beside [`SHORT`].
const BRIEF: Duration = Duration::from_millis(200);

/// How long a test lets a call run at most before it counts as hung.
const HANG: Duration = Duration::from_secs(10);

/// Set the mode of the store of `root`.
fn store_mode(root: &Path, mode: u32) {
    std::fs::set_permissions(store_of(root), std::fs::Permissions::from_mode(mode)).unwrap();
}

/// An open that fails, Busy behind a backup or Unreadable on a store of a wrong mode, after another
/// call opened the store in the meantime, keeps the store and the state of that call: the call
/// answers the identity in force, or `Busy` where its own wait used up its deadline, and no later
/// need makes a new pin. Break: write the state of the
/// failed open over the state of the store that another call put in the slot, or decide under the
/// flock from that state rather than from the store, which takes a stale state for no identity.
#[test]
fn an_open_that_fails_after_another_open_keeps_the_pin() {
    for busy in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let first = open(root.path()).ensure(None).unwrap();
        let lock = store_of(root.path()).join("lock");
        let backup = std::fs::File::open(&lock).unwrap();
        match busy {
            true => rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap(),
            false => store_mode(root.path(), 0o755),
        }
        // A short bound only where the flock that a backup holds must run it out. The bound is
        // long enough that the calls of the test with the store free still pass on a loaded
        // machine.
        let bound = match busy {
            true => SHORT,
            false => LOCK_BOUND,
        };
        let identity = TransferIdentity::open_for_tests(root.path(), FLOOR, bound, None);
        assert!(
            matches!(
                (busy, identity.state()),
                (true, IdentityState::Unopened(_)) | (false, IdentityState::Unreadable(_))
            ),
            "{busy}: {:?}",
            identity.state()
        );
        // The next open fails the same way, and before it takes the slot, another call opens the
        // store, once the backup let go or the mode is right again.
        let other = identity.clone();
        let path = root.path().to_path_buf();
        identity.run_on_a_failed_open(Box::new(move || {
            drop(backup);
            store_mode(&path, 0o700);
            let opened = std::thread::spawn(move || other.ensure(None))
                .join()
                .unwrap();
            assert!(opened.is_ok(), "{opened:?}");
        }));
        let answer = identity.ensure(None);
        match busy {
            // The open waited out the whole deadline of the call behind the backup, and the
            // deadline admits no work after it, so the call does not take the flock.
            true => assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}"),
            false => assert_eq!(pin(&answer.unwrap()), pin(&first)),
        }
        assert_eq!(pin(&ready(&identity)), pin(&first), "{busy}");
        assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first), "{busy}");
        assert_eq!(
            identity.make(None, false).unwrap_err(),
            MakeError::Exists,
            "{busy}"
        );
        assert_eq!(
            generations(root.path()),
            vec![first.serial.clone()],
            "{busy}"
        );
    }
}

/// A store that did not open because of what is on the disk, such as a wrong mode, is opened
/// again by the next need, so the warning of the start that the next need tries again holds. A
/// need while it does not open answers `Unopened`, apart from an identity that does not read.
/// Breaks: answer the state of the failed open while no store is in the slot; a store that did not
/// open answers `Unreadable`.
#[test]
fn a_need_opens_again_a_store_that_did_not_open() {
    let root = tempfile::tempdir().unwrap();
    let first = open(root.path()).ensure(None).unwrap();
    store_mode(root.path(), 0o755);
    let identity = open(root.path());
    unreadable(&identity);
    assert!(matches!(identity.ensure(None), Err(MakeError::Unopened(_))));
    store_mode(root.path(), 0o700);
    assert_eq!(pin(&identity.ensure(None).unwrap()), pin(&first));
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
}

/// The wait for the flock gets what is left of the one deadline of the call, not a bound of its
/// own: the time spent before it, here a pause between the open and the wait, comes off. A backup
/// that holds the flock then makes the call `Busy`, with nothing written. The budget is read, not
/// timed, so a machine under load cannot fail it, and the real time bound only catches a hang.
/// Break: give the wait for the flock the whole bound.
#[test]
fn a_need_waits_for_a_backup_until_one_deadline() {
    let pause = SHORT * 3 / 10;
    let root = tempfile::tempdir().unwrap();
    let store = store_of(root.path());
    for directory in [root.path().join("pki"), store.clone()] {
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    put(&store.join("lock"), b"");
    let identity = TransferIdentity::open_for_tests(root.path(), FLOOR, SHORT, None);
    assert!(matches!(identity.state(), IdentityState::Absent));
    let backup = Arc::new(Mutex::new(None));
    let (lock, held) = (store.join("lock"), Arc::clone(&backup));
    identity.run_before_the_lock(Box::new(move || {
        std::thread::sleep(pause);
        let file = std::fs::File::open(lock).unwrap();
        rustix::fs::flock(&file, FlockOperation::LockShared).unwrap();
        *held.lock().unwrap() = Some(file);
    }));
    let started = Instant::now();
    let answer = identity.ensure(None);
    assert!(started.elapsed() < HANG, "the call hung");
    assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}");
    let budget = identity.lock_budget().unwrap();
    assert!(
        budget <= SHORT - pause,
        "the wait got {budget:?} of {SHORT:?}"
    );
    assert_eq!(generations(root.path()), Vec::<String>::new());
    drop(backup.lock().unwrap().take());
    identity.ensure(None).unwrap();
    assert_eq!(generations(root.path()).len(), 1);
}

/// One call opens the store at a time, and a call that waited finds the store of the call before
/// it in the slot, so no second start cleans the store while the first one owes a put-back of
/// `current`. Call B pauses before its turn with the slot empty. Call A opens the store and
/// replaces the identity, and the replace renames `current`, cannot sync it, and cannot stage the
/// put-back, so the store owes it. B then goes on, and its ensure is `Uncertain`, because the
/// put-back still fails. The old generation is still there, for an identity in force and for one
/// that does not read, and a restart reads one whole identity. The first open fails by the mode of
/// the store, so no call of the test waits for a flock. Break: no second look at the slot once the
/// call has the turn, so B starts the store again, and its clean-up removes the old generation
/// that the store of A still names.
#[test]
fn a_second_open_never_cleans_the_store_that_the_first_one_opened() {
    use crate::self_signed::tests::{Fault, Faults};
    use std::sync::mpsc;
    for unreadable_before in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let first = open(root.path()).ensure(None).unwrap();
        if unreadable_before {
            put(&store_of(root.path()).join("current"), b"zz\n");
        }
        store_mode(root.path(), 0o755);
        let identity = open(root.path());
        assert!(!identity.store_opened());
        store_mode(root.path(), 0o700);
        let (paused, at_the_turn) = mpsc::channel();
        let (resume, resumed) = mpsc::channel::<()>();
        identity.run_before_the_turn(Box::new(move || {
            paused.send(()).unwrap();
            resumed.recv_timeout(HANG).unwrap();
        }));
        let second = {
            let identity = identity.clone();
            std::thread::spawn(move || identity.ensure(None))
        };
        at_the_turn.recv_timeout(HANG).unwrap();
        let faults = Faults::default();
        faults.strike(Step::SyncRename, Fault::Fail, Some(1));
        faults.strike_after(Step::StagePointer, Fault::Fail, 1, None);
        identity.fault_the_next_open(faults);
        assert!(matches!(
            identity.make(None, true),
            Err(MakeError::Uncertain(_))
        ));
        resume.send(()).unwrap();
        let answer = second.join().unwrap();
        assert!(
            store_of(root.path()).join(&first.serial).exists(),
            "{unreadable_before}: the old generation is still there"
        );
        assert!(
            matches!(answer, Err(MakeError::Uncertain(_))),
            "{unreadable_before}: {answer:?}"
        );
        drop(identity);
        let again = open(root.path());
        let read = ready(&again);
        assert_eq!(
            generations(root.path()),
            vec![read.serial.clone()],
            "{unreadable_before}"
        );
    }
}

/// The first need of a handle that opened no store opens it under the one deadline of the call:
/// the wait for the flock in the start of the store and the wait for the flock of the change get
/// the same deadline, after a pause before the turn of the open, and the store opens once. Over a
/// flock that a backup holds, the open is `Busy` well before the hang bound, and the store still
/// opened once. The deadlines are read, not timed, against the one that the change made at its
/// start. Breaks: the open of the store or the flock of
/// the change gets a deadline of its own; the start of the store waits a bound of its own.
#[test]
fn a_first_need_opens_the_store_under_the_deadline_of_its_call() {
    for held in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let store = store_of(root.path());
        for directory in [root.path().join("pki"), store.clone()] {
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        put(&store.join("lock"), b"");
        // A short bound only where the backup holds the flock.
        let bound = match held {
            true => SHORT,
            false => LOCK_BOUND,
        };
        let identity = TransferIdentity::shell(root.path(), FLOOR, bound, None);
        assert!(!identity.store_opened());
        identity.run_before_the_turn(Box::new(|| std::thread::sleep(BRIEF)));
        let backup = held.then(|| {
            let file = std::fs::File::open(store.join("lock")).unwrap();
            rustix::fs::flock(&file, FlockOperation::LockShared).unwrap();
            file
        });
        let started = Instant::now();
        let answer = identity.ensure(None);
        assert!(started.elapsed() < HANG, "{held}: the call hung");
        assert_eq!(identity.opens(), 1, "{held}");
        let made = identity.change_deadline().unwrap();
        match held {
            false => {
                answer.unwrap();
                let deadlines = identity.store().unwrap().faults().deadlines();
                let [opened, locked] = deadlines[..] else {
                    panic!("not two waits for the flock: {deadlines:?}");
                };
                assert_eq!(opened, made, "the open got a deadline of its own");
                assert_eq!(locked, made, "the flock got a deadline of its own");
            }
            true => assert!(matches!(answer, Err(MakeError::Busy(_))), "{answer:?}"),
        }
        drop(backup);
    }
}
