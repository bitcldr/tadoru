//! Where the state of the handle stands for the disk: `standing`, the read of the door from one
//! sample, and the settle that makes no identity. A caller that shows the key, and a read of the
//! API, never name the identity of before a change that is not settled.

use api::transfer_identity::{IdentityDoor as _, TransferIdentityLook, TransferIdentityRefusal};
use rustix::fs::FlockOperation;

use super::*;
use crate::transfer_identity::TransferIdentityDoor;

/// A deadline that no test reaches.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn door_of(identity: &TransferIdentity) -> TransferIdentityDoor {
    TransferIdentityDoor::new(identity.clone(), None)
}

/// The pin of a look that reads, or a failed test.
fn pin_of(look: &TransferIdentityLook) -> [u8; 32] {
    match look {
        TransferIdentityLook::Ready(facts) => facts.fingerprints.public_key,
        other => panic!("an identity that reads, not {other:?}"),
    }
}

/// A store under `root` whose identity `first` is in force and whose replace committed a new one
/// that did not read back, on a handle whose calls wait `bound` at most: the state names `first`,
/// and the disk the new one.
fn uncertain(root: &Path, bound: Duration) -> (TransferIdentity, Arc<Identity>) {
    let identity = TransferIdentity::open_for_tests(root, FLOOR, bound, None);
    let first = identity.ensure(None).unwrap();
    identity.fault_the_read_after_the_commit();
    assert!(matches!(
        identity.make(None, true),
        Err(MakeError::Uncertain(_))
    ));
    (identity, first)
}

/// A replace whose commit does not read back leaves no state that stands, while `state` still
/// names the identity of before. The next ensure reads the disk, and `standing` names the new one.
/// Break: `standing` reads `state` (it names the old pin).
#[test]
fn standing_names_no_state_after_a_commit_that_does_not_read_back() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = uncertain(root.path(), LOCK_BOUND);
    assert!(identity.standing().is_none(), "the state stands");
    assert_eq!(pin(&ready(&identity)), pin(&first), "the state of before");
    let now = identity.ensure(None).unwrap();
    assert_ne!(pin(&now), pin(&first));
    match identity.standing() {
        Some(IdentityState::Ready(standing)) => assert_eq!(pin(&standing), pin(&now)),
        other => panic!("no identity that stands: {other:?}"),
    }
}

/// While a change holds the flock, no state stands, and the door's `known` gives `Unasked`.
/// Control: before and after the change, the identity stands. Break: `known` ignores the word of
/// the change (it names the identity in force).
#[test]
fn standing_names_no_state_while_a_change_runs() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let first = identity.ensure(None).unwrap();
    assert!(matches!(identity.standing(), Some(IdentityState::Ready(_))));
    // The hook says that it arrived, then waits to go on, each within a minute: where the test
    // ends first, the replace goes on at once.
    let (arrive, arrived) = std::sync::mpsc::channel();
    let (go, gone) = std::sync::mpsc::channel::<()>();
    identity.run_after_the_commit(Box::new(move || {
        let _ = arrive.send(());
        let _ = gone.recv_timeout(Duration::from_secs(60));
    }));
    let replacing = identity.clone();
    let replace = std::thread::spawn(move || replacing.make(None, true));
    assert!(arrived.recv_timeout(Duration::from_secs(60)).is_ok());
    let stands = identity.standing();
    let known = door_of(&identity).known();
    let _ = go.send(());
    assert!(stands.is_none(), "a state stands in a change");
    assert_eq!(known, TransferIdentityLook::Unasked);
    let made = replace.join().unwrap().unwrap();
    assert_ne!(pin(&made.identity), pin(&first));
    assert_eq!(
        pin_of(&door_of(&identity).known()),
        pin(&made.identity),
        "the identity of the replace"
    );
}

/// A handle that no call opened is `Unasked`, with the word `unopened` and no reason. An open
/// that a backup refused is `Unopened`, with its reason. Break: the shell is `Unopened`.
#[test]
fn a_handle_that_never_opened_is_unasked_and_a_failed_open_is_unopened() {
    let root = tempfile::tempdir().unwrap();
    open(root.path()).ensure(None).unwrap();
    let identity = TransferIdentity::shell(root.path(), FLOOR, SHORT, None);
    assert!(matches!(identity.state(), IdentityState::Unasked));
    assert_eq!(identity.state().word(), "unopened");
    assert_eq!(identity.state().reason(), None);
    assert_eq!(door_of(&identity).known(), TransferIdentityLook::Unasked);
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    assert!(matches!(
        identity.open_checked(far()),
        Err(MakeError::Busy(_))
    ));
    assert!(matches!(identity.state(), IdentityState::Unopened(_)));
    assert!(identity.state().reason().is_some());
    assert!(matches!(
        door_of(&identity).known(),
        TransferIdentityLook::Unopened(_)
    ));
}

/// A read of the door takes its answer and whether the store settled from one sample. A
/// reconciliation that settles the store right after that sample, in `known` and in the last
/// sample of `opened`, whose own settle a backup refuses, never makes either name the identity of
/// before: `known` gives `Unasked`, and `opened` refuses `Busy`. Control: the next read names the
/// new identity. Break: two reads, the state from one and the word of the settle from the next (the
/// old pin).
#[test]
fn a_read_across_a_reconciliation_never_names_the_old_pin() {
    for read in ["known", "opened"] {
        let root = tempfile::tempdir().unwrap();
        // A short bound, so the settle of `opened` gives up on the backup soon.
        let (identity, before) = uncertain(root.path(), SHORT);
        let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
        if read == "opened" {
            rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
        }
        let settler = identity.clone();
        let reconcile = move || {
            drop(backup);
            settler.settle(far()).unwrap();
        };
        let door = door_of(&identity);
        // `opened` samples once before its settle, and once after it.
        let pass = match read {
            "known" => 0,
            _ => 1,
        };
        identity.run_after_the_sample(pass, Box::new(reconcile));
        let answer = match read {
            "known" => Ok(door.known()),
            _ => door.opened(far()),
        };
        match (read, &answer) {
            ("known", Ok(TransferIdentityLook::Unasked)) => {}
            ("opened", Err(TransferIdentityRefusal::Busy(_))) => {}
            other => panic!("{read}: {other:?}, the old pin was {:?}", pin(&before)),
        }
        let now = pin_of(&door.known());
        assert_ne!(
            now,
            pin(&before),
            "{read}: the settle read the new identity"
        );
    }
}

/// A GET settles a replace that did not read back, on a door with no snapshot and no need: its
/// `opened` names the new identity. With a backup on the store it refuses `Busy`, and after the
/// backup it names the new pin. Break: `opened` does not settle (busy for ever).
#[test]
fn a_get_settles_an_uncertain_replace_with_no_zone_that_needs_it() {
    let root = tempfile::tempdir().unwrap();
    let identity = TransferIdentity::open_for_tests(root.path(), FLOOR, SHORT, None);
    let first = identity.ensure(None).unwrap();
    identity.fault_the_read_after_the_commit();
    assert!(matches!(
        identity.make(None, true),
        Err(MakeError::Uncertain(_))
    ));
    let door = door_of(&identity);
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
    let backup = std::fs::File::open(store_of(root.path()).join("lock")).unwrap();
    rustix::fs::flock(&backup, FlockOperation::LockShared).unwrap();
    assert!(
        matches!(door.opened(far()), Err(TransferIdentityRefusal::Busy(_))),
        "a read named an identity while the backup held the store"
    );
    assert_eq!(door.known(), TransferIdentityLook::Unasked);
    drop(backup);
    let now = pin_of(&door.opened(far()).unwrap());
    assert_ne!(now, pin(&first), "the read named the identity of before");
    assert_eq!(pin_of(&door.known()), now);
    assert_eq!(
        generations(root.path()).len(),
        1,
        "one generation on the disk"
    );
}

/// A settle over a store that holds no identity makes none: the state is `Absent`, and the
/// store holds no generation. Break: the settle runs an ensure (it makes one).
#[test]
fn the_settle_makes_no_identity_in_an_empty_store() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    identity.settle(far()).unwrap();
    assert!(matches!(identity.state(), IdentityState::Absent));
    assert!(matches!(identity.standing(), Some(IdentityState::Absent)));
    assert!(generations(root.path()).is_empty());
}

/// A read of an open store whose change is not settled answers `Busy` also where the settle failed
/// for another reason than a held flock, here a failed call at the flock: never `Unwritten`, which
/// the API would give as a store that did not open. Control: the next read settles and names the
/// new pin. Break: the open passes the refusal of the settle on (`Unwritten`).
#[test]
fn a_read_whose_settle_fails_at_the_flock_is_busy() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = uncertain(root.path(), LOCK_BOUND);
    identity
        .store()
        .unwrap()
        .faults()
        .strike(Step::Lock, Fault::Fail, Some(1));
    let door = door_of(&identity);
    let answer = door.opened(far());
    assert!(
        matches!(answer, Err(TransferIdentityRefusal::Busy(_))),
        "{answer:?}"
    );
    let now = pin_of(&door.opened(far()).unwrap());
    assert_ne!(now, pin(&first));
}
