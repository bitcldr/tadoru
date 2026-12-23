//! A replace of the identity that the caller saw: it goes on only where that one is still in force,
//! as the store holds it under its flock, and else it changes nothing.

use super::*;

/// A deadline that no test reaches.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn key_pin(identity: &Identity) -> KeyPin {
    KeyPin::new(pin(identity))
}

/// The refusal of `answer`, which made nothing.
fn moved(answer: Result<Made, MakeError>) -> Option<KeyPin> {
    match answer {
        Err(MakeError::Moved(in_force)) => in_force,
        other => panic!("a replace of another identity, not {other:?}"),
    }
}

/// Two admins read the same identity. The first replaces it. The replace of the second then names
/// a pin that is no longer in force: it is `Moved` with the pin of now, and the key of the first
/// admin, its generation and the state stay as they are. So is the replace of a caller who saw no
/// identity that reads. The second reads again and its replace takes the new one. A replace that
/// names no pin takes whatever is in force. Break: no compare.
#[test]
fn the_second_of_two_admins_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let seen = key_pin(&identity.ensure(None).unwrap());
    let first = identity.replace_seen(None, Some(seen), far()).unwrap();
    assert_eq!(first.replaced, Replaced::Readable(*seen.as_bytes()));
    let in_force = key_pin(&first.identity);
    assert_ne!(in_force, seen);
    let before = picture(root.path());
    for stale in [Some(seen), None] {
        let answer = identity.replace_seen(None, stale, far());
        assert_eq!(moved(answer), Some(in_force), "{stale:?}");
        assert_eq!(picture(root.path()), before, "{stale:?}");
        assert_eq!(key_pin(&ready(&identity)), in_force, "{stale:?}");
        assert!(identity.seen().settled, "{stale:?}");
    }
    assert_eq!(key_pin(&ready(&open(root.path()))), in_force);
    let again = identity.replace_seen(None, Some(in_force), far()).unwrap();
    assert_ne!(key_pin(&again.identity), in_force);
    let last = identity.make(None, true).unwrap();
    assert_eq!(last.replaced, Replaced::Readable(pin(&again.identity)));
}

/// The compare runs under the flock: another replace that commits after this one started, and
/// before it took the flock, makes it `Moved`. Break: compare with the state before the flock.
#[test]
fn a_change_before_the_flock_is_seen() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let seen = key_pin(&identity.ensure(None).unwrap());
    let other = identity.clone();
    let between = Arc::new(Mutex::new(None));
    identity.run_before_the_lock(Box::new({
        let between = Arc::clone(&between);
        move || {
            let made = other.make(None, true).unwrap();
            *between.lock().unwrap() = Some(key_pin(&made.identity));
        }
    }));
    let answer = identity.replace_seen(None, Some(seen), far());
    let between = between.lock().unwrap().expect("the other replace ran");
    assert_eq!(moved(answer), Some(between));
    assert_eq!(key_pin(&ready(&open(root.path()))), between);
}

/// An identity that does not read has no pin. A replace that names one is `Moved` with none, and
/// every directory and the state stay. A replace of a caller who saw none that reads goes on, and
/// the next such caller finds an identity that reads, so the same race ends as over a pin. Breaks:
/// replace over an identity that does not read whatever pin the caller names; take `None` as no
/// condition.
#[test]
fn an_unreadable_identity_is_replaced_by_who_saw_none() {
    let root = tempfile::tempdir().unwrap();
    let old = key_pin(&open(root.path()).ensure(None).unwrap());
    put(&store_of(root.path()).join("current"), b"zz\n");
    let identity = open(root.path());
    let reason = unreadable(&identity);
    let before = picture(root.path());
    assert_eq!(
        moved(identity.replace_seen(None, Some(old), far())),
        None,
        "no pin is in force"
    );
    assert_eq!(picture(root.path()), before);
    assert_eq!(unreadable(&identity), reason);
    let made = identity.replace_seen(None, None, far()).unwrap();
    assert_eq!(made.replaced, Replaced::Unreadable);
    let in_force = key_pin(&made.identity);
    assert_eq!(
        moved(identity.replace_seen(None, None, far())),
        Some(in_force)
    );
    assert_eq!(key_pin(&ready(&open(root.path()))), in_force);
}

/// Where the node has no identity, a replace that names a pin is `Moved` and makes none, and one
/// of a caller who saw none makes the first. Break: compare only where an identity is in force.
#[test]
fn an_absent_identity_has_no_pin() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let answer = identity.replace_seen(None, Some(KeyPin::new([7; 32])), far());
    assert_eq!(moved(answer), None);
    assert!(matches!(identity.state(), IdentityState::Absent));
    assert!(matches!(open(root.path()).state(), IdentityState::Absent));
    let made = identity.replace_seen(None, None, far()).unwrap();
    assert_eq!(made.replaced, Replaced::Nothing);
}

/// The compare comes after the settle of a change before it. While the store owes a put-back that
/// fails, a replace that names another pin is `Uncertain` and not `Moved`, because the identity in
/// force is not known. Once the put-back works, the same call puts the old `current` back, removes
/// the generation of the failed change, and is `Moved` with the pin that stands. A replace that
/// names that pin goes on. Break: compare before the put-back.
#[test]
fn a_put_back_that_is_owed_comes_before_the_compare() {
    let root = tempfile::tempdir().unwrap();
    let (identity, first) = seam::owing(root.path());
    let store = identity.store().unwrap();
    let other = Some(KeyPin::new([7; 32]));
    let answer = identity.replace_seen(None, other, far());
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    assert!(store.owes());
    store.faults().clear();
    let answer = identity.replace_seen(None, other, far());
    assert_eq!(moved(answer), Some(key_pin(&first)));
    assert!(!store.owes());
    assert_eq!(generations(root.path()), vec![first.serial.clone()]);
    let made = identity
        .replace_seen(None, Some(key_pin(&first)), far())
        .unwrap();
    assert_eq!(made.replaced, Replaced::Readable(pin(&first)));
}

/// A change whose commit worked and whose new generation did not read back leaves the old pin in
/// the state, while the new one is in force. A replace that names the old pin is `Moved` with the
/// new one, and the state then names it too. Break: compare with the state of the handle.
#[test]
fn a_commit_that_was_not_read_back_counts() {
    let root = tempfile::tempdir().unwrap();
    let identity = open(root.path());
    let old = key_pin(&identity.ensure(None).unwrap());
    identity.fault_the_read_after_the_commit();
    let answer = identity.make(None, true);
    assert!(matches!(answer, Err(MakeError::Uncertain(_))), "{answer:?}");
    assert_eq!(
        key_pin(&ready(&identity)),
        old,
        "the state names the old one"
    );
    let in_force = moved(identity.replace_seen(None, Some(old), far())).expect("a pin in force");
    assert_ne!(in_force, old);
    assert_eq!(key_pin(&ready(&identity)), in_force);
    assert!(identity.seen().settled);
    assert_eq!(key_pin(&ready(&open(root.path()))), in_force);
}
