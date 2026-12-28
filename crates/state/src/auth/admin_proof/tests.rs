//! When the proof of an administrator holds, and when it does not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{Acting, Role, UnixSeconds};

use crate::Vouch;
use crate::auth::in_use::tests::proved_by;
use crate::auth::{Account, AuthStore, Change, Changed, PersonProved, Session};
use crate::{GroupMade, MemberAdded, PasswordWrite};

/// The end of the session of the proof.
const END: i64 = 10_000;

struct Store {
    _dir: tempfile::TempDir,
    store: AuthStore,
}

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

fn store() -> Store {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    // Another administrator stays, so the person can lose the role.
    account(&store, "root", Role::Admin);
    Store { _dir: dir, store }
}

fn account(store: &AuthStore, name: &str, role: Role) -> Account {
    store
        .create_account(
            name,
            role,
            None,
            Some("a-verifier"),
            Vouch::Host,
            &Acting::server(),
            at(100),
        )
        .unwrap()
        .unwrap()
}

/// The proof of `person` by a session of it that ends at [`END`].
fn proof(store: &AuthStore, person: &Account) -> PersonProved {
    let session = Session {
        id: String::from("s-1"),
        verifier: String::from("the-hash-of-the-secret"),
        account: person.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: at(100),
        expires_at: at(END),
    };
    let started = store.start_session(&session, &person.mark, None).unwrap();
    assert!(started.is_done());
    proved_by("s-1", person)
}

/// Whether a write of an administrator would go on. Each refusal of this module is [`PasswordWrite::Moved`].
fn spent(store: &AuthStore, proved: &PersonProved, now: i64) -> bool {
    let answer = store
        .write(
            |transaction| proved.spend_as_admin(transaction, at(now)),
            |_| false,
        )
        .unwrap();
    assert_ne!(answer, PasswordWrite::FactorOn);
    answer.is_done()
}

fn role(store: &AuthStore, person: &Account, role: Role) {
    let change = Change {
        role: Some(role),
        ..Change::default()
    };
    let changed = store
        .change_account(&person.id, &change, Vouch::Host, &Acting::server(), at(200))
        .unwrap();
    assert!(matches!(changed, Changed::Applied { .. }), "{changed:?}");
}

#[test]
fn an_administrator_by_the_own_role_holds_until_the_session_ends() {
    let held = store();
    let person = account(&held.store, "person", Role::Admin);
    let proved = proof(&held.store, &person);
    assert!(spent(&held.store, &proved, END - 1));
    assert!(!spent(&held.store, &proved, END));
    assert!(!spent(&held.store, &proved, END + 1));
}

#[test]
fn a_person_with_no_admin_right_does_not_hold() {
    let held = store();
    let person = account(&held.store, "person", Role::Operator);
    let proved = proof(&held.store, &person);
    assert!(!spent(&held.store, &proved, 200));
}

/// Break: take the right from before the write.
#[test]
fn a_role_that_was_taken_does_not_hold() {
    let held = store();
    let person = account(&held.store, "person", Role::Admin);
    let proved = proof(&held.store, &person);
    role(&held.store, &person, Role::Viewer);
    assert!(!spent(&held.store, &proved, 200));
}

/// A group gives the right and takes it again, and neither moves the mark of the account. Break: ask the
/// mark alone, or the own role alone.
#[test]
fn an_administrator_by_a_group_holds_while_it_is_a_member() {
    let held = store();
    let store = &held.store;
    let person = account(store, "person", Role::Operator);
    let by = Acting::server();
    let made = store
        .create_account_group("admins", Role::Admin, Vouch::Host, &by, at(100))
        .unwrap();
    let GroupMade::Applied(group) = made else {
        panic!("{made:?}")
    };
    let added = store
        .add_group_member(&group.id, &person.id, Vouch::Host, &by, at(100))
        .unwrap();
    assert!(matches!(added, MemberAdded::Applied), "{added:?}");
    let person = store.account(&person.id).unwrap().unwrap();
    let proved = proof(store, &person);
    assert!(spent(store, &proved, 200));

    assert!(
        store
            .remove_group_member(&group.id, &person.id, &by, at(200))
            .unwrap()
    );
    assert_eq!(
        store.account(&person.id).unwrap().unwrap().mark,
        person.mark
    );
    assert!(!spent(store, &proved, 200));
}

/// What the proof itself stood on holds too.
#[test]
fn a_session_that_went_does_not_hold() {
    let held = store();
    let person = account(&held.store, "person", Role::Admin);
    let proved = proof(&held.store, &person);
    assert!(held.store.forget_session("s-1", None, at(200)).unwrap());
    assert!(!spent(&held.store, &proved, 200));
}
