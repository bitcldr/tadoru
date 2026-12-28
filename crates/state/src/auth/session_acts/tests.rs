//! Each act of a session has its row in its own write, or does not happen.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use tadoru_core::{Acting, Role, UnixSeconds, WayIn};

use super::SessionAct;
use crate::Vouch;
use crate::auth::{Account, AccountMark, AuthStore, Removed, Session};
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);
const HELD: &str = "a-verifier";

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    (dir, store)
}

fn account(store: &AuthStore, name: &str, role: Role) -> Account {
    store
        .create_account(
            name,
            role,
            None,
            Some(HELD),
            Vouch::Host,
            &Acting::server(),
            NOW,
        )
        .unwrap()
        .unwrap()
}

fn session(id: &str, account: &Account, expires_at: i64) -> Session {
    Session {
        id: id.to_string(),
        verifier: String::from("the-hash-of-the-secret"),
        account: account.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: NOW,
        expires_at: UnixSeconds::new(expires_at),
    }
}

fn admin() -> Acting {
    Acting::session("a-9", "root", "s-9", None)
}

/// The action, the account and the session of each row, oldest first.
fn rows(store: &AuthStore) -> Vec<(String, String, Option<String>)> {
    let mut rows = store.session_acts(100).unwrap();
    rows.reverse();
    rows.into_iter()
        .map(|row| (row.action, row.account, row.detail))
        .collect()
}

fn row(action: &str, account: &Account, session: &str) -> (String, String, Option<String>) {
    (
        action.to_string(),
        account.id.clone(),
        Some(session.to_string()),
    )
}

/// From now on, each write of the ledger of the sessions fails.
fn refuse_rows(dir: &std::path::Path) {
    Connection::open(dir.join(FILE))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refused BEFORE INSERT ON session_acts
             BEGIN SELECT RAISE(ABORT, 'a test refuses the row'); END;",
        )
        .unwrap();
}

/// A login holds who, from where, and the public id of the session, and none of its secrets. Break:
/// take the name from the caller, or write the verifier.
#[test]
fn a_login_has_its_row() {
    let (_dir, store) = store();
    let alice = account(&store, "alice", Role::Admin);
    let client = "192.0.2.7".parse().ok();
    assert!(
        store
            .start_session(
                &session("s-1", &alice, 5_000),
                &store.account(&alice.id).unwrap().unwrap().mark,
                client
            )
            .unwrap()
            .is_done()
    );
    let read = store.session_acts(10).unwrap();
    assert_eq!(
        read,
        [SessionAct {
            seq: 1,
            at: NOW,
            action: String::from("login"),
            account: alice.id.clone(),
            detail: Some(String::from("s-1")),
            actor: alice.id.clone(),
            actor_name: String::from("alice"),
            how: Some(WayIn::Session),
            credential: Some(String::from("s-1")),
            client,
        }]
    );
    let text = format!("{read:?}");
    assert!(!text.contains("the-hash") && !text.contains("the-forgery") && !text.contains(HELD));
}

/// A login that a new password overtook starts nothing and has no row. Break: write the row first.
#[test]
fn a_login_that_did_not_happen_has_no_row() {
    let (_dir, store) = store();
    let alice = account(&store, "alice", Role::Admin);
    assert!(
        !store
            .start_session(
                &session("s-1", &alice, 5_000),
                &AccountMark::from_store([1; 16]),
                None
            )
            .unwrap()
            .is_done()
    );
    assert!(rows(&store).is_empty());
}

/// Where the row cannot be written, a login makes no session, a logout and a new password end none, and
/// an account stays. Break: write the row in a write of its own.
#[test]
fn an_act_with_no_row_does_not_happen() {
    let (dir, store) = store();
    let _other = account(&store, "root", Role::Admin);
    let alice = account(&store, "alice", Role::Admin);
    assert!(
        store
            .start_session(
                &session("s-1", &alice, 5_000),
                &store.account(&alice.id).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    refuse_rows(dir.path());

    assert!(
        store
            .start_session(
                &session("s-2", &alice, 5_000),
                &store.account(&alice.id).unwrap().unwrap().mark,
                None
            )
            .is_err()
    );
    assert_eq!(store.session("s-2").unwrap(), None);
    assert!(store.forget_session("s-1", None, NOW).is_err());
    assert!(
        store
            .set_password(&alice.id, "a-newer-one", None, Vouch::Host, &admin(), NOW)
            .is_err()
    );
    assert!(
        store
            .remove_account(&alice.id, Vouch::Host, &admin(), NOW)
            .is_err()
    );
    assert!(store.session("s-1").unwrap().is_some());
    let still = store.account(&alice.id).unwrap().unwrap();
    assert_eq!(still.verifier.as_deref(), Some(HELD));
}

/// A logout and a new password that meet write one end for the session, whichever comes first. Break:
/// write the row of a logout with no look at what the delete removed.
#[test]
fn a_session_ends_once() {
    for logout_first in [true, false] {
        let (_dir, store) = store();
        let alice = account(&store, "alice", Role::Admin);
        assert!(
            store
                .start_session(
                    &session("s-1", &alice, 5_000),
                    &store.account(&alice.id).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
        );
        let logout = || store.forget_session("s-1", None, NOW).unwrap();
        if logout_first {
            assert!(logout());
            let row = store.session_acts(1).unwrap().remove(0);
            assert_eq!((&row.actor, row.actor_name.as_str()), (&alice.id, "alice"));
            assert_eq!(row.credential.as_deref(), Some("s-1"));
        }
        store
            .set_password(&alice.id, "a-newer-one", None, Vouch::Host, &admin(), NOW)
            .unwrap();
        if !logout_first {
            assert!(!logout());
        }
        let end = if logout_first {
            "logout"
        } else {
            "end-session"
        };
        assert_eq!(
            rows(&store),
            [row("login", &alice, "s-1"), row(end, &alice, "s-1")]
        );
    }
}

/// The removal of an account ends each session that still counts, with a row, and touches no other
/// account. Break: let the delete of the account take the sessions with no word.
#[test]
fn a_removal_records_each_session_that_it_ends() {
    let (_dir, store) = store();
    let root = account(&store, "root", Role::Admin);
    let alice = account(&store, "alice", Role::Admin);
    for (id, whose, until) in [
        ("s-1", &alice, 5_000),
        ("s-2", &alice, 5_000),
        ("s-old", &alice, 1_500),
        ("s-3", &root, 5_000),
    ] {
        assert!(
            store
                .start_session(
                    &session(id, whose, until),
                    &store.account(&whose.id).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
        );
    }
    let later = UnixSeconds::new(2_000);
    let removed = store
        .remove_account(&alice.id, Vouch::Host, &admin(), later)
        .unwrap();
    assert!(matches!(removed, Removed::Applied(_)));
    assert_eq!(
        rows(&store)[4..],
        [
            row("end-session", &alice, "s-1"),
            row("end-session", &alice, "s-2")
        ]
    );
    let last = store.session_acts(1).unwrap().remove(0);
    assert_eq!((last.actor.as_str(), last.at), ("a-9", later));
    assert!(store.session("s-3").unwrap().is_some());
}

/// Nobody asked for the end of a session that ran out, nor for those that a restore ends. Break: write a
/// row for each session that goes.
#[test]
fn an_end_that_nobody_asked_for_has_no_row() {
    let (_dir, store) = store();
    let alice = account(&store, "alice", Role::Admin);
    for (id, until) in [("s-1", 1_500), ("s-2", 5_000)] {
        assert!(
            store
                .start_session(
                    &session(id, &alice, until),
                    &store.account(&alice.id).unwrap().unwrap().mark,
                    None
                )
                .unwrap()
                .is_done()
        );
    }
    assert_eq!(store.prune_sessions(UnixSeconds::new(2_000)).unwrap(), 1);
    assert_eq!(store.forget_every_session().unwrap(), 1);
    assert_eq!(rows(&store).len(), 2);
}

/// An account of an older archive with a longer name than a row holds still logs in and out: the name in
/// the row is cut between two characters. Break: refuse the name.
#[test]
fn a_long_old_name_does_not_stop_a_login() {
    let (dir, store) = store();
    let alice = account(&store, "alice", Role::Admin);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute(
            "UPDATE accounts SET name = ?1",
            [format!("a{}", "é".repeat(1_000))],
        )
        .unwrap();
    assert!(
        store
            .start_session(
                &session("s-1", &alice, 5_000),
                &store.account(&alice.id).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
    assert!(store.forget_session("s-1", None, NOW).unwrap());
    for row in store.session_acts(10).unwrap() {
        assert_eq!(row.actor_name, format!("a{}", "é".repeat(511)));
        assert_eq!(row.actor, alice.id);
    }
}

/// The alarm about guessed logins is a row of the server at the account, and an account that is gone gets
/// none. Break: write the row with no look at the accounts.
#[test]
fn guessed_logins_are_a_row_of_the_server() {
    let (_dir, store) = store();
    let alice = account(&store, "alice", Role::Admin);
    assert!(store.login_guessed(&alice.id, 100, NOW).unwrap());
    assert!(!store.login_guessed("gone", 100, NOW).unwrap());
    let rows = store.session_acts(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "login-guessed");
    assert_eq!(rows[0].account, alice.id);
    assert_eq!(
        rows[0].detail.as_deref(),
        Some("100 failed logins in an hour")
    );
    assert_eq!((rows[0].how, rows[0].client), (Some(WayIn::Server), None));
}

/// Old acts go by their time, then the oldest ones past the bound of an account, and a full account
/// takes no row of another. Break: count the rows of all accounts together, or take the newest.
#[test]
fn old_acts_go_and_a_flood_of_one_account_takes_no_other() {
    let (dir, store) = store();
    let connection = Connection::open(dir.path().join(FILE)).unwrap();
    connection
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
             INSERT INTO session_acts (at, action, object, actor, actor_name, how)
             SELECT 1000 + i, 'login', 'a-1', 'a-1', 'alice', 'session' FROM n;
             INSERT INTO session_acts (at, action, object, actor, actor_name, how)
             VALUES (10, 'login', 'a-2', 'a-2', 'bob', 'session'),
                    (20, 'login', 'a-2', 'a-2', 'bob', 'session');",
        )
        .unwrap();
    drop(connection);
    let before = UnixSeconds::new(20);
    let bound = super::SESSION_ACTS_OF_AN_ACCOUNT;
    assert!(store.session_acts_due(before).unwrap());
    assert_eq!(store.clean_session_acts(before).unwrap(), (1, 999));
    assert_eq!(store.clean_session_acts(before).unwrap(), (0, 501));
    assert_eq!(store.clean_session_acts(before).unwrap(), (0, 0));
    assert!(!store.session_acts_due(before).unwrap());
    let left = store.session_acts(5_000).unwrap();
    assert_eq!(left.len(), bound + 1);
    assert_eq!(left.iter().filter(|act| act.account == "a-2").count(), 1);
    let oldest = left.iter().rfind(|act| act.account == "a-1");
    assert_eq!(oldest.unwrap().at, UnixSeconds::new(1_000 + 1_501));
}
