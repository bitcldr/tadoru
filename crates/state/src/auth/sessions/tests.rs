//! Who ends which session, what each end writes, and the most sessions of an account.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;
use crate::auth::{Account, Change, Changed, PasswordWrite, Token, TokenKind};

const NOW: UnixSeconds = UnixSeconds::new(1_000);

struct Store {
    _dir: tempfile::TempDir,
    store: AuthStore,
    root: Account,
    bob: Account,
}

fn store() -> Store {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let account = |name, role| {
        store
            .create_account(name, role, None, Some("a-verifier"), &Acting::server(), NOW)
            .unwrap()
    };
    let (root, bob) = (account("root", Role::Admin), account("bob", Role::Viewer));
    Store {
        _dir: dir,
        store,
        root,
        bob,
    }
}

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

/// Start the session `id` of `account` at `created`, which ends at 10,000.
fn start(store: &AuthStore, account: &Account, id: &str, created: i64, from: LoginFrom) {
    let session = Session {
        id: id.to_string(),
        verifier: String::from("the-hash-of-the-secret"),
        account: account.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: at(created),
        expires_at: at(10_000),
    };
    assert_eq!(
        store.start_session(&session, &account.mark, from).unwrap(),
        PasswordWrite::Done
    );
}

fn plain(store: &AuthStore, account: &Account, id: &str) {
    start(store, account, id, 1_000, LoginFrom::default());
}

/// The ids of the sessions of `account` that count, sorted.
fn ids(store: &AuthStore, account: &Account) -> Vec<String> {
    let mut ids: Vec<String> = store
        .sessions(Some(&account.id), NOW)
        .unwrap()
        .into_iter()
        .map(|session| session.id)
        .collect();
    ids.sort();
    ids
}

/// The session and the actor of each `end-session` row.
fn ends(store: &AuthStore) -> Vec<(String, String)> {
    let mut rows = store.session_acts(1_000).unwrap();
    rows.reverse();
    rows.into_iter()
        .filter(|row| row.action == "end-session")
        .map(|row| (row.detail.unwrap(), row.actor))
        .collect()
}

fn asker(account: &Account, session: &str) -> Asker {
    Asker {
        account: account.id.clone(),
        credential: AccountCredential::Session(session.to_string()),
    }
}

#[test]
fn a_person_ends_an_own_session_and_an_admin_any_one_and_each_end_has_one_row() {
    let held = store();
    let store = &held.store;
    plain(store, &held.root, "r-1");
    for id in ["b-1", "b-2", "b-3"] {
        plain(store, &held.bob, id);
    }
    let by = Acting::server();
    let bob = asker(&held.bob, "b-1");

    assert_eq!(
        store.end_session(&bob, "r-1", &by, NOW).unwrap(),
        SessionsEnded::NotThere
    );
    assert_eq!(
        store.end_session(&bob, "no-such", &by, NOW).unwrap(),
        SessionsEnded::NotThere
    );
    assert_eq!(
        store
            .end_sessions_of(&bob, &held.root.id, None, &by, NOW)
            .unwrap(),
        SessionsEnded::NotThere
    );
    assert_eq!(ends(store), []);

    for _ in 0..2 {
        let _ = store.end_session(&bob, "b-2", &by, NOW).unwrap();
    }
    let root = asker(&held.root, "r-1");
    assert_eq!(
        store.end_session(&root, "b-3", &by, NOW).unwrap(),
        SessionsEnded::Ended(1)
    );
    let ended: Vec<String> = ends(store).into_iter().map(|(id, _)| id).collect();
    assert_eq!(ended, ["b-2", "b-3"]);
    assert_eq!(ids(store, &held.bob), ["b-1"]);
    assert_eq!(ids(store, &held.root), ["r-1"]);
}

/// The sessions of an account end but the kept one, a session that ran out goes with no row, and an
/// account that is not there answers as one of somebody else.
#[test]
fn the_end_of_all_keeps_the_named_one_and_writes_no_row_for_one_that_ran_out() {
    let held = store();
    let store = &held.store;
    for id in ["b-1", "b-2", "b-3"] {
        plain(store, &held.bob, id);
    }
    plain(store, &held.root, "r-1");
    let by = Acting::server();
    let root = asker(&held.root, "r-1");
    assert_eq!(
        store
            .end_sessions_of(&root, "no-such", None, &by, NOW)
            .unwrap(),
        SessionsEnded::NotThere
    );
    // Past the end of each session, so none of them counts.
    let late = at(20_000);
    assert_eq!(
        store.end_session(&root, "b-1", &by, late).unwrap(),
        SessionsEnded::NotThere
    );
    let bob = asker(&held.bob, "b-2");
    assert_eq!(
        store
            .end_sessions_of(&bob, &held.bob.id, Some("b-2"), &by, NOW)
            .unwrap(),
        SessionsEnded::Ended(2)
    );
    assert_eq!(ids(store, &held.bob), ["b-2"]);
    assert_eq!(
        store
            .end_sessions_of(&bob, &held.bob.id, None, &by, late)
            .unwrap(),
        SessionsEnded::Ended(0)
    );
    assert_eq!(ends(store).len(), 2);
    assert!(store.session("b-2").unwrap().is_none());
}

/// An administrator whose right went after the check of the request ends nothing of somebody else, and a
/// credential that went ends nothing at all. Break: judge the right outside the write.
#[test]
fn a_right_or_a_credential_that_went_ends_nothing() {
    let held = store();
    let store = &held.store;
    let second = store
        .create_account(
            "second",
            Role::Admin,
            None,
            Some("a-verifier"),
            &Acting::server(),
            NOW,
        )
        .unwrap();
    let token = Token {
        id: String::from("t-1"),
        verifier: String::from("the-hash-of-the-secret"),
        kind: TokenKind::Api,
        label: None,
        account: Some(second.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    };
    store.put_token(&token, &Acting::server(), NOW).unwrap();
    plain(store, &held.bob, "b-1");
    plain(store, &held.root, "r-1");
    let by = Acting::server();
    let with_token = Asker {
        account: second.id.clone(),
        credential: AccountCredential::Token(String::from("t-1")),
    };

    let change = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    let changed = store
        .change_account(&held.root.id, &change, &by, NOW)
        .unwrap();
    assert!(matches!(changed, Changed::Applied(_)), "{changed:?}");
    let root = asker(&held.root, "r-1");
    assert_eq!(
        store.end_session(&root, "b-1", &by, NOW).unwrap(),
        SessionsEnded::NotThere
    );
    assert_eq!(
        store
            .end_sessions_of(&root, &held.bob.id, None, &by, NOW)
            .unwrap(),
        SessionsEnded::NotThere
    );

    assert!(store.forget_token("t-1", &by, NOW).unwrap());
    assert_eq!(
        store.end_session(&with_token, "b-1", &by, NOW).unwrap(),
        SessionsEnded::Unproved
    );
    assert_eq!(
        store
            .end_sessions_of(&with_token, &held.bob.id, None, &by, NOW)
            .unwrap(),
        SessionsEnded::Unproved
    );
    assert_eq!(ids(store, &held.bob), ["b-1"]);
    assert_eq!(ends(store), []);
}

/// An account keeps 64 sessions. The login past that ends the oldest one by the time of its start and
/// then by the order of the rows, and never itself, also where all have one second.
#[test]
fn a_login_past_the_most_ends_the_oldest_and_never_its_own() {
    let held = store();
    let store = &held.store;
    plain(store, &held.root, "r-1");
    // Ids that sort against the order of the rows, so an order by id fails.
    let id = |n: usize| format!("b-{:03}", 100 - n);
    for n in 0..SESSIONS_OF_AN_ACCOUNT {
        plain(store, &held.bob, &id(n));
    }
    assert_eq!(ids(store, &held.bob).len(), SESSIONS_OF_AN_ACCOUNT);
    assert_eq!(ends(store), []);

    plain(store, &held.bob, "new");
    let now = ids(store, &held.bob);
    assert_eq!(now.len(), SESSIONS_OF_AN_ACCOUNT);
    assert!(now.contains(&String::from("new")));
    assert!(!now.contains(&id(0)), "the first row stays");
    assert_eq!(ends(store), [(id(0), Acting::server().id().to_string())]);
    assert_eq!(ids(store, &held.root), ["r-1"]);

    // A session of an earlier second goes before each of this one.
    start(store, &held.bob, "earlier", 999, LoginFrom::default());
    assert!(ids(store, &held.bob).contains(&String::from("earlier")));
    plain(store, &held.bob, "newest");
    assert!(!ids(store, &held.bob).contains(&String::from("earlier")));
}

/// The client and the agent of a login, and the later of the two times of the last use.
#[test]
fn a_session_keeps_where_it_came_from_and_shows_the_later_last_use() {
    let held = store();
    let store = &held.store;
    let address: IpAddr = "192.0.2.7".parse().unwrap();
    let mut agent = b"a\x1b[31m\x00b\xe2\x80\xae\x7f~ ".to_vec();
    agent.extend(std::iter::repeat_n(b'x', 300));
    let from = LoginFrom::new(Some(address), Some(5), Some(&agent));
    start(store, &held.bob, "tcp", 1_000, from);
    start(
        store,
        &held.bob,
        "socket",
        1_000,
        LoginFrom::new(None, Some(998), None),
    );

    let listed = |id: &str| {
        store
            .sessions(None, NOW)
            .unwrap()
            .into_iter()
            .find(|session| session.id == id)
            .unwrap()
    };
    let tcp = listed("tcp");
    assert_eq!(tcp.client.as_deref(), Some("192.0.2.7"));
    let kept = tcp.agent.unwrap();
    assert_eq!(kept.len(), 200);
    assert!(kept.starts_with("a?[31m?b????~ xx"), "{kept}");
    let socket = listed("socket");
    assert_eq!(socket.client.as_deref(), Some("uid:998"));
    assert_eq!((socket.agent, socket.last_used_at), (None, None));

    let used = AccountCredential::Session(String::from("tcp"));
    store.note_use(used.clone(), at(2_000));
    assert_eq!(listed("tcp").last_used_at, Some(at(2_000)));
    store.write_last_uses().unwrap();
    assert_eq!(listed("tcp").last_used_at, Some(at(2_000)));
    store.note_use(used.clone(), at(1_500));
    assert_eq!(listed("tcp").last_used_at, Some(at(2_000)));
    store.note_use(used, at(3_000));
    assert_eq!(listed("tcp").last_used_at, Some(at(3_000)));
}
