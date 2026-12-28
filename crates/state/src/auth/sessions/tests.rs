//! Who ends which session, what each end writes, and the most sessions of an account.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::Vouch;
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
            .create_account(
                name,
                role,
                None,
                Some("a-verifier"),
                Vouch::Host,
                &Acting::server(),
                NOW,
            )
            .unwrap()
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

fn row(account: &Account, id: &str, created: i64) -> Session {
    Session {
        id: id.to_string(),
        verifier: String::from("the-hash-of-the-secret"),
        account: account.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: at(created),
        expires_at: at(10_000),
    }
}

/// Start the session `id` of `account` at `created`, which ends at 10,000.
fn start(store: &AuthStore, account: &Account, id: &str, created: i64, from: LoginFrom) {
    let session = row(account, id, created);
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

/// `account` with the session `session`, as [`start`] makes it.
fn asker(account: &Account, session: &str) -> Asker {
    Asker {
        account: account.id.clone(),
        proved: ProvedBy::session(&row(account, session, 0)),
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
        store.end_session(&bob, "r-1", &by, &|| NOW).unwrap(),
        SessionsEnded::NotTheirs
    );
    assert_eq!(
        store.end_session(&bob, "no-such", &by, &|| NOW).unwrap(),
        SessionsEnded::NotThere
    );
    assert_eq!(
        store
            .end_sessions_of(&bob, &held.root.id, None, &by, &|| NOW)
            .unwrap(),
        SessionsEnded::NotTheirs
    );
    assert_eq!(ends(store), []);

    for _ in 0..2 {
        let _ = store.end_session(&bob, "b-2", &by, &|| NOW).unwrap();
    }
    let root = asker(&held.root, "r-1");
    assert_eq!(
        store.end_session(&root, "b-3", &by, &|| NOW).unwrap(),
        SessionsEnded::Ended(1)
    );
    let ended: Vec<String> = ends(store).into_iter().map(|(id, _)| id).collect();
    assert_eq!(ended, ["b-2", "b-3"]);
    assert_eq!(ids(store, &held.bob), ["b-1"]);
    assert_eq!(ids(store, &held.root), ["r-1"]);
}

/// The asker of `account` by a token with no end, which lives on where each session ran out.
fn lasting(store: &AuthStore, account: &Account, id: &str) -> Asker {
    let token = Token {
        id: id.to_string(),
        verifier: String::from("the-hash-of-the-secret"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    };
    store.put_token(&token, &Acting::server(), NOW).unwrap();
    Asker {
        account: account.id.clone(),
        proved: ProvedBy::token(id),
    }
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
            .end_sessions_of(&root, "no-such", None, &by, &|| NOW)
            .unwrap(),
        SessionsEnded::NotThere
    );
    // Past the end of each session, so none of them counts.
    let late = at(20_000);
    assert_eq!(
        store
            .end_session(&lasting(store, &held.root, "t-root"), "b-1", &by, &|| late)
            .unwrap(),
        SessionsEnded::NotThere
    );
    let bob = asker(&held.bob, "b-2");
    assert_eq!(
        store
            .end_sessions_of(&bob, &held.bob.id, Some("b-2"), &by, &|| NOW)
            .unwrap(),
        SessionsEnded::Ended(2)
    );
    assert_eq!(ids(store, &held.bob), ["b-2"]);
    assert_eq!(
        store
            .end_sessions_of(
                &lasting(store, &held.bob, "t-bob"),
                &held.bob.id,
                None,
                &by,
                &|| late
            )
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
            Vouch::Host,
            &Acting::server(),
            NOW,
        )
        .unwrap()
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
        proved: ProvedBy::token("t-1"),
    };

    let change = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    let changed = store
        .change_account(&held.root.id, &change, Vouch::Host, &by, NOW)
        .unwrap();
    assert!(matches!(changed, Changed::Applied { .. }), "{changed:?}");
    let root = asker(&held.root, "r-1");
    assert_eq!(
        store.end_session(&root, "b-1", &by, &|| NOW).unwrap(),
        SessionsEnded::NotTheirs
    );
    assert_eq!(
        store
            .end_sessions_of(&root, &held.bob.id, None, &by, &|| NOW)
            .unwrap(),
        SessionsEnded::NotTheirs
    );

    let gone = store.forget_token(&with_token, "t-1", &by, &|| NOW);
    assert_eq!(gone.unwrap(), TokenRevoked::Revoked);
    assert_eq!(
        store.end_session(&with_token, "b-1", &by, &|| NOW).unwrap(),
        SessionsEnded::Unproved
    );
    assert_eq!(
        store
            .end_sessions_of(&with_token, &held.bob.id, None, &by, &|| NOW)
            .unwrap(),
        SessionsEnded::Unproved
    );
    assert_eq!(ids(store, &held.bob), ["b-1"]);
    assert_eq!(ends(store), []);
}

/// A credential whose time is over ends nothing, also where its row is still there, and its time is read
/// inside the write. Breaks: judge the credential by its row alone, or read the clock before the write.
#[test]
fn a_credential_that_ran_out_ends_nothing() {
    let held = store();
    let store = &held.store;
    plain(store, &held.root, "r-1");
    plain(store, &held.bob, "b-1");
    let token = Token {
        id: String::from("t-1"),
        verifier: String::from("the-hash-of-the-secret"),
        kind: TokenKind::Api,
        label: None,
        account: Some(held.root.id.clone()),
        created_at: NOW,
        expires_at: Some(at(10_000)),
        spent_at: None,
    };
    store.put_token(&token, &Acting::server(), NOW).unwrap();
    let with_token = Asker {
        account: held.root.id.clone(),
        proved: ProvedBy::token("t-1"),
    };
    let file = held._dir.path().join(sqlite_base::part::FILE);
    let by = Acting::server();
    for over in [at(10_000), at(10_001)] {
        let clock = || {
            let other = rusqlite::Connection::open(&file).unwrap();
            other.busy_timeout(std::time::Duration::ZERO).unwrap();
            assert!(
                other.execute_batch("BEGIN IMMEDIATE").is_err(),
                "the clock was read outside the write"
            );
            over
        };
        for asker in [&asker(&held.root, "r-1"), &with_token] {
            assert_eq!(
                store.end_session(asker, "b-1", &by, &clock).unwrap(),
                SessionsEnded::Unproved
            );
            assert_eq!(
                store
                    .end_sessions_of(asker, &held.bob.id, None, &by, &clock)
                    .unwrap(),
                SessionsEnded::Unproved
            );
        }
    }
    assert_eq!(ids(store, &held.bob), ["b-1"]);
    assert_eq!(ends(store), []);
}

/// A session that ran out before the write of a login does not count for the limit, so it gets no row and
/// no session that counts goes. Break: count at the time of the new session.
#[test]
fn a_session_that_ran_out_before_the_write_makes_room() {
    let held = store();
    let store = &held.store;
    for n in 0..SESSIONS_OF_AN_ACCOUNT {
        plain(store, &held.bob, &format!("b-{n:02}"));
    }
    // Each of them ends at 10,000. This one is made to end sooner.
    let file = held._dir.path().join(sqlite_base::part::FILE);
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute(
            "UPDATE sessions SET expires_at = 1500 WHERE id = 'b-00'",
            [],
        )
        .unwrap();

    let from = LoginFrom::new(None, None, None, || at(2_000));
    start(store, &held.bob, "new", 1_000, from);

    assert_eq!(ends(store), []);
    assert!(ids(store, &held.bob).contains(&String::from("b-01")));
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
    let from = LoginFrom::new(Some(address), Some(5), Some(&agent), || NOW);
    start(store, &held.bob, "tcp", 1_000, from);
    start(
        store,
        &held.bob,
        "socket",
        1_000,
        LoginFrom::new(None, Some(998), None, || NOW),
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

/// A person revokes an own token, and an administrator any one, as the write itself finds the right. A person whose
/// provider gives the role `admin` revokes the token of root, and no longer once that login stops to count. A
/// credential that ran out by the clock of the write revokes nothing. Breaks: take the token of anybody, judge the
/// credential by its row alone, or answer before the look at the asker.
#[test]
fn the_write_of_a_revocation_asks_who_can_do_it() {
    use crate::auth::hooks::{
        count_outside, put_outside_group, put_outside_identity, put_sign_in_state,
    };
    let held = store();
    let store = &held.store;
    let by = Acting::server();
    plain(store, &held.bob, "b-1");
    let token = |id: &str, account: &Account| {
        let token = Token {
            id: id.to_owned(),
            verifier: String::from("the-hash-of-the-secret"),
            kind: TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: NOW,
            expires_at: None,
            spent_at: None,
        };
        store.put_token(&token, &by, NOW).unwrap();
    };
    token("r-t", &held.root);
    token("r-u", &held.root);
    token("b-t", &held.bob);
    let bob = asker(&held.bob, "b-1");
    let revoke = |id: &str, now| store.forget_token(&bob, id, &by, &|| now).unwrap();

    assert_eq!(revoke("r-t", NOW), TokenRevoked::NotTheirs);
    let made = store.create_account_group("chiefs", Role::Admin, Vouch::Host, &by, NOW);
    let crate::GroupMade::Applied(group) = made.unwrap() else {
        panic!("the group is not there");
    };
    let issuer = "https://login.home.example";
    put_sign_in_state(store, Some(issuer), Some([7; 16]), 30).unwrap();
    put_outside_identity(store, "link", &held.bob.id, issuer, Some(NOW)).unwrap();
    put_outside_group(store, "link", &group.id).unwrap();
    count_outside(store, true).unwrap();
    assert_eq!(revoke("r-t", NOW), TokenRevoked::Revoked);
    assert_eq!(revoke("r-t", NOW), TokenRevoked::NotThere);

    count_outside(store, false).unwrap();
    assert_eq!(revoke("r-u", NOW), TokenRevoked::NotTheirs);
    assert_eq!(revoke("b-t", at(1_000_000_000)), TokenRevoked::Unproved);
    assert!(store.token("r-u").unwrap().is_some());
    assert!(store.token("b-t").unwrap().is_some());
    assert_eq!(revoke("b-t", NOW), TokenRevoked::Revoked);
    let revoked = store.account_changes(100).unwrap();
    let revoked = revoked
        .iter()
        .filter(|row| row.action == Some(crate::AccountAction::RevokeToken));
    assert_eq!(revoked.count(), 2, "each token that went has one row");
}
