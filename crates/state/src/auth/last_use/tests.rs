//! The uses wait in memory, and one write takes them.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use tadoru_core::{Acting, Role, UnixSeconds};

use super::KEPT;
use crate::Vouch;
use crate::auth::{AccountCredential, AuthStore, PasswordWrite, Session, Token, TokenKind};
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);

/// A store with one account, the tokens `t-1` and `t-2`, and the session `s-1`.
fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let account = store
        .create_account(
            "bob",
            Role::Operator,
            None,
            None,
            Vouch::Host,
            &Acting::server(),
            NOW,
        )
        .unwrap()
        .unwrap();
    for id in ["t-1", "t-2"] {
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
    }
    let session = Session {
        id: String::from("s-1"),
        verifier: String::from("the-hash-of-the-secret"),
        account: account.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: NOW,
        expires_at: at(2_000),
    };
    assert_eq!(
        store.start_session(&session, &account.mark, None).unwrap(),
        PasswordWrite::Done
    );
    (dir, store)
}

fn token(id: &str) -> AccountCredential {
    AccountCredential::Token(id.to_string())
}

fn session() -> AccountCredential {
    AccountCredential::Session(String::from("s-1"))
}

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

/// The stored last use of each token by id, and then of each session.
fn stored(dir: &std::path::Path) -> Vec<Option<i64>> {
    let connection = Connection::open(dir.join(FILE)).unwrap();
    let mut all = Vec::new();
    for table in ["tokens", "sessions"] {
        let mut read = connection
            .prepare(&format!("SELECT last_used_at FROM {table} ORDER BY id"))
            .unwrap();
        let rows = read
            .query_map([], |row| row.get::<_, Option<i64>>(0))
            .unwrap();
        all.extend(rows.map(Result::unwrap));
    }
    all
}

/// Run `statements` beside the store.
fn run(dir: &std::path::Path, statements: &str) {
    Connection::open(dir.join(FILE))
        .unwrap()
        .execute_batch(statements)
        .unwrap();
}

#[test]
fn a_use_writes_nothing_until_the_write_which_takes_the_latest_of_each() {
    let (dir, store) = store();
    // It moves at each commit of another connection, so it tells whether the store wrote.
    let beside = Connection::open(dir.path().join(FILE)).unwrap();
    let commits = || -> i64 {
        beside
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .unwrap()
    };
    let before = commits();
    for second in 0..1_000 {
        store.note_use(token("t-1"), at(second));
    }
    store.note_use(session(), at(7));
    assert_eq!(stored(dir.path()), [None, None, None]);
    assert_eq!(store.unwritten_use(&token("t-1")), Some(at(999)));
    assert_eq!(commits(), before);

    assert_eq!(store.write_last_uses().unwrap(), 2);
    assert_eq!(stored(dir.path()), [Some(999), None, Some(7)]);
    assert_eq!(store.unwritten_use(&token("t-1")), None);

    let written = commits();
    assert_ne!(written, before);
    assert_eq!(store.write_last_uses().unwrap(), 0);
    assert_eq!(commits(), written, "a write with nothing to say");
}

#[test]
fn a_revoked_credential_takes_no_row_and_leaves_the_map() {
    let (dir, store) = store();
    store.note_use(token("t-1"), at(5));
    store.note_use(token("t-2"), at(6));
    store.note_use(session(), at(7));
    run(
        dir.path(),
        "DELETE FROM tokens WHERE id = 't-1'; DELETE FROM sessions",
    );

    assert_eq!(store.write_last_uses().unwrap(), 1);
    assert_eq!(stored(dir.path()), [Some(6)]);
    assert_eq!(store.unwritten_use(&token("t-1")), None);
    assert_eq!(store.unwritten_use(&session()), None);
}

#[test]
fn a_write_that_fails_keeps_the_uses_for_the_next() {
    let (dir, store) = store();
    run(
        dir.path(),
        "CREATE TRIGGER refuse_uses BEFORE UPDATE OF last_used_at ON tokens
         BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    );
    store.note_use(token("t-1"), at(5));
    store.note_use(session(), at(7));
    store.write_last_uses().unwrap_err();
    assert_eq!(store.unwritten_use(&token("t-1")), Some(at(5)));
    assert_eq!(store.unwritten_use(&session()), Some(at(7)));
    // The whole write is one transaction.
    assert_eq!(stored(dir.path()), [None, None, None]);

    run(dir.path(), "DROP TRIGGER refuse_uses");
    assert_eq!(store.write_last_uses().unwrap(), 2);
    assert_eq!(stored(dir.path()), [Some(5), None, Some(7)]);
}

#[test]
fn a_full_map_keeps_no_new_credential_and_still_moves_the_held_ones() {
    let (_dir, store) = store();
    for held in 0..KEPT {
        store.note_use(token(&held.to_string()), at(1));
    }
    store.note_use(token("t-1"), at(2));
    store.note_use(token("0"), at(3));
    assert_eq!(store.unwritten_use(&token("t-1")), None);
    assert_eq!(store.unwritten_use(&token("0")), Some(at(3)));

    // The write makes room.
    store.write_last_uses().unwrap();
    store.note_use(token("t-1"), at(4));
    assert_eq!(store.unwritten_use(&token("t-1")), Some(at(4)));
}
