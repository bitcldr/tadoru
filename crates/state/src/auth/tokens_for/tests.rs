//! A token that an administrator makes for an account: what the write asks, and what the list says.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tadoru_core::{Acting, Role, UnixSeconds};

use super::{ListedToken, TokenMade};
use crate::auth::in_use::tests::proved_by;
use crate::auth::{
    Account, AccountCredential, AuthStore, Change, PersonProved, Session, Token, TokenKind,
};
use crate::{PasswordWrite, Vouch};

const END: i64 = 10_000;

struct Store {
    _dir: tempfile::TempDir,
    store: AuthStore,
    admin: Account,
    script: Account,
}

fn at(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds)
}

fn account(store: &AuthStore, name: &str, role: Role, verifier: Option<&str>) -> Account {
    store
        .create_account(
            name,
            role,
            None,
            verifier,
            Vouch::Host,
            &Acting::server(),
            at(100),
        )
        .unwrap()
        .unwrap()
}

/// An administrator, and a `limited` account with no password.
fn store() -> Store {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    // Another administrator stays, so the first one can lose the role.
    account(&store, "root", Role::Admin, Some("a-verifier"));
    let admin = account(&store, "person", Role::Admin, Some("a-verifier"));
    let script = account(&store, "script", Role::Limited, None);
    Store {
        _dir: dir,
        store,
        admin,
        script,
    }
}

fn proof(store: &AuthStore, person: &Account) -> PersonProved {
    let session = Session {
        id: format!("s-{}", person.name),
        verifier: String::from("the-hash-of-the-secret"),
        account: person.id.clone(),
        csrf: String::from("the-forgery-token"),
        created_at: at(100),
        expires_at: at(END),
    };
    let started = store.start_session(&session, &person.mark, None).unwrap();
    assert!(started.is_done());
    proved_by(&session.id, person)
}

fn token(id: &str, account: &str, expires_at: Option<i64>) -> Token {
    Token {
        id: id.to_owned(),
        verifier: String::from("the-hash-of-the-token"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.to_owned()),
        created_at: at(200),
        expires_at: expires_at.map(at),
        spent_at: None,
    }
}

impl Store {
    fn make(&self, proved: &PersonProved, token: &Token) -> TokenMade {
        self.store
            .put_token_for(token, proved, &Acting::server(), || at(200))
            .unwrap()
    }

    fn listed(&self) -> Vec<ListedToken> {
        self.store.listed_tokens().unwrap()
    }

    fn off(&self, account: &Account) {
        let change = Change {
            disabled: Some(true),
            ..Change::default()
        };
        self.store
            .change_account(
                &account.id,
                &change,
                Vouch::Host,
                &Acting::server(),
                at(150),
            )
            .unwrap();
    }
}

#[test]
fn a_token_for_another_account_names_its_maker() {
    let held = store();
    let proved = proof(&held.store, &held.admin);
    let made = held.make(&proved, &token("t-1", &held.script.id, Some(500)));
    assert_eq!(made, TokenMade::Written);

    let listed = &held.listed()[0];
    assert_eq!(listed.token.account.as_ref(), Some(&held.script.id));
    assert_eq!(listed.token.expires_at, Some(at(500)));
    assert_eq!(listed.made_by.as_ref(), Some(&held.admin.id));
    assert_eq!(listed.made_by_name.as_deref(), Some("person"));
    assert_eq!(listed.last_used_at, None);

    // A use that waits for its write shows.
    held.store
        .note_use(AccountCredential::Token(String::from("t-1")), at(300));
    assert_eq!(held.listed()[0].last_used_at, Some(at(300)));
    held.store.write_last_uses().unwrap();
    assert_eq!(held.listed()[0].last_used_at, Some(at(300)));

    // A maker that is gone leaves its id and no name, and the token stays.
    held.store
        .remove_account(&held.admin.id, Vouch::Host, &Acting::server(), at(400))
        .unwrap();
    let listed = &held.listed()[0];
    assert_eq!(listed.made_by.as_ref(), Some(&held.admin.id));
    assert_eq!(listed.made_by_name, None);
}

#[test]
fn a_token_for_the_own_account_names_no_maker() {
    let held = store();
    let proved = proof(&held.store, &held.admin);
    let made = held.make(&proved, &token("t-1", &held.admin.id, None));
    assert_eq!(made, TokenMade::Written);
    assert_eq!(held.listed()[0].made_by, None);
}

/// An id longer than any account has is no account, and not a failure of the store.
#[test]
fn a_very_long_id_is_no_account() {
    let held = store();
    let proved = proof(&held.store, &held.admin);
    let long = "a".repeat(2000);
    assert_eq!(
        held.make(&proved, &token("t-1", &long, None)),
        TokenMade::NotThere
    );
}

/// Break: write without the question of the account.
#[test]
fn an_account_that_is_off_or_gone_takes_no_token() {
    let held = store();
    let proved = proof(&held.store, &held.admin);
    held.off(&held.script);
    assert_eq!(
        held.make(&proved, &token("t-1", &held.script.id, None)),
        TokenMade::Off
    );
    assert_eq!(
        held.make(&proved, &token("t-2", "no-such-account", None)),
        TokenMade::NotThere
    );
    assert!(held.listed().is_empty());
}

/// One way to take the right away.
type Lose = fn(&Store);

/// What took the right away between the check of the password and the write refuses the write, and says
/// nothing about the account. Break: leave the question of the right out of the write, or ask it after the
/// question of the account.
#[test]
fn an_administrator_who_lost_the_right_writes_nothing() {
    let lose: [(&str, Lose); 4] = [
        ("role", |held| {
            let change = Change {
                role: Some(Role::Operator),
                ..Change::default()
            };
            held.store
                .change_account(
                    &held.admin.id,
                    &change,
                    Vouch::Host,
                    &Acting::server(),
                    at(150),
                )
                .unwrap();
        }),
        ("off", |held| held.off(&held.admin)),
        ("logged out", |held| {
            assert!(
                held.store
                    .forget_session("s-person", None, at(150))
                    .unwrap()
            );
        }),
        ("session ran out", |held| {
            let change = "UPDATE sessions SET expires_at = 200";
            held.store.locked().execute(change, []).unwrap();
        }),
    ];
    for (name, lose) in lose {
        let held = store();
        let proved = proof(&held.store, &held.admin);
        lose(&held);
        for account in [held.script.id.as_str(), "no-such-account"] {
            assert_eq!(
                held.make(&proved, &token("t-1", account, None)),
                TokenMade::Refused(PasswordWrite::Moved),
                "{name} {account}"
            );
        }
        assert!(held.listed().is_empty(), "{name}");
    }
}
