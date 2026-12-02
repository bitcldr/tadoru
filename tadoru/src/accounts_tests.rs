//! Tests of `tadoru accounts` against the store that it changes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// A state root with alice, an admin, and bob, an operator, both with the password of `passphrase`
/// beside it.
fn two_accounts() -> (tempfile::TempDir, Roots, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
    for (name, role) in [("alice", "admin"), ("bob", "operator")] {
        let add = AccountCommand::Add {
            name: name.to_string(),
            role: role.to_string(),
            password_file: Some(passphrase.clone()),
            display: None,
        };
        with_store(add, &roots, 100).unwrap();
    }
    (dir, roots, passphrase)
}

/// An API token of `owner`, put straight into the store.
fn token_of(store: &AuthStore, id: &str, owner: &state::Account) {
    let token = state::Token {
        id: id.to_string(),
        verifier: String::from("hashed"),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(owner.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    };
    store
        .put_token(&token, None, UnixSeconds::new(100))
        .unwrap();
}

/// `tadoru accounts password` takes the path of a new password of the API: the API tokens of that
/// account end with its sessions, and those of another account stay. Break: have the command keep
/// the tokens, as by a write of the verifier of its own.
#[test]
fn the_password_command_ends_the_api_tokens_of_the_account() {
    let (_dir, roots, passphrase) = two_accounts();
    {
        let store = AuthStore::open(&roots.state.path).unwrap();
        let alice = store.account_named("alice").unwrap().unwrap();
        let bob = store.account_named("bob").unwrap().unwrap();
        token_of(&store, "alice-1", &alice);
        token_of(&store, "alice-2", &alice);
        token_of(&store, "bob-1", &bob);
    }

    let password = AccountCommand::Password {
        name: "alice".to_string(),
        password_file: passphrase,
    };
    with_store(password, &roots, 200).unwrap();

    let store = AuthStore::open(&roots.state.path).unwrap();
    assert_eq!(store.token("alice-1").unwrap(), None);
    assert_eq!(store.token("alice-2").unwrap(), None);
    assert!(
        store.token("bob-1").unwrap().is_some(),
        "the token of another account ended"
    );
    let ended = store
        .account_changes(10)
        .unwrap()
        .into_iter()
        .filter(|row| row.action == "revoke-token" && row.actor == AccountChange::CLI)
        .count();
    assert_eq!(ended, 2, "the history does not name each token that ended");
}

/// The line of the command counts the tokens that ended, so the owner of a script that stops knows
/// why. Break: print the line of the sessions alone.
#[test]
fn the_line_of_a_new_password_counts_the_tokens_that_ended() {
    assert_eq!(
        password_set("alice", 0),
        "alice has a new password. Their sessions ended, and they had no API token"
    );
    assert_eq!(
        password_set("alice", 1),
        "alice has a new password. Their sessions ended, and their 1 API token ended too"
    );
    assert_eq!(
        password_set("alice", 3),
        "alice has a new password. Their sessions ended, and their 3 API tokens ended too"
    );
}
