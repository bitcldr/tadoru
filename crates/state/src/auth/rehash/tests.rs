//! The write of a new hash of the same password.

use tadoru_core::{Acting, Role, UnixSeconds};

use super::*;
use crate::auth::zero_tests::places;
use crate::auth::{Account, Session, Token, TokenKind, Vouch};

const NOW: UnixSeconds = UnixSeconds::new(1_000);

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

/// A usable verifier whose salt and hash repeat `letter`, which is of no password.
fn of(letter: char, costs: &str) -> String {
    let text = |length| String::from(letter).repeat(length);
    // The last character of each text holds bits that must be zero, and `A` is all zero.
    let verifier = format!("$argon2id$v=19${costs}$c{}A${}A", text(20), text(42));
    assert!(tadoru_core::verifier_is_usable(&verifier), "{verifier}");
    verifier
}

/// A store whose alice and bob have the same weak verifier, each with a session and a token.
fn store() -> (tempfile::TempDir, AuthStore, [Account; 2], String) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let before = of('b', "m=1024,t=1,p=1");
    let accounts = ["alice", "bob"].map(|name| {
        let verifier = Some(before.as_str());
        let made = store.create_account(name, Role::Admin, None, verifier, Vouch::Host, &by(), NOW);
        let account = made.unwrap().unwrap();
        let session = Session {
            id: format!("s-{name}"),
            verifier: String::from("hashed"),
            account: account.id.clone(),
            csrf: String::from("forgery-token"),
            created_at: NOW,
            expires_at: UnixSeconds::new(9_000),
        };
        let started = store.start_session(&session, &account.mark, None);
        assert!(started.unwrap().is_done());
        let token = Token {
            id: format!("t-{name}"),
            verifier: String::from("hashed"),
            kind: TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: NOW,
            expires_at: None,
            spent_at: None,
        };
        store.put_token(&token, &by(), NOW).unwrap();
        account
    });
    (dir, store, accounts, before)
}

/// All that the store has beside the verifier of the account `id`.
fn beside(store: &AuthStore, id: &str) -> impl PartialEq + std::fmt::Debug + use<> {
    let mut accounts = store.accounts().unwrap();
    for account in &mut accounts {
        if account.id == id {
            account.verifier = None;
        }
    }
    (
        accounts,
        store.tokens().unwrap(),
        ["s-alice", "s-bob"].map(|id| store.session(id).unwrap()),
        store.account_changes(1_000).unwrap(),
        store.session_acts(1_000).unwrap(),
    )
}

/// The write changes the verifier of this one account, only from the exact one that was checked, and nothing
/// beside it. Breaks: the write asks for no verifier. It asks for no account. It gives a new mark. It sets the
/// time of the change.
#[test]
fn a_verifier_is_renewed_only_from_the_one_that_was_checked() {
    let (_dir, store, [alice, bob], before) = store();
    let was = beside(&store, &alice.id);
    let after = of('d', "m=19456,t=2,p=1");
    let verifier = |id: &str| store.account(id).unwrap().unwrap().verifier.unwrap();
    for (id, from) in [
        (alice.id.as_str(), after.as_str()),
        (alice.id.as_str(), ""),
        ("nobody", before.as_str()),
    ] {
        assert!(!store.renew_verifier(id, from, &after).unwrap());
        assert_eq!(verifier(&alice.id), before);
    }
    assert!(store.renew_verifier(&alice.id, &before, &after).unwrap());
    assert_eq!(verifier(&alice.id), after);
    assert_eq!(verifier(&bob.id), before);
    assert_eq!(beside(&store, &alice.id), was);
    assert!(!store.renew_verifier(&alice.id, &before, &after).unwrap());
}

/// An account with no password gets none. Break: a missing verifier counts as the same.
#[test]
fn an_account_with_no_password_gets_no_verifier() {
    let (_dir, store, _, before) = store();
    let made = store.create_account("carol", Role::Viewer, None, None, Vouch::Host, &by(), NOW);
    let carol = made.unwrap().unwrap();
    for from in [before.as_str(), ""] {
        assert!(!store.renew_verifier(&carol.id, from, &before).unwrap());
    }
    assert_eq!(store.account(&carol.id).unwrap().unwrap().verifier, None);
}

/// A new verifier that no password can be checked against is refused, and the account keeps its own.
/// Break: no look at the new one.
#[test]
fn a_new_verifier_that_is_not_usable_is_refused() {
    let (_dir, store, [alice, _], before) = store();
    let long = format!("{before}{}", "A".repeat(100_000));
    for after in [
        "",
        "not a verifier",
        &before.replace("m=1024", "m=1"),
        &long,
    ] {
        let refused = store.renew_verifier(&alice.id, &before, after);
        assert!(refused.is_err(), "{after}");
    }
    let now = store.account(&alice.id).unwrap().unwrap();
    assert_eq!(now.verifier, Some(before));
}

/// The weaker verifier is out of the file, the write-ahead log and a new backup after the write, and the new one
/// is in the file. Break: no cut of the log after the write.
#[test]
fn a_renewed_verifier_leaves_no_old_one() {
    let (dir, store, [alice, bob], before) = store();
    // Bob has another one, so each trace of the old text is one of alice.
    let other = of('e', "m=1024,t=1,p=1");
    assert!(store.renew_verifier(&bob.id, &before, &other).unwrap());
    let after = of('d', "m=19456,t=2,p=1");
    let found = |marker: &str| -> Vec<&'static str> {
        let holds = |octets: &[u8]| {
            let mut windows = octets.windows(marker.len());
            windows.any(|window| window == marker.as_bytes())
        };
        let places = places(dir.path()).into_iter();
        places
            .filter_map(|(place, octets)| holds(&octets).then_some(place))
            .collect()
    };
    assert_eq!(found(&before), ["file", "backup"]);
    assert!(store.renew_verifier(&alice.id, &before, &after).unwrap());
    assert_eq!(found(&before), [""; 0]);
    assert_eq!(found(&after), ["file", "backup"]);
    assert_eq!(store.log_cut_pending(), None);
}
