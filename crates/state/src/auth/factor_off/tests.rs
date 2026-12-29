//! The removal of the second factor of one account and of all.

use tadoru_core::Role;

use super::*;
use crate::auth::hooks::put_closed_factor;
use crate::auth::{
    AccountCredential, PasswordChecked, PasswordWrite, PersonProved, Replaced, Session, Stood,
    Token, TokenKind, Vouch,
};

const NOW: UnixSeconds = UnixSeconds::new(1_000);
const LATER: UnixSeconds = UnixSeconds::new(2_000);
const PASSWORD: &str = "a long passphrase";

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

/// A store with root, alice and bob, who are administrators, each with a session `s-NAME` and an API token `t-NAME`.
fn store() -> (tempfile::TempDir, AuthStore, [Account; 3]) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let verifier = tadoru_core::hash_password(&tadoru_core::Secret::new(PASSWORD)).unwrap();
    let accounts = ["root", "alice", "bob"].map(|name| {
        let made = store.create_account(
            name,
            Role::Admin,
            None,
            Some(&verifier),
            Vouch::Host,
            &by(),
            NOW,
        );
        let account = made.unwrap().unwrap();
        let started = store.start_session(&session("s", &account), &account.mark, None);
        assert!(started.unwrap().is_done());
        store.put_token(&token("t", &account), &by(), NOW).unwrap();
        account
    });
    (dir, store, accounts)
}

fn session(id: &str, account: &Account) -> Session {
    Session {
        id: format!("{id}-{}", account.name),
        verifier: String::from("hashed"),
        account: account.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: NOW,
        expires_at: UnixSeconds::new(9_000),
    }
}

fn token(id: &str, account: &Account) -> Token {
    Token {
        id: format!("{id}-{}", account.name),
        verifier: String::from("hashed"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    }
}

/// Run `sql` through a connection of its own, for what no command makes.
fn plant(store: &AuthStore, sql: &str) {
    rusqlite::Connection::open(store.path())
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

fn code(store: &AuthStore, account: &str) {
    let verifier = "c0de".repeat(16);
    plant(
        store,
        &format!(
            "INSERT INTO recovery_codes (account, verifier) VALUES ('{account}', '{verifier}')"
        ),
    );
}

fn codes(store: &AuthStore) -> i64 {
    store
        .locked()
        .query_row("SELECT count(*) FROM recovery_codes", [], |row| row.get(0))
        .unwrap()
}

/// The names of the accounts that have a row `totp-off`, oldest first, with who wrote it.
fn rows(store: &AuthStore) -> Vec<(String, String)> {
    let mut rows = store.account_changes(100).unwrap();
    rows.retain(|row| row.action == Some(AccountAction::FactorOff));
    rows.reverse();
    rows.into_iter().map(|row| (row.name, row.actor)).collect()
}

/// What `account` has, for a test that a write changed none of it.
fn all_of(store: &AuthStore, account: &Account) -> impl PartialEq + std::fmt::Debug + use<> {
    (
        store.account(&account.id).unwrap(),
        store.second_factor(&account.id).unwrap(),
        store.session(&format!("s-{}", account.name)).unwrap(),
        store.tokens().unwrap(),
    )
}

/// The factor, the codes and the session of one account go, with one row, and nobody else loses anything. The seal
/// opens with no key. The password, the role and the API token stay. A second run changes nothing. It also takes a
/// seed that waits for its first code, codes with no factor, and the factor of an account that is off. Breaks, each
/// alone: remove for every account, keep the codes, keep the sessions, or keep the mark.
#[test]
fn the_factor_of_one_account_goes_with_its_codes_and_its_sessions() {
    for (confirmed, coded, off) in [
        (Some(true), true, false),
        (Some(false), false, false),
        (None, true, false),
        (Some(true), false, true),
    ] {
        let name = format!("{confirmed:?} {coded} {off}");
        let (_dir, store, [_, alice, bob]) = store();
        for account in [&alice, &bob] {
            if let Some(confirmed) = confirmed {
                put_closed_factor(&store, &account.id, confirmed.then_some(NOW)).unwrap();
            }
            if coded {
                code(&store, &account.id);
            }
        }
        if off {
            let change = crate::Change {
                disabled: Some(true),
                ..crate::Change::default()
            };
            store
                .change_account(&alice.id, &change, Vouch::Host, &by(), NOW)
                .unwrap();
        }
        let (alice, others) = (
            store.account(&alice.id).unwrap().unwrap(),
            all_of(&store, &bob),
        );
        assert_eq!(store.factor_holders().unwrap(), 2, "{name}");

        let removed = store.remove_factor(&alice.id, &by(), LATER).unwrap();
        let FactorRemoved::Applied { account, sessions } = removed else {
            panic!("{name}: {removed:?}");
        };
        assert_eq!(sessions, usize::from(!off), "{name}");
        assert_ne!(account.mark, alice.mark, "{name}");
        assert_eq!(
            (&account.verifier, account.role, account.disabled_at),
            (&alice.verifier, alice.role, alice.disabled_at),
            "{name}"
        );
        assert_eq!(store.second_factor(&alice.id).unwrap(), None, "{name}");
        assert!(store.session("s-alice").unwrap().is_none(), "{name}");
        assert_eq!(
            store
                .token_in_use("t-alice", NOW, |_| true)
                .unwrap()
                .is_some(),
            !off,
            "{name}"
        );
        assert_eq!(codes(&store), i64::from(coded), "{name}: only those of bob");
        assert!(all_of(&store, &bob) == others, "{name}: bob lost something");
        assert_eq!(
            rows(&store),
            [(String::from("alice"), by().id().to_string())]
        );

        let again = store.remove_factor(&alice.id, &by(), LATER).unwrap();
        assert_eq!(again, FactorRemoved::Nothing(account), "{name}");
        assert_eq!(rows(&store).len(), 1, "{name}");
    }
    let (_dir, store, _) = store();
    let missing = store.remove_factor("nobody", &by(), LATER).unwrap();
    assert_eq!(missing, FactorRemoved::Missing);
}

/// A login, a new token and a new own password that a check before the removal allowed write nothing after it.
/// Break: keep the mark.
#[test]
fn what_was_checked_before_the_removal_writes_nothing() {
    let (_dir, store, [_, alice, _]) = store();
    put_closed_factor(&store, &alice.id, Some(NOW)).unwrap();
    let checked = || {
        let credential = AccountCredential::Session(String::from("s-alice"));
        PasswordChecked::by_password(credential, &alice, &tadoru_core::Secret::new(PASSWORD))
            .unwrap()
            .unwrap()
    };
    let (for_token, for_password) = (PersonProved::of(checked()).unwrap(), checked());
    store.remove_factor(&alice.id, &by(), LATER).unwrap();
    let before = all_of(&store, &alice);

    let started = store.start_session(&session("s2", &alice), &alice.mark, None);
    assert_eq!(started.unwrap(), PasswordWrite::Moved);
    let minted = store.put_api_token(&token("t2", &alice), &for_token, &by(), || LATER);
    assert_eq!(minted.unwrap(), PasswordWrite::Moved);
    let stood = Stood::Checked(&for_password, &|| LATER);
    let replaced = store.set_password(&alice.id, "another", Some(stood), Vouch::Host, &by(), LATER);
    assert_eq!(replaced.unwrap(), Replaced::Moved);
    assert!(all_of(&store, &alice) == before);
}

/// All go in one write, with one row for each account that had something, and an account that had nothing keeps its
/// session and its mark. A second run finds nothing. Breaks, each alone: end every session, or look for factors
/// and not for codes.
#[test]
fn every_factor_goes_and_nobody_else_loses_a_session() {
    let (_dir, store, [root, alice, bob]) = store();
    put_closed_factor(&store, &alice.id, Some(NOW)).unwrap();
    code(&store, &bob.id);
    let kept = all_of(&store, &root);
    assert_eq!(store.factor_holders().unwrap(), 2);

    let removed = store.remove_every_factor(&by(), LATER).unwrap();
    let wanted = FactorsRemoved {
        accounts: 2,
        sessions: 2,
    };
    assert_eq!(removed, wanted);
    assert_eq!((store.factor_holders().unwrap(), codes(&store)), (0, 0));
    for account in [&alice, &bob] {
        let now = store.account(&account.id).unwrap().unwrap();
        assert_ne!(now.mark, account.mark);
        assert!(
            store
                .session(&format!("s-{}", account.name))
                .unwrap()
                .is_none()
        );
    }
    assert!(all_of(&store, &root) == kept);
    let mut named: Vec<_> = rows(&store).into_iter().map(|(name, _)| name).collect();
    named.sort();
    assert_eq!(named, ["alice", "bob"]);

    let again = store.remove_every_factor(&by(), LATER).unwrap();
    assert_eq!((again.accounts, again.sessions), (0, 0));
    assert_eq!(rows(&store).len(), 2);
}

/// A write that fails in the middle of all leaves each row, session and mark. Break: a write for each account.
#[test]
fn a_removal_of_all_that_fails_changes_nothing() {
    let (_dir, store, [_, alice, bob]) = store();
    for account in [&alice, &bob] {
        put_closed_factor(&store, &account.id, Some(NOW)).unwrap();
    }
    let last = alice.id.clone().max(bob.id.clone());
    plant(
        &store,
        &format!(
            "CREATE TRIGGER no_more BEFORE DELETE ON second_factors WHEN old.account = '{last}'
             BEGIN SELECT RAISE(ABORT, 'no more'); END"
        ),
    );
    let before = (all_of(&store, &alice), all_of(&store, &bob));
    store.remove_every_factor(&by(), LATER).unwrap_err();
    assert!((all_of(&store, &alice), all_of(&store, &bob)) == before);
    assert_eq!(rows(&store), []);
}
