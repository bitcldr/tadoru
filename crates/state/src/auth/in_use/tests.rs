//! An account that is off proves nobody, and what was checked before a change proves nothing after it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;
use tadoru_core::{Acting, Role, UnixSeconds};

use super::{AccountCredential, AccountMark, PasswordChecked, PersonProved, ProvedBy, Stood};
use crate::Vouch;
use crate::auth::tests::can_log_in;
use crate::auth::{
    Account, AuthStore, Change, Changed, CodeChecked, Removed, Replaced, Session, SetUp, Switched,
    Token, TokenKind,
};
use crate::error::StoreError;
use crate::state_file::STATE_FILE as FILE;

const NOW: UnixSeconds = UnixSeconds::new(1_000);

fn by() -> Acting {
    Acting::cli("root", "uid 0")
}

fn verifier() -> &'static str {
    static MADE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        tadoru_core::hash_password(&tadoru_core::Secret::new(String::from("a long passphrase")))
            .unwrap()
    });
    &MADE
}

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    (dir, store)
}

fn made(store: &AuthStore, name: &str, role: Role) -> Account {
    store
        .create_account(name, role, None, Some(verifier()), Vouch::Host, &by(), NOW)
        .unwrap()
        .unwrap()
}

fn off(store: &AuthStore, account: &Account, disabled: bool) -> Changed {
    let change = Change {
        disabled: Some(disabled),
        ..Change::default()
    };
    store
        .change_account(&account.id, &change, Vouch::Host, &by(), NOW)
        .unwrap()
}

fn now(store: &AuthStore, account: &Account) -> Account {
    store.account(&account.id).unwrap().unwrap()
}

fn session(id: &str, account: &Account) -> Session {
    Session {
        id: id.to_string(),
        verifier: String::from("hashed"),
        account: account.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: NOW,
        expires_at: UnixSeconds::new(9_000),
    }
}

fn open(store: &AuthStore, id: &str, account: &Account) {
    let mark = now(store, account).mark;
    assert!(
        store
            .start_session(&session(id, account), &mark, None)
            .unwrap()
            .is_done()
    );
}

fn token(id: &str, account: &Account) -> Token {
    Token {
        id: id.to_string(),
        verifier: String::from("hashed"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: NOW,
        expires_at: None,
        spent_at: None,
    }
}

fn setup_token(store: &AuthStore, expires_at: i64) {
    store
        .put_setup_token(&Token {
            kind: TokenKind::Setup,
            account: None,
            expires_at: Some(UnixSeconds::new(expires_at)),
            ..token("setup", &made_up())
        })
        .unwrap();
}

/// An account that no store holds, for the fields of a token that names nobody.
fn made_up() -> Account {
    Account {
        id: String::new(),
        name: String::new(),
        role: Role::Viewer,
        display: None,
        verifier: None,
        created_at: NOW,
        updated_at: NOW,
        disabled_at: None,
        mark: AccountMark::from_store([0; 16]),
    }
}

/// The action and the detail of each row about `account`, oldest first.
fn history(store: &AuthStore, account: &Account) -> Vec<(String, Option<String>)> {
    let mut rows = store.account_changes(100).unwrap();
    rows.retain(|row| row.account == account.id);
    rows.reverse();
    rows.into_iter()
        .map(|row| (row.action.unwrap().label().to_string(), row.detail))
        .collect()
}

fn said(action: &str, detail: Option<&str>) -> (String, Option<String>) {
    (action.to_string(), detail.map(ToString::to_string))
}

/// Off ends the sessions and rests the tokens. On gives the tokens back and no session. Break: leave the
/// condition out of one of the reads, or keep the sessions.
#[test]
fn a_token_rests_and_a_session_ends() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    store.put_token(&token("t-1", &alice), &by(), NOW).unwrap();
    let ended = Token {
        expires_at: Some(NOW),
        ..token("t-2", &alice)
    };
    store.put_token(&ended, &by(), NOW).unwrap();
    let spent = Token {
        spent_at: Some(NOW),
        ..token("t-3", &alice)
    };
    store.put_token(&spent, &by(), NOW).unwrap();
    open(&store, "s-1", &alice);
    assert!(store.token_in_use("t-1", NOW, |_| true).unwrap().is_some());
    assert!(store.session_in_use("s-1").unwrap().is_some());

    assert!(matches!(off(&store, &alice, true), Changed::Applied { .. }));
    assert_eq!(now(&store, &alice).disabled_at, Some(NOW));
    assert!(!now(&store, &alice).can_log_in() && now(&store, &alice).has_password());
    assert!(store.token_in_use("t-1", NOW, |_| true).unwrap().is_none());
    assert!(
        store.token("t-1").unwrap().is_some(),
        "an admin still sees the token"
    );
    assert!(store.session("s-1").unwrap().is_none());

    assert!(matches!(
        off(&store, &alice, false),
        Changed::Applied { .. }
    ));
    assert!(now(&store, &alice).can_log_in());
    assert!(store.token_in_use("t-1", NOW, |_| true).unwrap().is_some());
    assert!(store.session("s-1").unwrap().is_none());
    assert_eq!(
        history(&store, &alice)[4..],
        [
            said("disable", None),
            said("enable", Some("1 API token works again"))
        ]
    );
    let acts = store.session_acts(10).unwrap();
    assert_eq!(acts[0].action, "end-session");
}

/// The change says what the switch did, by the rows of its own transaction. A second switch to the same side
/// moves nothing: no row, no new mark, no other time. A change that leaves the switch alone says nothing of
/// it, also for an account that is off. Break: count each row of the sessions, take the switch from what was
/// asked, or write it again.
#[test]
fn a_switch_counts_once_what_it_moved() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    for id in ["t-1", "t-2"] {
        store.put_token(&token(id, &alice), &by(), NOW).unwrap();
    }
    let ended = Token {
        expires_at: Some(NOW),
        ..token("t-3", &alice)
    };
    store.put_token(&ended, &by(), NOW).unwrap();
    open(&store, "s-1", &alice);
    open(&store, "s-2", &alice);
    let ran_out = Session {
        expires_at: NOW,
        ..session("s-3", &alice)
    };
    let started = store.start_session(&ran_out, &alice.mark, None).unwrap();
    assert!(started.is_done(), "{started:?}");

    let switched = |change: &Change, at: i64| match store
        .change_account(&alice.id, change, Vouch::Host, &by(), UnixSeconds::new(at))
        .unwrap()
    {
        Changed::Applied { account, switched } => {
            assert_eq!(account, now(&store, &alice), "the account after the change");
            switched
        }
        other => panic!("{other:?}"),
    };
    let to = |disabled| Change {
        disabled: Some(disabled),
        ..Change::default()
    };
    let role = |role| Change {
        role: Some(role),
        ..Change::default()
    };
    let ends = || {
        let mut acts = store.session_acts(100).unwrap();
        acts.retain(|act| act.action == "end-session");
        acts.len()
    };
    let rows = history(&store, &alice).len();

    assert_eq!(switched(&to(false), 2_000), None, "it was on");
    assert_eq!(switched(&role(Role::Viewer), 2_000), None);
    assert_eq!(history(&store, &alice).len(), rows + 1, "the role alone");
    assert_eq!(ends(), 0);

    assert_eq!(
        switched(&to(true), 3_000),
        Some(Switched::Off { sessions: 2 })
    );
    let off = now(&store, &alice);
    assert_eq!(switched(&to(true), 4_000), None);
    assert_eq!(now(&store, &alice), off, "a second one changes nothing");
    assert_eq!(ends(), 2);
    assert_eq!(switched(&role(Role::Operator), 4_000), None);
    assert!(now(&store, &alice).disabled_at.is_some());

    assert_eq!(
        switched(&to(false), 5_000),
        Some(Switched::On {
            tokens: 2,
            resting: 0
        })
    );
    assert_eq!(switched(&to(false), 6_000), None);
    assert_eq!(
        history(&store, &alice)[rows..],
        [
            said("role", Some("viewer")),
            said("disable", None),
            said("role", Some("operator")),
            said("enable", Some("2 API tokens work again"))
        ]
    );
}

/// The rights of a request stand on the credential of the request, in one read. Break: read the account
/// alone, so a session that ended acts again as soon as the account is on again.
#[test]
fn a_credential_that_ended_in_between_has_no_rights() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    let bob = made(&store, "bob", Role::Operator);
    store.put_token(&token("t-1", &alice), &by(), NOW).unwrap();
    open(&store, "s-1", &alice);
    let (cookie, key) = (
        ProvedBy::session(&session("s-1", &alice)),
        ProvedBy::token("t-1"),
    );
    let has = |account: &Account, proved: &ProvedBy| {
        store
            .rights_behind(&account.id, proved, NOW)
            .unwrap()
            .is_some()
    };
    assert!(has(&alice, &cookie) && has(&alice, &key));
    assert!(
        !has(&bob, &cookie) && !has(&bob, &key),
        "of another account"
    );

    off(&store, &alice, true);
    assert!(!has(&alice, &cookie) && !has(&alice, &key));
    assert!(
        store.account_rights(&alice.id, NOW).unwrap().is_some(),
        "an admin still sees what the account can do"
    );
    off(&store, &alice, false);
    assert!(!has(&alice, &cookie), "the session ended");
    assert!(has(&alice, &key));
    let asker = crate::Asker {
        account: alice.id.clone(),
        proved: key.clone(),
    };
    let gone = store.forget_token(&asker, "t-1", &by(), &|| NOW).unwrap();
    assert_eq!(gone, crate::TokenRevoked::Revoked);
    assert!(!has(&alice, &key), "the token was revoked");
}

/// In a store that just opened, a session of a login provider proves nobody, with the mark of now, with an empty mark
/// and with no settings: not at a request, not at the read of its rights, and not at a write that a password proved. A
/// session of a password does. Break: leave the rule out of one of the reads.
#[test]
fn a_session_of_a_provider_proves_nobody_in_a_new_store() {
    let mark = "x'07070707070707070707070707070707'";
    for (through, settings, proves) in [
        ("NULL", None, true),
        ("NULL", Some("NULL"), true),
        (mark, None, false),
        (mark, Some("NULL"), false),
        (mark, Some(mark), false),
    ] {
        let (_dir, store) = store();
        let _root = made(&store, "root", Role::Admin);
        let alice = made(&store, "alice", Role::Operator);
        open(&store, "s-1", &alice);
        let connection = Connection::open(store.path()).unwrap();
        let sql = format!("UPDATE sessions SET through = {through}, identity = 'o-1'");
        connection.execute_batch(&sql).unwrap();
        if let Some(settings) = settings {
            let sql = format!(
                "INSERT INTO sign_in_state (one, mark, settings, issuer, login_days)
                 VALUES (1, {settings}, zeroblob(32), 'i', 30)"
            );
            connection.execute_batch(&sql).unwrap();
        }

        let place = format!("{through} {settings:?}");
        let held = AccountCredential::Session(String::from("s-1"));
        assert_eq!(
            store.session_in_use("s-1").unwrap().is_some(),
            proves,
            "{place}"
        );
        let proved = ProvedBy::session(&session("s-1", &alice));
        let rights = store.rights_behind(&alice.id, &proved, NOW).unwrap();
        assert_eq!(rights.is_some(), proves, "{place}");
        let checked = given(held, &now(&store, &alice));
        let stood = Some(Stood::Checked(&checked, &|| NOW));
        let set = store
            .set_password(&alice.id, verifier(), stood, Vouch::Host, &by(), NOW)
            .unwrap();
        assert_eq!(
            matches!(set, Replaced::Applied { .. }),
            proves,
            "{place}: {set:?}"
        );
    }
}

/// A login that checked the password before a change starts no session after it, also where the change was
/// taken back and the verifier is the same. Break: compare the verifier, or ask only whether it is on.
#[test]
fn a_login_does_not_outlive_a_change_that_was_taken_back() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    let role = |role| {
        let change = Change {
            role: Some(role),
            ..Change::default()
        };
        store
            .change_account(&alice.id, &change, Vouch::Host, &by(), NOW)
            .unwrap();
    };
    let start = |id: &str, mark: &AccountMark| {
        store
            .start_session(&session(id, &alice), mark, None)
            .unwrap()
            .is_done()
    };

    let read = now(&store, &alice);
    off(&store, &alice, true);
    assert!(!start("s-1", &read.mark), "it is off");
    assert!(
        !start("s-1", &now(&store, &alice).mark),
        "off with the mark of now"
    );
    off(&store, &alice, false);
    assert!(!start("s-1", &read.mark), "it was off in between");

    let read = now(&store, &alice);
    role(Role::Viewer);
    role(Role::Operator);
    assert_eq!(now(&store, &alice).verifier, read.verifier);
    assert!(!start("s-2", &read.mark), "it had another role in between");
    assert!(start("s-3", &now(&store, &alice).mark));
}

/// What gives a new mark, and what does not. Break: leave the mark out of a write.
#[test]
fn a_new_mark_for_what_proves_or_can_do() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    let bob = made(&store, "bob", Role::Operator);
    assert_ne!(alice.mark, bob.mark);
    let changes = |act: &dyn Fn()| {
        let before = now(&store, &alice).mark;
        act();
        now(&store, &alice).mark != before
    };
    let change = |change: Change| {
        store
            .change_account(&alice.id, &change, Vouch::Host, &by(), NOW)
            .unwrap();
    };
    let password = |verifier: &str| {
        let done = store
            .set_password(&alice.id, verifier, None, Vouch::Host, &by(), NOW)
            .unwrap();
        assert!(matches!(done, Replaced::Applied { .. }));
    };

    assert!(changes(&|| password(verifier())));
    assert!(changes(&|| change(Change {
        role: Some(Role::Viewer),
        ..Change::default()
    })));
    assert!(changes(&|| drop(off(&store, &alice, true))));
    assert!(!changes(&|| drop(off(&store, &alice, true))), "off already");
    assert!(changes(&|| drop(off(&store, &alice, false))));
    assert!(!changes(&|| drop(off(&store, &alice, false))), "on already");
    assert!(!changes(&|| change(Change {
        name: Some(String::from("alice.cooper")),
        role: Some(Role::Viewer),
        display: Some(Some(String::from("Alice"))),
        disabled: None,
    })));
    let said: Vec<String> = history(&store, &alice)
        .into_iter()
        .map(|row| row.0)
        .collect();
    assert_eq!(
        said,
        [
            "create", "password", "role", "disable", "enable", "display", "rename"
        ]
    );
}

/// The last account that can administer stays on, and the role and the switch of one request are judged
/// together. An admin that is off, that has no password, or that a group made one does not count. Break:
/// count one of them, or judge the switch apart.
#[test]
fn the_last_administrator_stays_on() {
    let (dir, store) = store();
    let root = made(&store, "root", Role::Admin);
    let second = made(&store, "second", Role::Admin);
    let member = made(&store, "member", Role::Viewer);
    store
        .create_account("empty", Role::Admin, None, None, Vouch::Host, &by(), NOW)
        .unwrap()
        .unwrap();
    let group = match store
        .create_account_group("admins", Role::Admin, Vouch::Host, &by(), NOW)
        .unwrap()
    {
        crate::GroupMade::Applied(group) => group,
        other => panic!("{other:?}"),
    };
    store
        .add_group_member(&group.id, &member.id, Vouch::Host, &by(), NOW)
        .unwrap();
    assert!(
        store
            .account_rights(&member.id, NOW)
            .unwrap()
            .unwrap()
            .rights()
            .is_admin()
    );

    assert!(matches!(
        off(&store, &second, true),
        Changed::Applied { .. }
    ));
    assert_eq!(off(&store, &root, true), Changed::LastAdministrator);
    assert_eq!(
        store
            .remove_account(&root.id, Vouch::Host, &by(), NOW)
            .unwrap(),
        Removed::LastAdministrator
    );
    let both = |role, disabled| Change {
        role: Some(role),
        disabled: Some(disabled),
        ..Change::default()
    };
    for (role, disabled) in [
        (Role::Viewer, false),
        (Role::Viewer, true),
        (Role::Admin, true),
    ] {
        assert_eq!(
            store
                .change_account(&root.id, &both(role, disabled), Vouch::Host, &by(), NOW)
                .unwrap(),
            Changed::LastAdministrator
        );
    }
    assert_eq!(now(&store, &root), root, "a refusal changes nothing");
    assert!(can_log_in(&store));

    // Two of them that turn each other off: the second one is refused.
    off(&store, &second, false);
    let other = crate::state_file::testing::command_store(dir.path()).unwrap();
    let results = std::thread::scope(|scope| {
        let one = scope.spawn(|| off(&store, &root, true));
        let two = scope.spawn(|| off(&other, &second, true));
        [one.join().unwrap(), two.join().unwrap()]
    });
    let refused = results
        .iter()
        .filter(|result| **result == Changed::LastAdministrator)
        .count();
    assert_eq!(refused, 1, "{results:?}");
}

/// No token for an account that is off. Break: leave the condition out of a write of a token.
#[test]
fn no_new_token_for_an_account_that_is_off() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    off(&store, &alice, true);
    let proved = proved_by("s-1", &now(&store, &alice));
    assert!(
        !store
            .put_api_token(&token("t-1", &alice), &proved, &by(), || NOW)
            .unwrap()
            .is_done()
    );
    store
        .put_token(&token("t-2", &alice), &by(), NOW)
        .expect_err("it is off");
    assert!(store.tokens().unwrap().is_empty());
}

/// A new password and a new token that somebody asked for before an account went off and on again do not go
/// in, though the verifier is the same. Break: compare the verifier.
#[test]
fn a_slow_change_does_not_outlive_off_and_on() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    off(&store, &alice, true);
    off(&store, &alice, false);
    let password = |mark: &AccountMark| {
        store
            .set_password(
                &alice.id,
                "another",
                Some(Stood::Mark(mark)),
                Vouch::Host,
                &by(),
                NOW,
            )
            .unwrap()
    };
    assert_eq!(password(&alice.mark), Replaced::Moved);
    // The session is new, and the check is the one of before.
    open(&store, "s-1", &alice);
    let mint = |account: &Account| {
        store
            .put_api_token(
                &token("t-1", &alice),
                &proved_by("s-1", account),
                &by(),
                || NOW,
            )
            .unwrap()
            .is_done()
    };
    assert!(!mint(&alice));
    let alice = now(&store, &alice);
    assert!(mint(&alice));
    assert!(matches!(
        password(&alice.mark),
        Replaced::Applied { tokens_ended: 1 }
    ));
}

/// What the right password of `account` gives to `credential`.
pub(in crate::auth) fn given(credential: AccountCredential, account: &Account) -> PasswordChecked {
    PasswordChecked {
        credential,
        account: account.id.clone(),
        mark: account.mark.clone(),
        code: None,
    }
}

/// The proof that the session `id` of `account` gives with the right password.
pub(in crate::auth) fn proved_by(id: &str, account: &Account) -> PersonProved {
    let session = AccountCredential::Session(id.to_string());
    PersonProved::of(given(session, account)).expect("a session")
}

/// The same proof with the right code `code`.
pub(in crate::auth) fn proved_with(id: &str, account: &Account, code: CodeChecked) -> PersonProved {
    let session = AccountCredential::Session(id.to_string());
    let checked = given(session, account).with_code(code);
    PersonProved::of(checked.expect("a code of the account")).expect("a session")
}

/// The right password gives a check, a wrong one gives none, and a verifier that does not read is neither. A
/// token gives a check and never a proof. Break: make a proof of a token.
#[test]
fn only_the_right_password_of_a_session_is_a_proof() {
    let (_dir, store) = store();
    let alice = made(&store, "alice", Role::Operator);
    let right = tadoru_core::Secret::new("a long passphrase");
    let session = || AccountCredential::Session(String::from("s-1"));
    let checked = PasswordChecked::by_password(session(), &alice, &right).unwrap();
    assert_eq!(checked, Some(given(session(), &alice)));
    assert_eq!(
        PersonProved::of(checked.unwrap()).unwrap().account(),
        alice.id
    );

    let wrong = tadoru_core::Secret::new("another passphrase");
    assert_eq!(
        PasswordChecked::by_password(session(), &alice, &wrong).unwrap(),
        None
    );
    for verifier in [None, Some(String::from("damaged"))] {
        let unread = Account {
            verifier,
            ..alice.clone()
        };
        PasswordChecked::by_password(session(), &unread, &right).unwrap_err();
    }

    let token = AccountCredential::Token(String::from("t-1"));
    let checked = PasswordChecked::by_password(token, &alice, &right)
        .unwrap()
        .unwrap();
    assert_eq!(PersonProved::of(checked), None);
}

/// Each thing that a check stood on is asked again in the write, alone: with one of them changed and the
/// rest as they were, a new password and a new token write nothing. Break: leave one condition out.
#[test]
fn a_write_asks_again_for_all_that_the_check_stood_on() {
    let role = |store: &AuthStore, id: &str, role| {
        let change = Change {
            role: Some(role),
            ..Change::default()
        };
        let changed = store
            .change_account(id, &change, Vouch::Host, &by(), NOW)
            .unwrap();
        assert!(matches!(changed, Changed::Applied { .. }), "{changed:?}");
    };
    type Between<'a> = &'a dyn Fn(&AuthStore, &Connection, &str);
    let nothing: Between<'_> = &|_, _, _| {};
    let there_and_back: Between<'_> = &|store, _, id| {
        role(store, id, Role::Viewer);
        role(store, id, Role::Operator);
    };
    // Past the store, so that the mark and the credential stay as they were.
    let switch: Between<'_> = &|_, sql, id| {
        sql.execute("UPDATE accounts SET disabled_at = 1 WHERE id = ?1", [id])
            .unwrap();
    };
    let gone: Between<'_> = &|_, sql, _| {
        sql.execute_batch("DELETE FROM sessions; DELETE FROM tokens")
            .unwrap();
    };
    let ended: Between<'_> = &|_, sql, _| {
        sql.execute_batch(
            "UPDATE sessions SET expires_at = 1000; UPDATE tokens SET expires_at = 1000",
        )
        .unwrap();
    };
    let lasts: Between<'_> = &|_, sql, _| {
        sql.execute_batch(
            "UPDATE sessions SET expires_at = 1001; UPDATE tokens SET expires_at = 1001",
        )
        .unwrap();
    };
    let spent: Between<'_> = &|_, sql, _| {
        sql.execute_batch("UPDATE tokens SET spent_at = 1").unwrap();
    };
    // With the mark of the first account, so that the owner alone is another.
    let of_bob: Between<'_> = &|store, sql, id| {
        let bob = made(store, "bob", Role::Operator).id;
        sql.execute(
            "UPDATE accounts SET mark = (SELECT mark FROM accounts WHERE id = ?1) WHERE id = ?2",
            [id, &bob],
        )
        .unwrap();
        sql.execute("UPDATE sessions SET account = ?1", [&bob])
            .unwrap();
        sql.execute("UPDATE tokens SET account = ?1", [&bob])
            .unwrap();
    };
    let session = AccountCredential::Session(String::from("s-1"));
    let bearer = AccountCredential::Token(String::from("t-1"));
    for (what, between, credentials, holds) in [
        ("nothing", nothing, &[&session, &bearer][..], true),
        ("an end one second later", lasts, &[&session, &bearer], true),
        (
            "the role there and back",
            there_and_back,
            &[&session, &bearer],
            false,
        ),
        ("the switch alone", switch, &[&session, &bearer], false),
        ("the credential gone", gone, &[&session, &bearer], false),
        ("its end", ended, &[&session, &bearer], false),
        ("a spent token", spent, &[&bearer], false),
        (
            "the credential of another",
            of_bob,
            &[&session, &bearer],
            false,
        ),
    ] {
        for &credential in credentials {
            for mint in [false, true] {
                let checked = |account: &Account| given(credential.clone(), account);
                let (dir, store) = store();
                let _root = made(&store, "root", Role::Admin);
                let alice = made(&store, "alice", Role::Operator);
                open(&store, "s-1", &alice);
                store.put_token(&token("t-1", &alice), &by(), NOW).unwrap();
                let other = Connection::open(dir.path().join(FILE)).unwrap();
                other.busy_timeout(std::time::Duration::ZERO).unwrap();
                between(&store, &other, &alice.id);
                let before = store.account_changes(100).unwrap().len();
                // The time is asked while the write holds the lock.
                let clock = || {
                    other
                        .execute_batch("BEGIN IMMEDIATE")
                        .expect_err("the write holds the lock");
                    NOW
                };
                let wrote = if mint {
                    let Some(proved) = PersonProved::of(checked(&alice)) else {
                        continue;
                    };
                    store
                        .put_api_token(&token("t-2", &alice), &proved, &by(), clock)
                        .unwrap()
                        .is_done()
                } else {
                    let checked = checked(&alice);
                    let stood = Stood::Checked(&checked, &clock);
                    let replaced = store
                        .set_password(&alice.id, "another", Some(stood), Vouch::Host, &by(), NOW)
                        .unwrap();
                    matches!(replaced, Replaced::Applied { .. })
                };
                assert_eq!(wrote, holds, "{what} {credential:?} {mint}");
                let after = store.account_changes(100).unwrap().len();
                assert_eq!(after > before, holds, "{what} {credential:?} {mint}");
                assert_eq!(
                    store.token("t-2").unwrap().is_some(),
                    holds && mint,
                    "{what}"
                );
            }
        }
    }
}

/// The check of one person makes no token of another and sets no password of another. Break: do not compare
/// the target with the account of the check.
#[test]
fn a_check_of_one_person_writes_nothing_of_another() {
    let (_dir, store) = store();
    let alice = made(&store, "alice", Role::Admin);
    let bob = made(&store, "bob", Role::Operator);
    open(&store, "s-1", &alice);
    store
        .put_api_token(
            &token("t-1", &bob),
            &proved_by("s-1", &alice),
            &by(),
            || NOW,
        )
        .expect_err("a token of another account");
    let checked = given(AccountCredential::Session(String::from("s-1")), &alice);
    let stood = Stood::Checked(&checked, &|| NOW);
    let replaced = store
        .set_password(&bob.id, "another", Some(stood), Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(replaced, Replaced::Moved);
    assert!(store.tokens().unwrap().is_empty());
}

/// A new password leaves an account off. Break: turn it on with the password.
#[test]
fn a_new_password_does_not_turn_it_on() {
    let (_dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    off(&store, &alice, true);
    store
        .set_password(&alice.id, "another", None, Vouch::Host, &by(), NOW)
        .unwrap();
    assert_eq!(now(&store, &alice).disabled_at, Some(NOW));
}

/// An admin that is off, beside one whose verifier is damaged, is mended by the setup token: a password, on,
/// and none of the old tokens. Break: leave the account off, or keep a token.
#[test]
fn the_setup_token_turns_an_admin_on() {
    let (_dir, store) = store();
    let root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Admin);
    let viewer = made(&store, "viewer", Role::Viewer);
    store.put_token(&token("t-1", &alice), &by(), NOW).unwrap();
    off(&store, &alice, true);
    off(&store, &viewer, true);
    store
        .set_password(&root.id, "damaged", None, Vouch::Host, &by(), NOW)
        .unwrap();
    assert!(!can_log_in(&store));
    setup_token(&store, 2_000);

    let redeem = |name: &str| {
        store.redeem_setup_token("setup", name, verifier(), None, || UnixSeconds::new(1_500))
    };
    assert!(
        matches!(redeem("viewer"), Err(StoreError::Refused { .. })),
        "no admin"
    );
    let before = now(&store, &alice).mark;
    let Ok(SetUp::Mended(mended)) = redeem("alice").unwrap() else {
        panic!("it mends the account");
    };
    assert_eq!(mended, now(&store, &alice), "the answer is the row");
    assert!(mended.can_log_in());
    assert_ne!(mended.mark, before);
    assert!(store.token("t-1").unwrap().is_none());
    assert_eq!(
        history(&store, &alice)[2..],
        [
            said("disable", None),
            said("revoke-token", Some("t-1")),
            said("enable", None),
            said("password", None),
        ]
    );
    assert!(redeem("alice").unwrap().is_err(), "it works once");
}

/// The end of the setup token is judged when it is spent: the store asks for the time while it holds the
/// lock of the write. Break: take a time from before the write.
#[test]
fn a_setup_token_that_ends_during_the_wait_is_refused() {
    let (dir, store) = store();
    setup_token(&store, 2_000);
    let other = Connection::open(dir.path().join(FILE)).unwrap();
    other.busy_timeout(std::time::Duration::ZERO).unwrap();
    let asked = std::cell::Cell::new(0);
    let refused = store
        .redeem_setup_token("setup", "root", verifier(), None, || {
            asked.set(asked.get() + 1);
            other
                .execute_batch("BEGIN IMMEDIATE")
                .expect_err("the write holds the lock");
            UnixSeconds::new(2_000)
        })
        .unwrap();
    assert!(refused.is_err() && store.accounts().unwrap().is_empty());
    assert_eq!(store.token("setup").unwrap().unwrap().spent_at, None);
    assert!(store.account_changes(10).unwrap().is_empty());
    assert_eq!(asked.get(), 1, "the store asks for the time itself");
}

/// Where a row of the history cannot be written, nothing changes. Break: write the switch in a write of its
/// own.
#[test]
fn a_switch_with_no_row_does_not_happen() {
    let (dir, store) = store();
    let _root = made(&store, "root", Role::Admin);
    let alice = made(&store, "alice", Role::Operator);
    open(&store, "s-1", &alice);
    Connection::open(dir.path().join(FILE))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON account_changes
             BEGIN SELECT RAISE(ABORT, 'no row'); END;",
        )
        .unwrap();
    let change = Change {
        disabled: Some(true),
        ..Change::default()
    };
    store
        .change_account(&alice.id, &change, Vouch::Host, &by(), NOW)
        .expect_err("the row does not go in");
    assert_eq!(now(&store, &alice), alice);
    assert!(store.session_in_use("s-1").unwrap().is_some());
}

/// The migration gives each account of before a mark of its own and leaves it on, and a row with no mark is
/// refused by the table. Break: leave the update out, or let the column be null.
#[test]
fn the_accounts_of_before_get_their_marks() {
    let connection = Connection::open_in_memory().unwrap();
    for migration in &crate::auth::MIGRATIONS[..6] {
        connection.execute_batch(migration.statements).unwrap();
    }
    for name in ["a", "b"] {
        connection
            .execute(
                "INSERT INTO accounts (id, name, role, created_at, updated_at)
                 VALUES (?1, ?1, 'viewer', 1, 1)",
                [name],
            )
            .unwrap();
    }
    connection.execute_batch(super::MIGRATION_7).unwrap();
    let accounts = crate::auth::every_account(&connection).unwrap();
    assert_eq!(accounts.len(), 2);
    assert!(accounts.iter().all(|account| account.disabled_at.is_none()));
    let none = AccountMark::from_store([0; 16]);
    assert!(accounts[0].mark != accounts[1].mark);
    assert!(accounts[0].mark != none && accounts[1].mark != none);
    for mark in ["NULL", "x'00'"] {
        connection
            .execute(&format!("UPDATE accounts SET mark = {mark}"), [])
            .expect_err("not a mark");
    }
}

/// The text of a mark for a log says nothing.
#[test]
fn a_mark_prints_nothing() {
    assert_eq!(
        format!("{:?}", AccountMark::from_store([7; 16])),
        "AccountMark(..)"
    );
}
