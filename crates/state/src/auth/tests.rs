#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn store() -> (tempfile::TempDir, AuthStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    (dir, store)
}

/// Two threads removing at once, and exactly one of them wins.
///
/// The sequential test below says the guard holds when the calls are ordered. This
/// one says the ordering is the database's to make: two connections, two threads, no
/// lock between them, and the last administrator still cannot be removed. Review
/// asked for the concurrent version, and it was right to.
#[test]
fn two_threads_cannot_remove_the_last_administrator_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let one = crate::state_file::testing::command_store(dir.path()).unwrap();
    let two = crate::state_file::testing::command_store(dir.path()).unwrap();
    let alice = made(&one, "alice", Role::Admin, Some(verifier()));
    let bob = made(&one, "bob", Role::Admin, Some(verifier()));

    let start = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            start.wait();
            one.remove_account(&alice.id, Vouch::Host, &by(), UnixSeconds::new(200))
        });
        let right = scope.spawn(|| {
            start.wait();
            two.remove_account(&bob.id, Vouch::Host, &by(), UnixSeconds::new(201))
        });
        (
            left.join().unwrap().unwrap(),
            right.join().unwrap().unwrap(),
        )
    });

    // One removal, one refusal, whichever way round the threads ran.
    let outcomes = [&first, &second];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Removed::Applied(_)))
            .count(),
        1,
        "{first:?} and {second:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, Removed::LastAdministrator))
            .count(),
        1,
        "{first:?} and {second:?}"
    );

    // And one administrator is left, seen through a third connection.
    let store = crate::state_file::testing::command_store(dir.path()).unwrap();
    let left = store.accounts().unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].role.may_manage_accounts(), "{left:?}");
}

/// Two writers of one database, and the last administrator survives both.
///
/// This is what the state root's lock used to provide for the account commands, and
/// what makes dropping it safe: each write takes SQLite's write lock for its whole
/// transaction, so the guard's read and its write cannot be split by another writer.
/// Two stores here, on one file, the way the server and the command line are two
/// processes on one file.
#[test]
fn two_writers_cannot_remove_the_last_administrator_between_them() {
    let dir = tempfile::tempdir().unwrap();
    let one = crate::state_file::testing::command_store(dir.path()).unwrap();
    let two = crate::state_file::testing::command_store(dir.path()).unwrap();

    // Two administrators, both able to log in.
    let alice = made(&one, "alice", Role::Admin, Some(verifier()));
    // Read back through the other connection, which is the point of two stores.
    assert_eq!(two.accounts().unwrap().len(), 1);
    let bob = made(&two, "bob", Role::Admin, Some(verifier()));

    // Each store removes the other's account. One of them is the last one left.
    let first = one
        .remove_account(&alice.id, Vouch::Host, &by(), UnixSeconds::new(102))
        .unwrap();
    let second = two
        .remove_account(&bob.id, Vouch::Host, &by(), UnixSeconds::new(103))
        .unwrap();
    assert!(
        matches!(first, Removed::Applied(_)),
        "the first removal was refused: {first:?}"
    );
    assert!(
        matches!(second, Removed::LastAdministrator),
        "the second removal took the last administrator away: {second:?}"
    );

    // And the survivor is there, seen through the other connection.
    let left = two.accounts().unwrap();
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].name, "bob");
}

/// An account that can log in: the role, and something that proves it.
///
/// An operator rather than an administrator, so a test that removes or demotes it is
/// not a test about the last administrator. The ones that are about that make their
/// own administrators.
fn account(store: &AuthStore, name: &str) -> Account {
    made(store, name, Role::Operator, Some(verifier()))
}

/// The person of `account` with its token `id`.
fn holder(account: &Account, id: &str) -> Asker {
    Asker {
        account: account.id.clone(),
        proved: ProvedBy::token(id),
    }
}

/// A verifier a password can be checked against, made once for this test binary.
///
/// A made-up string will not do any more: `can_log_in` asks whether a password can be
/// checked against the stored value, so a verifier nothing can parse is an account
/// nobody can log into. Hashing costs about a tenth of a second,
/// so it happens once here rather than per test.
pub(crate) fn verifier() -> &'static str {
    static REAL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase"))
            .expect("this build can hash a password")
    });
    &REAL
}

/// An account, with whatever this test needs about it.
/// Whether an administrator can log in, by the question of the setup token.
pub(super) fn can_log_in(store: &AuthStore) -> bool {
    store.administrator_login(UnixSeconds::new(1_000)).unwrap() == AdministratorLogin::Can
}

pub(super) fn made(store: &AuthStore, name: &str, role: Role, verifier: Option<&str>) -> Account {
    store
        .create_account(
            name,
            role,
            None,
            verifier,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap()
        .expect(name)
}

/// The actor a test's changes are recorded under.
pub(super) fn by() -> Acting {
    tadoru_core::Acting::cli("test", "test")
}

/// A rename, for a test that is about what a rename keeps.
fn rename(store: &AuthStore, id: &str, to: &str, now: i64) -> Changed {
    let change = Change {
        name: Some(to.to_string()),
        ..Change::default()
    };
    store
        .change_account(id, &change, Vouch::Host, &by(), UnixSeconds::new(now))
        .expect(to)
}

/// A role change, for a test that is about what a role decides.
fn set_role(store: &AuthStore, id: &str, role: Role, now: i64) -> Changed {
    let change = Change {
        role: Some(role),
        ..Change::default()
    };
    store
        .change_account(id, &change, Vouch::Host, &by(), UnixSeconds::new(now))
        .expect("a role change")
}

/// Removing one, for a test that is about what goes with it.
fn forget(store: &AuthStore, id: &str, now: i64) -> Removed {
    store
        .remove_account(id, Vouch::Host, &by(), UnixSeconds::new(now))
        .expect("a removal")
}

fn api_token(id: &str, account: &Account) -> Token {
    Token {
        id: id.to_string(),
        verifier: String::from("hashed"),
        kind: TokenKind::Api,
        label: None,
        account: Some(account.id.clone()),
        created_at: UnixSeconds::new(100),
        expires_at: None,
        spent_at: None,
    }
}

fn setup_token(id: &str, expires_at: i64) -> Token {
    Token {
        id: id.to_string(),
        verifier: String::from("hashed"),
        kind: TokenKind::Setup,
        label: None,
        account: None,
        created_at: UnixSeconds::new(100),
        expires_at: Some(UnixSeconds::new(expires_at)),
        spent_at: None,
    }
}

/// Start a session the way a login does, and hand back what was written.
///
/// Through `start_session`, because that is the only way in: a session written
/// without the check is a login that a password reset in the meantime does not
/// stop.
fn open_session(store: &AuthStore, id: &str, account: &Account, expires_at: i64) -> Session {
    let opened = session(id, account, expires_at);
    assert!(
        store
            .start_session(
                &opened,
                &store.account(&opened.account).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done(),
        "the account is on, and the mark is its own"
    );
    opened
}

fn session(id: &str, account: &Account, expires_at: i64) -> Session {
    Session {
        id: id.to_string(),
        verifier: String::from("hashed"),
        account: account.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(expires_at),
    }
}

/// An account is written and read back, by identifier and by name, and a
/// new one has no password.
#[test]
fn an_account_is_written_and_read_back() {
    let (_dir, store) = store();
    let made = store
        .create_account(
            "dfisenko",
            Role::Operator,
            Some("D Fisenko"),
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap()
        .unwrap();

    assert!(!made.can_log_in(), "a new account has no password");
    let read = store.account(&made.id).unwrap().expect("it was written");
    assert_eq!(read, made);
    assert_eq!(store.account_named("dfisenko").unwrap(), Some(made.clone()));
    assert_eq!(store.account_named("nobody").unwrap(), None);
    assert_eq!(read.role, Role::Operator);
    assert_eq!(read.display.as_deref(), Some("D Fisenko"));

    assert!(matches!(
        store
            .set_password(
                &made.id,
                verifier(),
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { .. }
    ));
    let with_password = store.account(&made.id).unwrap().unwrap();
    assert!(with_password.can_log_in());
    assert_eq!(with_password.updated_at, UnixSeconds::new(200));
}

/// One name, one account. Two accounts with one name is the state where a
/// credential belongs to whichever of them the query happened to find.
#[test]
fn two_accounts_cannot_share_a_name() {
    let (_dir, store) = store();
    made(&store, "alice", Role::Admin, None);
    let refused = store
        .create_account(
            "alice",
            Role::Viewer,
            None,
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(200),
        )
        .expect_err("that name is taken");
    // A refusal about the name, not a database failure. The API answers 409 for
    // this one and 500 for the other, so which it is decides what an operator goes
    // looking for. Found by review.
    assert!(matches!(refused, StoreError::Refused { .. }), "{refused:?}");
    assert!(refused.to_string().contains("that name"), "{refused}");
}

/// A password change replaces the verifier in one statement, so there is no
/// moment where the account has none.
#[test]
fn a_second_verifier_replaces_the_first() {
    let (_dir, store) = store();
    let made = account(&store, "dfisenko");
    assert!(matches!(
        store
            .set_password(
                &made.id,
                "second",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { .. }
    ));

    let read = store.account(&made.id).unwrap().unwrap();
    assert_eq!(read.verifier.as_deref(), Some("second"));
    assert_eq!(
        store
            .set_password(
                "no-such-account",
                "x",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(300)
            )
            .unwrap(),
        Replaced::Missing
    );
}

/// A rename keeps the tokens and the sessions, because they hang off the
/// identifier. With the name as the key this is what disconnected a credential
/// from the person who had it.
#[test]
fn a_rename_keeps_what_proves_the_account() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    store
        .put_token(&api_token("t1", &made), &by(), UnixSeconds::new(100))
        .unwrap();
    open_session(&store, "s1", &made, 500);

    assert!(matches!(
        rename(&store, &made.id, "alice.smith", 200),
        Changed::Applied { .. }
    ));

    assert_eq!(store.account_named("alice").unwrap(), None);
    let read = store.account_named("alice.smith").unwrap().unwrap();
    assert_eq!(read.id, made.id, "the identifier moved with the name");
    assert_eq!(
        read.verifier, made.verifier,
        "the password was disconnected"
    );
    assert!(store.token("t1").unwrap().is_some());
    assert!(store.session("s1").unwrap().is_some());
}

/// A name that comes back is a different account, so nothing of the old one
/// works for it. This is the whole reason the identifier exists.
#[test]
fn a_name_that_comes_back_inherits_nothing() {
    let (_dir, store) = store();
    let first = account(&store, "alice");
    store
        .put_token(&api_token("t1", &first), &by(), UnixSeconds::new(100))
        .unwrap();
    open_session(&store, "s1", &first, 500);

    assert!(matches!(
        forget(&store, &first.id, 200),
        Removed::Applied(_)
    ));
    let second = account(&store, "alice");

    assert_ne!(second.id, first.id, "the identifier came back");
    assert!(store.token("t1").unwrap().is_none(), "the token came back");
    assert!(store.session("s1").unwrap().is_none());
    assert!(store.account(&first.id).unwrap().is_none());
}

/// Removing an account takes its tokens and its sessions with it, in one
/// transaction rather than through a later pass.
#[test]
fn removing_an_account_takes_its_tokens_and_sessions() {
    let (_dir, store) = store();
    let made = account(&store, "dfisenko");
    store
        .put_token(&api_token("t1", &made), &by(), UnixSeconds::new(100))
        .unwrap();
    open_session(&store, "s1", &made, 500);

    assert!(matches!(forget(&store, &made.id, 200), Removed::Applied(_)));
    assert_eq!(store.account(&made.id).unwrap(), None);
    assert_eq!(store.token("t1").unwrap(), None);
    assert_eq!(store.session("s1").unwrap(), None);
    assert_eq!(
        forget(&store, &made.id, 300),
        Removed::Missing,
        "forgetting what is not there is not a change"
    );
}

/// The reference carries the deletion, so removing an account takes its
/// tokens without anything else remembering to.
#[test]
fn deleting_an_account_cascades_to_its_tokens() {
    let (_dir, store) = store();
    let made = account(&store, "dfisenko");
    store
        .put_token(&api_token("api", &made), &by(), UnixSeconds::new(100))
        .unwrap();

    // Straight at the parent row, so what removes the token is the cascade.
    {
        let connection = store.locked();
        connection
            .execute("DELETE FROM accounts WHERE id = ?1", params![made.id])
            .unwrap();
    }
    assert_eq!(store.token("api").unwrap(), None);
}

/// A new password ends every API token of its account, in its transaction, and says how many
/// ended. The tokens of another account and the setup token stay, and the history names each
/// token that ended. Break: drop the delete of the tokens, drop its `WHERE account`, or answer a
/// count of 0.
#[test]
fn a_new_password_ends_the_api_tokens_of_its_account_alone() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let bob = account(&store, "bob");
    for (id, owner) in [("alice-1", &alice), ("alice-2", &alice), ("bob-1", &bob)] {
        store
            .put_token(
                &api_token(id, owner),
                &tadoru_core::Acting::cli("test", "test"),
                UnixSeconds::new(100),
            )
            .unwrap();
    }
    store.put_setup_token(&setup_token("setup", 9_000)).unwrap();

    assert_eq!(
        store
            .set_password(
                &alice.id,
                "second",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { tokens_ended: 2 }
    );
    assert_eq!(store.token("alice-1").unwrap(), None);
    assert_eq!(store.token("alice-2").unwrap(), None);
    assert!(store.token("bob-1").unwrap().is_some(), "bob's token went");
    assert!(
        store.token("setup").unwrap().is_some(),
        "the setup token went"
    );

    let history = store.account_changes(10).unwrap();
    let mut ended: Vec<(&str, &str, Option<&str>)> = history
        .iter()
        .filter(|row| row.at == UnixSeconds::new(200))
        .map(|row| {
            (
                row.action.unwrap().label(),
                row.account.as_str(),
                row.detail.as_deref(),
            )
        })
        .collect();
    ended.sort_unstable();
    assert_eq!(
        ended,
        vec![
            ("password", alice.id.as_str(), None),
            ("revoke-token", alice.id.as_str(), Some("alice-1")),
            ("revoke-token", alice.id.as_str(), Some("alice-2")),
        ]
    );

    // A second new password finds none left, and says so.
    assert_eq!(
        store
            .set_password(
                &alice.id,
                "third",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(300)
            )
            .unwrap(),
        Replaced::Applied { tokens_ended: 0 }
    );
}

/// A change refused because the password moved ends no token: the delete is in the transaction
/// that the refusal leaves. Break: end the tokens before the check of the verifier.
#[test]
fn a_moved_password_ends_no_token() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    store
        .put_token(
            &api_token("alice-1", &alice),
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap();
    assert_eq!(
        store
            .set_password(
                &alice.id,
                "second",
                Some(Stood::Mark(&AccountMark::from_store([1; 16]))),
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Moved
    );
    assert!(store.token("alice-1").unwrap().is_some());
}

/// An API token goes in only while the account has the mark that the caller read with the password it
/// checked, so a token made with a password that changed in between cannot outlive the change. The control
/// is the same token with the mark of today. Break: write the token without the proof.
#[test]
fn an_api_token_goes_in_only_while_the_password_is_the_one_checked() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let keeper = tadoru_core::Acting::cli(alice.id.clone(), alice.name.clone());
    open_session(&store, "s-1", &alice, 9_000);
    let proved = in_use::tests::proved_by("s-1", &alice);

    assert!(
        store
            .put_api_token(&api_token("first", &alice), &proved, &keeper, || {
                UnixSeconds::new(150)
            })
            .unwrap()
            .is_done()
    );
    assert!(store.token("first").unwrap().is_some());
    let made = &store.account_changes(1).unwrap()[0];
    assert_eq!(
        (made.action.unwrap().label(), made.detail.as_deref()),
        ("token", Some("first"))
    );

    assert!(matches!(
        store
            .set_password(
                &alice.id,
                "second",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { tokens_ended: 1 }
    ));
    assert!(
        !store
            .put_api_token(&api_token("late", &alice), &proved, &keeper, || {
                UnixSeconds::new(210)
            })
            .unwrap()
            .is_done(),
        "a token checked against the old password went in"
    );
    assert_eq!(store.token("late").unwrap(), None);
    assert_eq!(
        store.account_changes(1).unwrap()[0].action,
        Some(AccountAction::RevokeToken),
        "a refused token wrote a history row"
    );

    // An account that is gone takes no token either.
    assert!(matches!(
        forget(&store, &alice.id, 300),
        Removed::Applied(_)
    ));
    assert!(
        !store
            .put_api_token(&api_token("gone", &alice), &proved, &keeper, || {
                UnixSeconds::new(310)
            })
            .unwrap()
            .is_done()
    );
}

/// The checked insert takes an API token of an account alone. Break: drop the check of the kind.
#[test]
fn the_checked_insert_refuses_a_setup_token() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let setup = Token {
        account: Some(alice.id.clone()),
        ..setup_token("setup", 9_000)
    };
    let refused = store
        .put_api_token(
            &setup,
            &in_use::tests::proved_by("s-1", &alice),
            &by(),
            || UnixSeconds::new(150),
        )
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("an API token of the own account alone"),
        "{refused}"
    );
    assert_eq!(store.token("setup").unwrap(), None);
}

/// A role is changed in place, and a role this build does not know is refused
/// rather than read as the least privileged one.
#[test]
fn a_role_is_changed_and_an_unknown_one_is_refused() {
    let (_dir, store) = store();
    let made = account(&store, "alice");

    assert!(matches!(
        set_role(&store, &made.id, Role::Viewer, 200),
        Changed::Applied { .. }
    ));
    assert_eq!(store.account(&made.id).unwrap().unwrap().role, Role::Viewer);
    assert_eq!(
        set_role(&store, "no-such-account", Role::Admin, 300),
        Changed::Missing
    );

    // A newer build's role, straight into the table.
    {
        let connection = store.locked();
        connection
            .execute(
                "UPDATE accounts SET role = 'superuser' WHERE id = ?1",
                params![made.id],
            )
            .unwrap();
    }
    let refused = store.account(&made.id).expect_err("that role is unknown");
    assert!(refused.to_string().contains("superuser"), "{refused}");
}

/// A display name is set and cleared, and it is not what finds the row.
#[test]
fn a_display_name_is_set_and_cleared() {
    let (_dir, store) = store();
    let made = account(&store, "alice");

    let shown = |display: Option<&str>, now: i64| {
        let change = Change {
            display: Some(display.map(ToString::to_string)),
            ..Change::default()
        };
        store
            .change_account(&made.id, &change, Vouch::Host, &by(), UnixSeconds::new(now))
            .unwrap()
    };

    assert!(matches!(shown(Some("Alice"), 200), Changed::Applied { .. }));
    assert_eq!(
        store.account(&made.id).unwrap().unwrap().display.as_deref(),
        Some("Alice")
    );
    assert!(matches!(shown(None, 300), Changed::Applied { .. }));
    assert_eq!(store.account(&made.id).unwrap().unwrap().display, None);
}

/// Every account, by name, which is the order a person reads them in.
#[test]
fn the_accounts_are_listed_by_name() {
    let (_dir, store) = store();
    assert!(store.accounts().unwrap().is_empty());
    account(&store, "bob");
    account(&store, "alice");

    let names: Vec<String> = store
        .accounts()
        .unwrap()
        .into_iter()
        .map(|account| account.name)
        .collect();
    assert_eq!(names, vec!["alice", "bob"]);
}

/// Expired and spent are both unusable, and the store answers both rather
/// than leaving each caller to remember one.
#[test]
fn a_token_is_usable_until_it_expires() {
    let token = Token {
        expires_at: Some(UnixSeconds::new(500)),
        ..setup_token("api", 500)
    };
    assert!(token.usable_at(UnixSeconds::new(499)));
    assert!(
        !token.usable_at(UnixSeconds::new(500)),
        "it is over at its expiry"
    );
    assert!(
        !Token {
            spent_at: Some(UnixSeconds::new(200)),
            ..token
        }
        .usable_at(UnixSeconds::new(300))
    );
}

/// A token kind this build does not know is refused rather than taken for one
/// it does know.
#[test]
fn a_token_kind_this_build_does_not_know_is_refused() {
    let (_dir, store) = store();
    {
        let connection = store.locked();
        connection
            .execute(
                "INSERT INTO tokens (id, verifier, kind, account, created_at)
                     VALUES ('odd', 'hashed', 'from-the-future', NULL, 100)",
                [],
            )
            .unwrap();
    }
    let refused = store.token("odd").expect_err("that kind is unknown");
    assert!(refused.to_string().contains("from-the-future"), "{refused}");
}

/// Newest first, which is the order somebody revoking one reads them in.
#[test]
fn tokens_are_listed_newest_first() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    for (id, created_at) in [("old", 100), ("new", 300), ("middle", 200)] {
        store
            .put_token(
                &Token {
                    created_at: UnixSeconds::new(created_at),
                    ..api_token(id, &made)
                },
                &by(),
                UnixSeconds::new(100),
            )
            .unwrap();
    }

    let ids: Vec<String> = store
        .tokens()
        .unwrap()
        .into_iter()
        .map(|token| token.id)
        .collect();
    assert_eq!(ids, vec!["new", "middle", "old"]);
}

/// The rules about each kind are in the schema, so no caller can leave them
/// out: a setup token acts as nobody and always expires, and an API token
/// always acts as somebody.
#[test]
fn each_kind_of_token_has_to_make_sense() {
    let (_dir, store) = store();
    let made = account(&store, "alice");

    store
        .put_token(
            &Token {
                account: Some(made.id.clone()),
                ..setup_token("wrong", 1_000)
            },
            &by(),
            UnixSeconds::new(100),
        )
        .expect_err("a setup token acts as nobody");
    store
        .put_setup_token(&Token {
            expires_at: None,
            ..setup_token("forever", 1_000)
        })
        .expect_err("a setup token always expires");
    // The store has no function that writes this one, so the file itself is asked.
    rusqlite::Connection::open(store.path())
        .unwrap()
        .execute(
            "INSERT INTO tokens (id, verifier, kind, account, created_at)
             VALUES ('nobody', 'hashed', 'api', NULL, 100)",
            [],
        )
        .expect_err("an API token acts as somebody");
}

/// A token cannot be redeemed once somebody who can administer can log in.
///
/// PasswordChecked inside the transaction, so two requests holding one token cannot both
/// pass it. A token is only written when nobody can administer, and one
/// that was written before somebody appeared must not still work.
#[test]
fn redeeming_is_refused_once_an_administrator_can_log_in() {
    let (_dir, store) = store();
    let made = made(&store, "dfisenko", Role::Admin, Some(verifier()));
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    assert!(
        store
            .redeem_setup_token("setup", "mallory", "a second way in", None, || {
                UnixSeconds::new(200)
            })
            .unwrap()
            .is_err(),
        "a second administrator was made"
    );
    assert_eq!(store.account_named("mallory").unwrap(), None);
    let read = store.account(&made.id).unwrap().unwrap();
    assert_eq!(read.verifier, made.verifier, "it was replaced");
    let token = store.token("setup").unwrap().unwrap();
    assert_eq!(token.spent_at, None, "the token was spent for nothing");
}

/// A name that is already there is a takeover rather than a setup, so the
/// insert fails and the whole transaction rolls back: the token stays unspent
/// and can be presented again. Found by review.
#[test]
fn redeeming_does_not_replace_an_account_that_exists() {
    let (_dir, store) = store();
    // A viewer, so the administrator check above is not what refuses this.
    let made = made(&store, "dfisenko", Role::Viewer, Some("the real one"));
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    store
        .redeem_setup_token("setup", "dfisenko", "taken over", None, || {
            UnixSeconds::new(200)
        })
        .expect_err("that account already exists");

    let read = store.account(&made.id).unwrap().unwrap();
    assert_eq!(
        read.verifier.as_deref(),
        Some("the real one"),
        "it was replaced"
    );
    assert_eq!(read.role, Role::Viewer, "the role was raised");
    let token = store.token("setup").unwrap().unwrap();
    assert_eq!(token.spent_at, None, "the token was spent for nothing");
}

/// A token cannot name an account that does not exist. Without that, a token
/// written after an account was removed comes back to life. Found by review.
#[test]
fn a_token_cannot_name_an_account_that_is_not_there() {
    let (_dir, store) = store();
    let refused = store
        .put_token(
            &Token {
                account: Some(String::from("no-such-account")),
                ..setup_token("orphan", 1_000)
            },
            &by(),
            UnixSeconds::new(100),
        )
        .expect_err("there is no such account");
    assert!(
        refused.to_string().contains("FOREIGN KEY") || refused.to_string().contains("CHECK"),
        "{refused}"
    );
}

/// Text that identifies somebody is refused rather than cut. Two long names
/// with one prefix would otherwise share a row, and a verifier that was cut
/// is a credential nobody can present. Found by review.
#[test]
fn text_that_is_too_long_is_refused_rather_than_cut() {
    let (_dir, store) = store();
    let long = "n".repeat(MAX_TEXT + 1);

    // A name is refused by the rule for a name, which is stricter than this store's
    // own bound: 64 characters, and only the ones a name may hold.
    let refused = store
        .create_account(
            &long,
            Role::Admin,
            None,
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .expect_err("the name is too long");
    assert!(refused.to_string().contains("longer than"), "{refused}");
    assert_eq!(
        store.account_named(&long).unwrap(),
        None,
        "it stored a prefix"
    );

    // A verifier has no rule of its own, so the store's own bound refuses it.
    let made = account(&store, "dfisenko");
    let refused = store
        .set_password(
            &made.id,
            &long,
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .expect_err("the verifier is too long");
    assert!(refused.to_string().contains("accepts"), "{refused}");
}

/// A state file whose part `auth` lost a table of the accounts is refused at the door, by the
/// open of the part and by a start, which never makes the accounts again: every call after it
/// would fail with "no such table". Break: drop the check of the tables at the open.
#[test]
fn a_part_without_the_accounts_table_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    crate::state_file::testing::state_file(dir.path()).unwrap();
    crate::state_file::testing::break_table(dir.path(), "accounts").unwrap();

    let refused = AuthStore::open(dir.path()).expect_err("a part with no accounts table");
    assert!(
        refused.to_string().contains("has no accounts table"),
        "{refused}"
    );
    let refused = crate::state_file::open_at_start(dir.path(), &mut |_| {})
        .expect_err("a start over a part with no accounts table");
    assert!(
        matches!(
            refused,
            crate::state_file::StateFileError::PartDamaged {
                part: Part::Auth,
                ..
            }
        ),
        "{refused}"
    );
}

/// The store keeps the rule for a name and a display name itself. The API and the
/// command line each check it before calling, and a third caller arrives with the
/// cluster, so a rule kept only in a handler is a rule that caller does not have.
/// Found by review.
#[test]
fn the_store_keeps_the_rule_for_a_name_itself() {
    let (_dir, store) = store();
    for name in ["Alice", "alice smith", "alice\n", ""] {
        store
            .create_account(
                name,
                Role::Operator,
                None,
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(100),
            )
            .expect_err(name);
    }
    store
        .create_account(
            "bob",
            Role::Operator,
            Some("Bob\nroot logged in"),
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .expect_err("a display name cannot write a log line");

    let made = account(&store, "alice");
    store
        .change_account(
            &made.id,
            &Change {
                name: Some(String::from("Alice")),
                ..Change::default()
            },
            Vouch::Host,
            &by(),
            UnixSeconds::new(200),
        )
        .expect_err("a rename follows the same rule");
    assert_eq!(
        store.account_named("alice").unwrap().map(|held| held.name),
        Some(String::from("alice")),
        "the refused rename changed the row"
    );
}

/// A verifier nothing can parse is not a way in, so the account holding one does not
/// count as an administrator who can log in. It used to: the last working
/// administrator could then step down, and no setup token was written because a
/// damaged row answered the question yes. Found by review.
#[test]
fn a_damaged_verifier_is_not_a_way_in() {
    // The second is whole, and of a version that this build does not know.
    for unread in ["not a verifier", &verifier().replace("v=19", "v=20")] {
        let (_dir, store) = store();
        let damaged = made(&store, "alice", Role::Admin, Some(unread));
        assert!(!damaged.can_log_in());
        assert!(
            !can_log_in(&store),
            "a damaged verifier counted as a way in"
        );

        // So the account that really can log in is the last one, and it stays.
        let working = made(&store, "keeper", Role::Admin, Some(verifier()));
        assert!(can_log_in(&store));
        assert_eq!(
            store
                .remove_account(&working.id, Vouch::Host, &by(), UnixSeconds::new(300))
                .unwrap(),
            Removed::LastAdministrator,
            "the only administrator who can log in was removed"
        );
        // And the damaged one can go, because it takes nothing away.
        assert!(matches!(
            store
                .remove_account(&damaged.id, Vouch::Host, &by(), UnixSeconds::new(400))
                .unwrap(),
            Removed::Applied(_)
        ));
    }
}

/// The lockout. A damaged verifier leaves nobody able to log in, so the start
/// writes a setup token. Redeeming it asked whether an administrator row
/// existed rather than whether one could log in, so the damaged row refused the
/// token the damaged row had caused. Deleting the file of the accounts was the only way
/// out, and no message said so. Found by review.
#[test]
fn a_setup_token_mends_an_administrator_nobody_can_log_in_as() {
    let (_dir, store) = store();
    let unread = verifier().replace("v=19", "v=20");
    let damaged = made(&store, "dfisenko", Role::Admin, Some(&unread));
    assert!(!can_log_in(&store));
    // Open before the verifier stopped working, which is the order that leaves
    // one behind. Setting a password takes the sessions it was opened with.
    open_session(&store, "older", &damaged, 9_000);
    store
        .put_token(
            &api_token("script", &damaged),
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
        .unwrap();
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    let mended = store
        .redeem_setup_token("setup", "dfisenko", verifier(), None, || {
            UnixSeconds::new(200)
        })
        .unwrap()
        .expect("the token this server's own state asked for");
    assert_eq!(
        store.session("older").unwrap(),
        None,
        "a session outlived the password that was set over it"
    );
    assert_eq!(
        store.token("script").unwrap(),
        None,
        "an API token outlived the password that was set over it"
    );
    let ended = store.account_changes(10).unwrap();
    assert_eq!(
        (ended[1].action.unwrap().label(), ended[1].actor.as_str()),
        ("revoke-token", AccountChange::SETUP),
        "{ended:?}"
    );
    assert_eq!(ended[1].detail.as_deref(), Some("script"));

    // The same account, so its history and everything that names it stay with
    // it. A second account under a second name would have been the other way.
    let SetUp::Mended(mended) = mended else {
        panic!("it reported making an account rather than mending one");
    };
    assert_eq!(mended.id, damaged.id, "a second account was made");
    assert_eq!(mended.created_at, damaged.created_at);
    assert_eq!(mended.updated_at, UnixSeconds::new(200));
    assert_eq!(store.accounts().unwrap().len(), 1);
    assert!(can_log_in(&store));
    assert_eq!(
        store.account(&damaged.id).unwrap().unwrap().verifier,
        Some(verifier().to_string())
    );
    let token = store.token("setup").unwrap().unwrap();
    assert_eq!(
        token.spent_at,
        Some(UnixSeconds::new(200)),
        "the token stayed usable"
    );
}

/// The mend reaches a locked-out administrator and nobody else. A viewer who can
/// still log in keeps their account and their role, whatever name the redemption
/// asks for, because a setup token must never be a way into somebody's account.
#[test]
fn a_setup_token_does_not_mend_an_account_that_cannot_administer() {
    let (_dir, store) = store();
    // Nobody can administer, so the guard above is not what refuses this.
    let viewer = made(&store, "dfisenko", Role::Viewer, Some(verifier()));
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    store
        .redeem_setup_token("setup", "dfisenko", "taken over", None, || {
            UnixSeconds::new(200)
        })
        .expect_err("that name belongs to somebody who can log in");

    let read = store.account(&viewer.id).unwrap().unwrap();
    assert_eq!(read.role, Role::Viewer, "the role was raised");
    assert_eq!(
        read.verifier.as_deref(),
        Some(verifier()),
        "the verifier was replaced"
    );
    let token = store.token("setup").unwrap().unwrap();
    assert_eq!(token.spent_at, None, "the token was spent for nothing");
}

/// A locked-out administrator under one name does not stop a new one under
/// another. The mend is for the name the operator names, and a name nothing
/// holds makes an account as it always did.
#[test]
fn a_setup_token_still_makes_a_second_name_beside_a_damaged_one() {
    let (_dir, store) = store();
    let damaged = made(&store, "dfisenko", Role::Admin, Some("not a verifier"));
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    let made = store
        .redeem_setup_token("setup", "keeper", verifier(), None, || {
            UnixSeconds::new(200)
        })
        .unwrap()
        .expect("a name nothing holds");

    let SetUp::Created(made) = made else {
        panic!("it mended a row whose name the redemption did not give");
    };
    assert_ne!(made.id, damaged.id);
    assert_eq!(made.role, Role::Admin);
    assert_eq!(store.accounts().unwrap().len(), 2);
    assert_eq!(
        store.account(&damaged.id).unwrap().unwrap().verifier,
        Some(String::from("not a verifier")),
        "the damaged row was mended by a redemption that did not name it"
    );
}

/// A token that was spent makes nothing, and the spend is what stops it.
#[test]
fn a_spent_token_makes_nothing_even_where_nobody_can_administer() {
    let (_dir, store) = store();
    store
        .put_setup_token(&Token {
            spent_at: Some(UnixSeconds::new(150)),
            ..setup_token("setup", 1_000)
        })
        .unwrap();

    // Nobody can administer, so the guard that refuses a second redemption is not
    // what refuses this one. What refuses it is that the token was already spent.
    // The other test proves "once" with an administrator in the way, which is the
    // guard rather than the spend. Found by review.
    assert!(
        store
            .redeem_setup_token("setup", "dfisenko", verifier(), None, || UnixSeconds::new(
                200
            ))
            .unwrap()
            .is_err(),
        "a spent token was redeemed"
    );
    assert_eq!(store.accounts().unwrap().len(), 0);
}

/// Spending the token and making the first account are one act, and it is one
/// transaction because they are one row's worth of work now.
#[test]
fn a_setup_token_is_redeemed_once_and_makes_the_first_account() {
    let (_dir, store) = store();
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();

    let made = store
        .redeem_setup_token("setup", "dfisenko", verifier(), None, || {
            UnixSeconds::new(200)
        })
        .unwrap()
        .expect("it was usable");
    let SetUp::Created(made) = made else {
        panic!("there was nothing to mend");
    };
    assert_eq!(made.role, Role::Admin, "the first account can administer");
    assert!(made.can_log_in());
    assert_eq!(store.account_named("dfisenko").unwrap(), Some(made));

    assert!(
        store
            .redeem_setup_token("setup", "somebody", "other", None, || UnixSeconds::new(300))
            .unwrap()
            .is_err(),
        "it was redeemed twice"
    );
    assert_eq!(
        store.account_named("somebody").unwrap(),
        None,
        "the second redemption made an account anyway"
    );

    // Spent at the moment it was redeemed, and unusable from then on.
    let token = store.token("setup").unwrap().unwrap();
    assert_eq!(token.spent_at, Some(UnixSeconds::new(200)));
    assert!(
        !token.usable_at(UnixSeconds::new(300)),
        "a spent token is not usable"
    );
}

/// An expired setup token, and an API token presented as one, are both
/// refused. A caller cannot spend the wrong kind.
#[test]
fn only_an_unexpired_setup_token_is_redeemable() {
    let (_dir, store) = store();
    store.put_setup_token(&setup_token("stale", 200)).unwrap();
    let made = account(&store, "dfisenko");
    store
        .put_token(&api_token("api", &made), &by(), UnixSeconds::new(100))
        .unwrap();

    assert!(
        store
            .redeem_setup_token("stale", "somebody", verifier(), None, || UnixSeconds::new(
                300
            ))
            .unwrap()
            .is_err(),
        "an expired token was redeemed"
    );
    assert!(
        store
            .redeem_setup_token("api", "somebody", verifier(), None, || UnixSeconds::new(
                300
            ))
            .unwrap()
            .is_err(),
        "an API token was redeemed as a setup token"
    );
    assert_eq!(store.account_named("somebody").unwrap(), None);
}

/// Secrets live here, so nobody else on the machine reads it.
#[cfg(unix)]
#[test]
fn the_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, store) = store();
    let mode = std::fs::metadata(store.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, crate::DATABASE_MODE, "{mode:o}");
}

/// A session is written, read back, and gone when it is ended.
#[test]
fn a_session_lasts_until_it_is_ended() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    let opened = open_session(&store, "s1", &made, 200);

    assert_eq!(store.session("s1").unwrap().as_ref(), Some(&opened));
    assert!(opened.usable_at(UnixSeconds::new(199)));
    assert!(
        !opened.usable_at(UnixSeconds::new(200)),
        "it is over at its expiry"
    );

    assert!(
        store
            .forget_session("s1", None, tadoru_core::UnixSeconds::new(100))
            .unwrap()
    );
    assert!(store.session("s1").unwrap().is_none());
    assert!(
        !store
            .forget_session("s1", None, tadoru_core::UnixSeconds::new(100))
            .unwrap(),
        "it went twice"
    );
}

/// A session cannot name an account that does not exist, and it goes when the
/// account does.
#[test]
fn a_session_goes_when_the_account_does() {
    let (_dir, store) = store();
    let made = account(&store, "alice");

    assert!(
        !store
            .start_session(
                &Session {
                    account: String::from("no-such-account"),
                    ..session("s0", &made, 200)
                },
                &made.mark,
                None
            )
            .unwrap()
            .is_done(),
        "it started a session for an account that does not exist"
    );

    open_session(&store, "s1", &made, 200);
    assert!(matches!(forget(&store, &made.id, 300), Removed::Applied(_)));
    assert!(
        store.session("s1").unwrap().is_none(),
        "the session outlived the account"
    );
}

/// Expired sessions are pruned, and the ones still running are left.
#[test]
fn pruning_takes_the_sessions_that_are_over() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    for (id, expires_at) in [("old", 150), ("older", 120), ("live", 500)] {
        open_session(&store, id, &made, expires_at);
    }

    assert_eq!(store.prune_sessions(UnixSeconds::new(200)).unwrap(), 2);
    assert!(store.session("live").unwrap().is_some());
    assert!(store.session("old").unwrap().is_none());
}

/// Whether an administrator can log in, which is what decides a setup token.
/// Both halves: the role, and a password. A demoted administrator and one
/// with no password are both "nobody can administer this server".
#[test]
fn a_state_root_with_nobody_who_can_administer_says_so() {
    let (_dir, store) = store();
    assert!(!can_log_in(&store));

    // The role and no password.
    let alice = made(&store, "alice", Role::Admin, None);
    assert!(!can_log_in(&store));

    // A password as well.
    store
        .set_password(
            &alice.id,
            verifier(),
            None,
            Vouch::Host,
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap();
    assert!(can_log_in(&store));

    // A password and not the role. One of two steps down, and the other cannot:
    // the guard is what makes "nobody can administer" unreachable from here, so a
    // fresh store is the only way this answers no.
    let keeper = made(&store, "keeper", Role::Admin, Some(verifier()));
    assert!(matches!(
        set_role(&store, &alice.id, Role::Operator, 200),
        Changed::Applied { .. }
    ));
    assert!(can_log_in(&store));
    assert_eq!(
        forget(&store, &keeper.id, 200),
        Removed::LastAdministrator,
        "the last administrator was removed"
    );
    assert!(can_log_in(&store));
}

/// A revoked token stops working at once, because the row is gone.
#[test]
fn revoking_a_token_removes_it() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    store
        .put_token(
            &Token {
                label: Some(String::from("a script")),
                ..api_token("t1", &made)
            },
            &by(),
            UnixSeconds::new(100),
        )
        .unwrap();

    assert!(store.token("t1").unwrap().is_some());
    store
        .put_token(&api_token("t2", &made), &by(), UnixSeconds::new(100))
        .unwrap();
    let forget = || {
        store
            .forget_token(&holder(&made, "t2"), "t1", &by(), &|| UnixSeconds::new(200))
            .unwrap()
    };
    assert_eq!(forget(), TokenRevoked::Revoked);
    assert!(store.token("t1").unwrap().is_none());
    assert_eq!(forget(), TokenRevoked::NotThere, "it went twice");
}

/// A token is a credential, so making one and revoking one are in the account's
/// history, with who did it. A history that records a password change and not a
/// token somebody made answers half the question. Found by review.
#[test]
fn a_token_and_its_revocation_are_in_the_history() {
    let (_dir, store) = store();
    let made = account(&store, "alice");
    let by = tadoru_core::Acting::cli(String::from("admin-id"), String::from("keeper"));
    store
        .put_token(
            &Token {
                label: Some(String::from("the backup script")),
                ..api_token("t1", &made)
            },
            &by,
            UnixSeconds::new(300),
        )
        .unwrap();
    let gone = store.forget_token(&holder(&made, "t1"), "t1", &by, &|| UnixSeconds::new(400));
    assert_eq!(gone.unwrap(), TokenRevoked::Revoked);

    let history = store.account_changes(10).unwrap();
    let actions: Vec<&str> = history
        .iter()
        .map(|row| row.action.unwrap().label())
        .collect();
    assert_eq!(actions, vec!["revoke-token", "token", "create"]);

    // A limit past what `i64` holds is clamped rather than cast. The cast wrapped into a
    // negative number, and `LIMIT -1` is every row. Found by review.
    assert_eq!(
        store.account_changes(usize::MAX).unwrap().len(),
        actions.len(),
        "a limit nothing can hold read something else"
    );
    assert!(
        history
            .iter()
            .all(|row| row.action == Some(AccountAction::Create) || row.actor_name == "keeper"),
        "{history:?}"
    );
    assert_eq!(
        history[1].detail.as_deref(),
        Some("the backup script"),
        "the row does not say which token"
    );
    assert!(history.iter().all(|row| row.account == made.id));
}

/// A restore ends every session in the database it restored. A session is one
/// node's, and the machine restoring an archive never issued the ones in it.
/// The accounts stay, because carrying them is what the archive is for.
/// Found by review.
#[test]
fn a_restore_ends_the_sessions_it_carried() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    open_session(&store, "one", &alice, 500);
    open_session(&store, "two", &alice, 500);

    assert_eq!(store.forget_every_session().unwrap(), 2);
    assert!(store.session("one").unwrap().is_none());
    assert!(store.session("two").unwrap().is_none());
    assert_eq!(
        store.account_named("alice").unwrap().map(|held| held.id),
        Some(alice.id),
        "it took the account with the sessions"
    );
}

/// A password change ends that account's sessions and leaves everybody
/// else's.
#[test]
fn ending_one_accounts_sessions_leaves_the_others() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let bob = account(&store, "bob");
    open_session(&store, "alice-session", &alice, 500);
    open_session(&store, "bob-session", &bob, 500);

    assert!(matches!(
        store
            .set_password(
                &alice.id,
                "a new one",
                None,
                Vouch::Host,
                &by(),
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { .. }
    ));
    assert!(store.session("alice-session").unwrap().is_none());
    assert!(store.session("bob-session").unwrap().is_some());
}

/// The last administrator who can log in stays, and the check is inside the
/// transaction that would change them. Two callers that each read it outside one
/// both see the other administrator and both act. Found by review.
#[test]
fn the_last_administrator_who_can_log_in_stays() {
    let (_dir, store) = store();
    let alice = made(&store, "alice", Role::Admin, Some(verifier()));
    let bob = made(&store, "bob", Role::Admin, Some(verifier()));
    let by = tadoru_core::Acting::cli("test", "test");

    // One of two can step down.
    let demote = Change {
        role: Some(Role::Viewer),
        ..Change::default()
    };
    assert!(matches!(
        store
            .change_account(&bob.id, &demote, Vouch::Host, &by, UnixSeconds::new(200))
            .unwrap(),
        Changed::Applied { .. }
    ));

    // The last one cannot, and neither can they be removed.
    assert_eq!(
        store
            .change_account(&alice.id, &demote, Vouch::Host, &by, UnixSeconds::new(300))
            .unwrap(),
        Changed::LastAdministrator
    );
    assert_eq!(
        store
            .remove_account(&alice.id, Vouch::Host, &by, UnixSeconds::new(300))
            .unwrap(),
        Removed::LastAdministrator
    );
    assert_eq!(store.account(&alice.id).unwrap().unwrap().role, Role::Admin);

    // An administrator with no password does not count, because they cannot log
    // in. That is the state a setup token exists for.
    made(&store, "carol", Role::Admin, None);
    assert_eq!(
        store
            .change_account(&alice.id, &demote, Vouch::Host, &by, UnixSeconds::new(400))
            .unwrap(),
        Changed::LastAdministrator
    );
}

/// A change to more than one field is one transaction, so a refusal leaves none
/// of it. A field at a time promoted an account and then answered 409 about the
/// name. Found by review.
#[test]
fn a_change_that_is_refused_changes_nothing() {
    let (_dir, store) = store();
    let alice = made(&store, "alice", Role::Admin, Some(verifier()));
    made(&store, "keeper", Role::Admin, Some(verifier()));
    account(&store, "taken");
    let by = tadoru_core::Acting::cli("test", "test");

    let asked = Change {
        name: Some(String::from("taken")),
        role: Some(Role::Viewer),
        display: Some(Some(String::from("Alice"))),
        ..Change::default()
    };
    assert_eq!(
        store
            .change_account(&alice.id, &asked, Vouch::Host, &by, UnixSeconds::new(200))
            .unwrap(),
        Changed::NameTaken
    );

    let after = store.account(&alice.id).unwrap().unwrap();
    assert_eq!(after.name, "alice", "the name changed");
    assert_eq!(after.role, Role::Admin, "the role changed anyway");
    assert_eq!(after.display, None, "the display name changed anyway");
    let changed = store
        .account_changes(10)
        .unwrap()
        .into_iter()
        .any(|row| row.action != Some(AccountAction::Create));
    assert!(!changed, "a refused change is in the history");
}

/// `count` token changes on one account, each at the time `at(n)` gives; the history then holds
/// the `create` row first.
fn token_changes(store: &AuthStore, count: usize, at: impl Fn(usize) -> i64) {
    let account = made(store, "alice", Role::Admin, Some(verifier()));
    for n in 0..count {
        let token = api_token(&format!("t{n}"), &account);
        store
            .put_token(&token, &by(), UnixSeconds::new(at(n)))
            .unwrap();
    }
}

/// The pages of the history cover each change once, in the order of the writes, and a change
/// written between two reads moves no row of the older pages.
#[test]
fn the_pages_of_the_account_history_cover_each_change_once() {
    let (_dir, store) = store();
    token_changes(&store, 249, |n| 1000 + i64::try_from(n).unwrap());
    let mut seen = Vec::new();
    let mut before = None;
    let mut lengths = Vec::new();
    // Bounded, so a cursor that does not move fails here rather than looping.
    for _ in 0..10 {
        let page = store.account_changes_page(before, 100).unwrap();
        if page.is_empty() {
            break;
        }
        lengths.push(page.len());
        before = page.last().map(|(seq, _)| *seq);
        seen.extend(page.into_iter().map(|(seq, _)| seq));
    }
    assert_eq!(lengths, [100, 100, 50]);
    assert_eq!(seen, (1..=250).rev().collect::<Vec<u64>>());

    let top = store.account_changes_page(None, 100).unwrap();
    let cursor = top.last().map(|(seq, _)| *seq);
    let account = store.account_named("alice").unwrap().unwrap();
    store
        .put_token(&api_token("late", &account), &by(), UnixSeconds::new(5000))
        .unwrap();
    let next = store.account_changes_page(cursor, 100).unwrap();
    let seqs: Vec<u64> = next.iter().map(|(seq, _)| *seq).collect();
    assert_eq!(seqs, (51..=150).rev().collect::<Vec<u64>>());
    let newest = store.account_changes_page(None, 1).unwrap();
    assert_eq!(
        newest[0].0, 251,
        "control: the new row is on the first page"
    );
    assert!(
        store.account_changes_page(Some(1), 10).unwrap().is_empty(),
        "nothing is older than the first row"
    );
    let all = store.account_changes_page(None, 1000).unwrap();
    for before in [252, u64::MAX, u64::try_from(i64::MAX).unwrap() + 1] {
        assert_eq!(
            store.account_changes_page(Some(before), 1000).unwrap(),
            all,
            "before {before}"
        );
    }
}

/// The order is the order of the writes: a row written after the clock stepped back is listed
/// first, though its `at` is the oldest.
#[test]
fn the_account_history_follows_the_writes_and_not_the_clock() {
    let (_dir, store) = store();
    token_changes(&store, 3, |n| 2000 - i64::try_from(n).unwrap() * 100);
    let page = store.account_changes_page(None, 10).unwrap();
    let ats: Vec<UnixSeconds> = page.iter().map(|(_, change)| change.at).collect();
    assert_eq!(
        ats,
        [1800, 1900, 2000, 100].map(UnixSeconds::new),
        "{page:?}"
    );
}

/// A newer build can write an action that this one does not know, as the column is free text. The
/// history lists that row too, with its `seq` and every other field, and leaves its word in the
/// store. Break: skip the row, fail the page, or read the word as a known action.
#[test]
fn a_change_with_an_unknown_action_is_still_listed() {
    let (_dir, store) = store();
    token_changes(&store, 1, |_| 200);
    rusqlite::Connection::open(store.path())
        .unwrap()
        .execute(
            "INSERT INTO account_changes (at, actor, actor_name, action, account, name, detail)
             VALUES (300, 'cli', 'cli', 'lock', 'account-7', 'carol', 'a reason')",
            [],
        )
        .unwrap();
    made(&store, "bob", Role::Viewer, None);

    let page = store.account_changes_page(None, 10).unwrap();
    let actions: Vec<Option<AccountAction>> =
        page.iter().map(|(_, change)| change.action).collect();
    assert_eq!(
        actions,
        [
            Some(AccountAction::Create),
            None,
            Some(AccountAction::Token),
            Some(AccountAction::Create),
        ],
        "{page:?}"
    );
    assert_eq!(
        page[1].1,
        AccountChange {
            at: UnixSeconds::new(300),
            actor: String::from("cli"),
            actor_name: String::from("cli"),
            action: None,
            account: String::from("account-7"),
            name: String::from("carol"),
            detail: Some(String::from("a reason")),
            was: None,
            how: None,
            credential: None,
            client: None,
        }
    );
    let held: String = rusqlite::Connection::open(store.path())
        .unwrap()
        .query_row(
            "SELECT action FROM account_changes WHERE rowid = ?1",
            [i64::try_from(page[1].0).unwrap()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(held, "lock");
}

/// A backup, restored, answers the same `seq` for each row, so a page that a reader had open
/// goes on after the restore.
#[test]
fn a_backup_keeps_the_seq_of_the_account_history() {
    let (dir, store) = store();
    token_changes(&store, 49, |n| 1000 + i64::try_from(n).unwrap());
    // A gap in the middle, so a copy that numbered the rows again would show.
    rusqlite::Connection::open(store.path())
        .unwrap()
        .execute("DELETE FROM account_changes WHERE rowid = 25", [])
        .unwrap();
    // The copy of the part that a backup takes, put in place of the accounts of another node.
    let snapshot = tempfile::tempdir().unwrap();
    let part = crate::state_file::accounts_snapshot(dir.path(), snapshot.path())
        .unwrap()
        .expect("a state file stands");
    let copy = tempfile::tempdir().unwrap();
    crate::state_file::testing::state_file(copy.path()).unwrap();
    crate::state_file::testing::restored_in_place(
        copy.path(),
        Some(&part),
        crate::state_file::RestoreWitness::Kept,
        false,
    )
    .unwrap();
    let restored = AuthStore::open(copy.path()).unwrap();
    let kept = restored.account_changes_page(None, 1000).unwrap();
    assert_eq!(kept, store.account_changes_page(None, 1000).unwrap());
    let seqs: Vec<u64> = kept.iter().map(|(seq, _)| *seq).collect();
    let at = seqs.iter().position(|seq| *seq == 26).unwrap();
    assert_eq!(seqs[at + 1], 24, "the copy closed the gap");
    assert_eq!(seqs.len(), 49);
    drop(dir);
}

/// A change that happens writes its audit rows in the same transaction, with the
/// actor's name as well as their identifier.
#[test]
fn a_change_records_itself_with_who_made_it() {
    let (_dir, store) = store();
    let alice = made(&store, "alice", Role::Admin, Some(verifier()));
    made(&store, "keeper", Role::Admin, Some(verifier()));
    let by = tadoru_core::Acting::cli(String::from("account-9"), String::from("keeper"));

    let asked = Change {
        name: Some(String::from("alice.cooper")),
        role: Some(Role::Operator),
        display: Some(Some(String::from("Alice"))),
        ..Change::default()
    };
    assert!(matches!(
        store
            .change_account(&alice.id, &asked, Vouch::Host, &by, UnixSeconds::new(200))
            .unwrap(),
        Changed::Applied { .. }
    ));

    let history: Vec<AccountChange> = store
        .account_changes(10)
        .unwrap()
        .into_iter()
        .filter(|row| row.action != Some(AccountAction::Create))
        .collect();
    assert_eq!(history.len(), 3, "{history:?}");
    for row in &history {
        assert_eq!(row.actor, "account-9");
        assert_eq!(row.actor_name, "keeper");
        assert_eq!(row.account, alice.id);
        // The name at the time, not the name it became.
        assert_eq!(row.name, "alice");
    }
    let actions: std::collections::BTreeSet<&str> = history
        .iter()
        .map(|row| row.action.unwrap().label())
        .collect();
    assert_eq!(actions, ["display", "rename", "role"].into_iter().collect());

    // The role and the display name have the value before, where an empty text is none. The name of
    // the row is the one before a rename.
    let was = |history: &[AccountChange], action: AccountAction| {
        let row = history.iter().find(|row| row.action == Some(action));
        let row = row.unwrap();
        (row.was.clone(), row.detail.clone())
    };
    let text = |text: &str| Some(String::from(text));
    assert_eq!(
        was(&history, AccountAction::Role),
        (text("admin"), text("operator"))
    );
    assert_eq!(
        was(&history, AccountAction::Display),
        (text(""), text("Alice"))
    );
    assert_eq!(
        was(&history, AccountAction::Rename),
        (None, text("alice.cooper"))
    );
    let cleared = Change {
        display: Some(None),
        ..Change::default()
    };
    store
        .change_account(&alice.id, &cleared, Vouch::Host, &by, UnixSeconds::new(300))
        .unwrap();
    let newest = store.account_changes(1).unwrap();
    assert_eq!(was(&newest, AccountAction::Display), (text("Alice"), None));
}

/// A password is written only while the verifier is the one the caller checked.
/// Otherwise a change made while the caller was hashing is overwritten by a
/// decision taken before it. Found by review.
#[test]
fn a_password_is_not_written_over_a_newer_one() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let by = tadoru_core::Acting::cli("test", "test");

    // Somebody else changes it first.
    assert!(matches!(
        store
            .set_password(
                &alice.id,
                "the newer one",
                None,
                Vouch::Host,
                &by,
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { .. }
    ));

    // The caller who checked the old one is refused rather than overwriting it.
    assert_eq!(
        store
            .set_password(
                &alice.id,
                "from the old check",
                Some(Stood::Mark(&alice.mark)),
                Vouch::Host,
                &by,
                UnixSeconds::new(300)
            )
            .unwrap(),
        Replaced::Moved
    );
    assert_eq!(
        store
            .account(&alice.id)
            .unwrap()
            .unwrap()
            .verifier
            .as_deref(),
        Some("the newer one")
    );
}

/// A password change ends the sessions in the same transaction, and a login that
/// checked the old password cannot then start one. Found by review.
#[test]
fn a_password_change_fences_a_login_that_was_in_flight() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let by = tadoru_core::Acting::cli("test", "test");
    open_session(&store, "old", &alice, 500);

    assert!(matches!(
        store
            .set_password(
                &alice.id,
                "the newer one",
                None,
                Vouch::Host,
                &by,
                UnixSeconds::new(200)
            )
            .unwrap(),
        Replaced::Applied { .. }
    ));
    assert!(
        store.session("old").unwrap().is_none(),
        "the sessions outlived the password"
    );

    // The login was hashing while that happened, so its session is refused.
    assert!(
        !store
            .start_session(&session("late", &alice, 500), &alice.mark, None)
            .unwrap()
            .is_done(),
        "a session was started with the password that was replaced"
    );
    assert!(store.session("late").unwrap().is_none());

    // And a login against the new one works.
    assert!(
        store
            .start_session(
                &session("fresh", &alice, 500),
                &store.account(&alice.id).unwrap().unwrap().mark,
                None
            )
            .unwrap()
            .is_done()
    );
}

/// Each row holds how the actor came, the credential and the address, and the credential is the one of
/// the actor and never the token that the change is about. Break: drop a column from the write, or
/// record the new token.
#[test]
fn a_row_holds_how_and_from_where() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let client: IpAddr = "2001:db8::7".parse().unwrap();
    let session = Acting::session("a-9", "keeper", "s-1", Some(client));
    let token = Acting::token("a-9", "keeper", "t-9", None);
    let at = UnixSeconds::new(200);
    store
        .put_token(&api_token("t1", &alice), &session, at)
        .unwrap();
    let gone = store.forget_token(&holder(&alice, "t1"), "t1", &token, &|| at);
    assert_eq!(gone.unwrap(), TokenRevoked::Revoked);

    let rows = store.account_changes(2).unwrap();
    let facts = |row: &AccountChange| (row.how, row.credential.clone(), row.client);
    assert_eq!(rows[0].action, Some(AccountAction::RevokeToken));
    assert_eq!(
        facts(&rows[0]),
        (Some(WayIn::Token), Some("t-9".into()), None)
    );
    assert_eq!(rows[1].action, Some(AccountAction::Token));
    assert_eq!(
        facts(&rows[1]),
        (Some(WayIn::Session), Some("s-1".into()), Some(client))
    );
    assert_eq!(
        (rows[1].actor.as_str(), rows[1].actor_name.as_str()),
        ("a-9", "keeper")
    );
}

/// A word and an address that this build does not know read as nothing, and the page stays whole.
/// Break: fail the read of the page.
#[test]
fn a_row_with_unknown_facts_is_still_listed() {
    let (_dir, store) = store();
    rusqlite::Connection::open(store.path())
        .unwrap()
        .execute(
            "INSERT INTO account_changes
                 (at, actor, actor_name, action, account, name, how, credential, client)
             VALUES (300, 'a-9', 'keeper', 'role', 'a-7', 'carol', 'oidc', 'i-1', 'nowhere')",
            [],
        )
        .unwrap();
    let rows = store.account_changes(10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].actor, "a-9");
    assert_eq!((rows[0].how, rows[0].client), (None, None));
    assert_eq!(rows[0].credential.as_deref(), Some("i-1"));
}

/// The rows of the setup token name it by its public identifier and the address, also those of the API
/// tokens that a mend ends. Break: record a mend with no credential.
#[test]
fn the_setup_token_records_itself_and_the_address() {
    let (_dir, store) = store();
    let damaged = made(&store, "alice", Role::Admin, Some("not a verifier"));
    let at = UnixSeconds::new(200);
    store
        .put_token(&api_token("script", &damaged), &by(), at)
        .unwrap();
    store
        .put_setup_token(&setup_token("setup-1", 1_000))
        .unwrap();
    let client: IpAddr = "192.0.2.7".parse().unwrap();
    let set_up = store
        .redeem_setup_token("setup-1", "alice", verifier(), Some(client), || at)
        .unwrap();
    assert!(matches!(set_up, Ok(SetUp::Mended(_))));
    let rows = store.account_changes(2).unwrap();
    let actions: Vec<_> = rows.iter().map(|row| row.action.unwrap()).collect();
    assert_eq!(
        actions,
        [AccountAction::Password, AccountAction::RevokeToken]
    );
    for row in &rows {
        assert_eq!((row.actor.as_str(), row.how), ("setup", Some(WayIn::Token)));
        assert_eq!(row.credential.as_deref(), Some("setup-1"));
        assert_eq!(row.client, Some(client));
    }
}

/// Each kind of token has its own way in and out, so no token of an account comes or goes with no row.
/// Break: let either function take the other kind.
#[test]
fn a_token_of_an_account_cannot_pass_as_the_setup_token() {
    let (_dir, store) = store();
    let alice = account(&store, "alice");
    let at = UnixSeconds::new(200);
    assert!(store.put_setup_token(&api_token("t1", &alice)).is_err());
    assert!(
        store
            .put_token(&setup_token("setup", 1_000), &by(), at)
            .is_err()
    );
    store
        .put_token(&api_token("t1", &alice), &by(), at)
        .unwrap();
    store.put_setup_token(&setup_token("setup", 1_000)).unwrap();
    assert!(!store.forget_setup_token("t1").unwrap());
    let gone = store.forget_token(&holder(&alice, "t1"), "setup", &by(), &|| at);
    assert!(gone.is_err());
    assert!(store.token("t1").unwrap().is_some());
    assert!(store.token("setup").unwrap().is_some());
}
