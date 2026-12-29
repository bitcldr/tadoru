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
    state::testing::state_file(&roots.state.path).unwrap();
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

/// The list says which account is off, and that it still has its password. Break: leave the word out, or say
/// that the account has no password.
#[test]
fn the_list_says_which_account_is_off() {
    let (_dir, roots, _) = two_accounts();
    let store = AuthStore::open(&roots.state.path).unwrap();
    let bob = store.account_named("bob").unwrap().unwrap();
    let off = state::Change {
        disabled: Some(true),
        ..state::Change::default()
    };
    let by = tadoru_core::Acting::cli("test", "test");
    store
        .change_account(
            &bob.id,
            &off,
            state::Vouch::Host,
            &by,
            UnixSeconds::new(200),
        )
        .unwrap();
    let shown = super::lines(&store).unwrap();
    assert!(shown[0].ends_with("has a password"), "{shown:?}");
    assert!(shown[1].ends_with("has a password  off"), "{shown:?}");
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
        .put_token(
            &token,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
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
        .filter(|row| {
            row.action == Some(state::AccountAction::RevokeToken) && row.actor == AccountChange::CLI
        })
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

/// A change of a role that makes bob an administrator.
fn promote_bob() -> AccountCommand {
    AccountCommand::Role {
        name: "bob".to_string(),
        role: "admin".to_string(),
    }
}

/// The role of bob, read once nothing else runs.
fn role_of_bob(roots: &Roots) -> tadoru_core::Role {
    AuthStore::open(&roots.state.path)
        .unwrap()
        .account_named("bob")
        .unwrap()
        .expect("bob has an account")
        .role
}

/// Each name under `root`, below it too, with the bytes of each file, in order.
fn tree_of(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path.clone());
                found.push((path, Vec::new()));
            } else {
                found.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// The host mends a server whose administrators are all in a group that does not read: `tadoru
/// accounts add` makes one more, whose rights read, and the old ones still do not. Break: have the
/// command read the rights of each account.
#[test]
fn a_new_administrator_reads_where_a_group_does_not() {
    use state::{GroupMade, MemberAdded};
    use tadoru_core::Role;

    let (_dir, roots, passphrase) = two_accounts();
    let by = tadoru_core::Acting::cli("test", "test");
    let now = UnixSeconds::new(100);
    let store = AuthStore::open(&roots.state.path).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    let made = store.create_account_group("dns", Role::Limited, state::Vouch::Host, &by, now);
    let Ok(GroupMade::Applied(group)) = made else {
        panic!("{made:?}");
    };
    assert_eq!(
        store
            .add_group_member(&group.id, &alice.id, state::Vouch::Host, &by, now)
            .unwrap(),
        MemberAdded::Applied
    );
    drop(store);
    rusqlite::Connection::open(roots.state.path.join(state::publish::FILE))
        .unwrap()
        .execute_batch("UPDATE account_groups SET role = 'owner'")
        .unwrap();

    let add = AccountCommand::Add {
        name: "carol".to_string(),
        role: "admin".to_string(),
        password_file: Some(passphrase),
        display: None,
    };
    with_store(add, &roots, 200).unwrap();
    let store = AuthStore::open(&roots.state.path).unwrap();
    store
        .account_rights(&alice.id, UnixSeconds::new(1_000))
        .unwrap_err();
    let carol = store.account_named("carol").unwrap().unwrap();
    let rights = store
        .account_rights(&carol.id, UnixSeconds::new(1_000))
        .unwrap()
        .unwrap()
        .rights();
    assert_eq!(
        rights,
        tadoru_core::rights::Rights::of_role(tadoru_core::Role::Admin)
    );
}

/// The list shows the role and each group of an account, also a group whose role this build does not know,
/// one whose name is no text, and one that is not there, because the host is where a person mends it. No
/// control character of a damaged file reaches the terminal. Break: read the groups with their rights, or
/// print a text as the store has it.
#[test]
fn the_list_shows_the_groups_of_an_account() {
    use tadoru_core::Role;

    let (_dir, roots, _) = two_accounts();
    let by = tadoru_core::Acting::cli("test", "test");
    let now = UnixSeconds::new(100);
    let store = AuthStore::open(&roots.state.path).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    for (name, role) in [("ops", Role::Operator), ("dns", Role::Limited)] {
        let made = store.create_account_group(name, role, state::Vouch::Host, &by, now);
        let Ok(state::GroupMade::Applied(group)) = made else {
            panic!("{made:?}");
        };
        store
            .add_group_member(&group.id, &alice.id, state::Vouch::Host, &by, now)
            .unwrap();
    }
    let shown = super::lines(&store).unwrap();
    assert!(shown[0].starts_with("alice "), "{shown:?}");
    assert!(
        shown[0].ends_with("  in dns (limited), ops (operator)"),
        "{shown:?}"
    );
    assert!(!shown[1].contains("  in "), "{shown:?}");
    drop(store);
    rusqlite::Connection::open(roots.state.path.join(state::publish::FILE))
        .unwrap()
        .execute_batch(&format!(
            "PRAGMA foreign_keys = OFF;
             UPDATE account_groups SET role = 'own' || char(27) || 'er' WHERE name = 'dns';
             UPDATE account_groups SET name = CAST(x'6fff73' AS TEXT) WHERE name = 'ops';
             UPDATE accounts SET display = 'A' || char(27) || 'l' WHERE name = 'alice';
             INSERT INTO group_members (account_group, account) VALUES ('gone', '{}');",
            alice.id
        ))
        .unwrap();
    with_store(AccountCommand::List, &roots, 200).unwrap();
    let store = AuthStore::open(&roots.state.path).unwrap();
    let shown = super::lines(&store).unwrap();
    assert!(shown[0].contains("  (A?l)  in "), "{shown:?}");
    for part in [
        "dns (own?er)",
        "o\u{fffd}s (operator)",
        "gone (a group that is not there)",
    ] {
        assert!(shown[0].contains(part), "{part}: {shown:?}");
    }
}

/// Drop the table of the times of the state file of `roots`, so the next start salvages the file.
fn damage_times(roots: &Roots) {
    rusqlite::Connection::open(roots.state.path.join(state::publish::FILE))
        .unwrap()
        .execute_batch("DROP TABLE times")
        .unwrap();
}

/// `tadoru accounts add` on a state root that no start made refuses, and makes no directory and
/// no file: on roots that do not stand, and on a state root that stands with no state file. A
/// command that made the file would hide a lost one. Break: make the roots and the file as before.
#[test]
fn an_account_command_on_a_root_that_no_start_made_makes_nothing() {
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
    let add = || AccountCommand::Add {
        name: "alice".to_string(),
        role: "admin".to_string(),
        password_file: None,
        display: None,
    };
    let refused = with_store(add(), &roots, 100).expect_err("no root stands");
    assert!(refused.contains("state.sqlite"), "{refused}");
    assert!(tree_of(dir.path()).is_empty(), "{:?}", tree_of(dir.path()));

    config::prepare(&roots).unwrap();
    let before = tree_of(dir.path());
    let refused = with_store(add(), &roots, 100).expect_err("no state file stands");
    assert!(refused.contains("state.sqlite"), "{refused}");
    assert_eq!(tree_of(dir.path()), before);

    // The control: once a start made the file, the same command takes.
    state::testing::state_file(&roots.state.path).unwrap();
    with_store(add(), &roots, 100).unwrap();
}

/// `tadoru accounts add` beside a running server, during a whole write of the times of 100,000
/// records, waits for the write and commits, and the write commits too. The write holds its
/// transaction, with the lock of the file, which a probe with no wait sees, until SQLite answers
/// the begin of the command that the file is busy. The command is still waiting a bounded while
/// later, and then the write goes. The wait of 30 seconds has a test of its own in `state`.
/// Break: give the command a wait of a millisecond, and it fails on the lock.
///
/// The write of the times holds the write queue of the process for seconds, and every other test
/// of this binary waits 5 seconds at most in that queue. So the test runs in a child process of its
/// own.
// The hooks of a write exist only with debug assertions, so a release build of the tests leaves
// this out.
#[cfg(debug_assertions)]
#[test]
fn an_account_command_waits_for_a_whole_write_of_the_times() {
    use state::record_times::{Switch, Timed, TimesHead, TimesPoint, TimesWrite};
    use state::testing::{WritePoint, at_the_next};
    use std::time::Duration;
    /// The variable that runs this test in its child process.
    const CHILD: &str = "TADORU_TEST_ACCOUNTS_TIMES_CHILD";
    if std::env::var_os(CHILD).is_none() {
        crate::tests::child::in_a_child(
            "accounts::tests::an_account_command_waits_for_a_whole_write_of_the_times",
            CHILD,
        );
        return;
    }
    // Each wait on the other thread is bounded, so a step that never comes fails the test.
    const BOUND: Duration = Duration::from_secs(120);
    let (_dir, roots, _passphrase) = two_accounts();
    let times = state::state_file::open_at_start(&roots.state.path, &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
        .store;
    let timed = Timed::new(300, Switch::On, UnixSeconds::new(1_000)).unwrap();
    let rows: Vec<([u8; 32], Timed)> = (0..100_000u32)
        .map(|n| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            (id, timed)
        })
        .collect();
    let point = TimesPoint {
        version: [1; 16],
        revision: tadoru_core::Revision::new(1),
        record: [1; 32],
        files: [2; 32],
        head: TimesHead::Files,
    };
    let (held, holds) = std::sync::mpsc::channel();
    let (go, goes) = std::sync::mpsc::channel::<()>();
    let writing = std::thread::spawn(move || {
        at_the_next(WritePoint::TimesBeforeCommit, move || {
            held.send(()).unwrap();
            goes.recv_timeout(BOUND)
                .expect("the test lets the write go");
        });
        times
            .write("example-test", TimesWrite::Whole { rows: &rows }, &point)
            .map(|()| times)
    });
    holds
        .recv_timeout(BOUND)
        .expect("the write of the times reaches its commit");
    let probe = rusqlite::Connection::open(roots.state.path.join(state::publish::FILE)).unwrap();
    // The open sets a wait of 5 seconds, which would let the probe wait out the write.
    probe.busy_timeout(Duration::ZERO).unwrap();
    assert!(
        probe.execute_batch("BEGIN IMMEDIATE").is_err(),
        "the write of the times holds the lock of the file"
    );
    drop(probe);

    let (tries, tried) = std::sync::mpsc::channel();
    let command = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            at_the_next(WritePoint::CommandBusy, move || {
                tries.send(()).unwrap();
            });
            let add = AccountCommand::Add {
                name: "carol".to_string(),
                role: "viewer".to_string(),
                password_file: None,
                display: None,
            };
            with_store(add, &roots, 300)
        })
    };
    tried
        .recv_timeout(BOUND)
        .expect("the begin of the command finds the lock of the file held");
    // The command waits from its first busy answer. A wait shorter than this look ends first.
    std::thread::sleep(Duration::from_millis(500));
    let waited = !command.is_finished();
    go.send(()).unwrap();
    let times = writing.join().unwrap().unwrap();
    let added = command.join().unwrap();
    assert!(waited, "the command did not wait for the write: {added:?}");
    added.unwrap();
    drop(times);
    let read = state::state_file::open_at_start(&roots.state.path, &mut |_| {})
        .unwrap()
        .record_times()
        .unwrap()
        .zones;
    assert_eq!(read["example-test"].rows.len(), 100_000);
    let store = AuthStore::open(&roots.state.path).unwrap();
    assert!(store.account_named("carol").unwrap().is_some());
}

/// An account command while this process holds the gate and the lock of the accounts, as a
/// restore does, refuses at once, well before the 2 seconds that a test build waits for a holder
/// in another process, and changes nothing. Break: try the gate again whoever holds it, and the
/// refusal comes after 2 seconds.
#[test]
fn an_account_command_beside_a_holder_in_this_process_refuses_at_once() {
    let (_dir, roots, _passphrase) = two_accounts();
    let held = state::auth_lock::AuthLock::take_waiting(&roots.state.path, || {}).unwrap();
    let began = std::time::Instant::now();
    let refused = with_store(promote_bob(), &roots, 200).expect_err("the gate is held");
    let took = began.elapsed();
    assert!(
        took < std::time::Duration::from_millis(500),
        "the refusal took {took:?}"
    );
    assert!(
        refused.contains(
            "a restore, a rewrite or a start of the server that opens the state file holds"
        ) && refused.contains("neither read nor changed an account"),
        "{refused}"
    );
    drop(held);
    assert_eq!(role_of_bob(&roots), tadoru_core::Role::Operator);
    with_store(promote_bob(), &roots, 300).unwrap();
    assert_eq!(role_of_bob(&roots), tadoru_core::Role::Admin);
}

/// An account command during a salvage refuses at once, as beside a restore, and changes nothing:
/// the salvage holds the locks of the accounts while it copies them, here while it waits for a
/// backup. After the salvage, the same command takes. Break: let the salvage take no lock of the
/// accounts, and the command changes bob in the old file.
#[test]
fn an_account_command_during_a_salvage_refuses_at_once() {
    let (_dir, roots, _passphrase) = two_accounts();
    damage_times(&roots);
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    let mut backup = state::prune_lock::PruneLock::share(&roots.state.path).unwrap();
    assert!(backup.is_some());
    let mut answers = Vec::new();
    let mut waiting = |what: state::state_file::Waiting| {
        if let state::state_file::Waiting::Backup { .. } = what
            && backup.is_some()
        {
            answers.push(with_store(promote_bob(), &roots, 200));
            backup = None;
        }
    };
    let opened = state::state_file::open_at_start(&roots.state.path, &mut waiting).unwrap();
    drop(opened);
    assert_eq!(answers.len(), 1, "the salvage did not wait for the backup");
    let refused = answers.pop().unwrap().expect_err("beside the salvage");
    assert!(
        refused.contains(
            "a restore, a rewrite or a start of the server that opens the state file holds"
        ) && refused.contains("neither read nor changed an account"),
        "{refused}"
    );
    assert!(roots.state.path.join("state.sqlite.damaged").exists());
    assert_eq!(role_of_bob(&roots), tadoru_core::Role::Operator);
    with_store(promote_bob(), &roots, 300).unwrap();
    assert_eq!(role_of_bob(&roots), tadoru_core::Role::Admin);
}

/// An account command after a crash at each act of the publication of a salvage, before any start:
/// where a marker stands, under its name or its staging name, it refuses and changes no file, and a
/// start then finishes the publication and the command takes. Where no marker stands, after the
/// sync of the new file alone, or after the delete of the marker, the command takes, and its
/// change survives the next start. An act that the publication skips, the move of a side file that
/// does not stand, stops nothing. Breaks: let the open of the part pass a marker under its staging
/// name; refuse a staged new file that no marker names.
// The stops of a publication exist only with debug assertions, so a release build of the tests
// leaves this out.
#[cfg(debug_assertions)]
#[test]
fn an_account_command_after_a_crash_in_a_publication_refuses_where_a_marker_stands() {
    let mut refused_at = Vec::new();
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        let (_dir, roots, _passphrase) = two_accounts();
        damage_times(&roots);
        state::publish::stop_after_act(act);
        if state::testing::state_file(&roots.state.path).is_ok() {
            continue;
        }
        let marker = [state::publish::MARKER, "state.sqlite.aside.new"]
            .iter()
            .any(|name| roots.state.path.join(name).exists());
        let before = tree_of(&roots.state.path);
        let answer = with_store(promote_bob(), &roots, 200);
        match marker {
            true => {
                let refused = answer.expect_err("a marker stands");
                assert!(
                    refused.contains("a new state file is being put in place"),
                    "{act}: {refused}"
                );
                assert_eq!(tree_of(&roots.state.path), before, "{act}");
                refused_at.push(act);
                state::testing::state_file(&roots.state.path).unwrap();
                with_store(promote_bob(), &roots, 300).unwrap();
            }
            false => {
                answer.unwrap_or_else(|error| panic!("{act}: {error}"));
                state::testing::state_file(&roots.state.path).unwrap();
            }
        }
        assert_eq!(role_of_bob(&roots), tadoru_core::Role::Admin, "{act}");
    }
    // The marker stands from its write to its delete: acts 1 to 11, but the moves of side files
    // that do not stand.
    assert!(
        refused_at.contains(&1) && refused_at.contains(&11),
        "{refused_at:?}"
    );
    assert!(!refused_at.contains(&0), "{refused_at:?}");
}

fn turn_off(name: &str) -> AccountCommand {
    AccountCommand::Disable {
        name: name.to_string(),
    }
}

fn turn_on(name: &str) -> AccountCommand {
    AccountCommand::Enable {
        name: name.to_string(),
    }
}

/// The actor, the action and the detail of each row about bob after his first one, oldest first.
fn switches_of_bob(store: &AuthStore) -> Vec<(String, state::AccountAction, Option<String>)> {
    let bob = store.account_named("bob").unwrap().unwrap();
    let mut rows = store.account_changes(100).unwrap();
    rows.retain(|row| row.account == bob.id);
    rows.reverse();
    rows.into_iter()
        .filter(|row| {
            matches!(
                row.action,
                Some(state::AccountAction::Disable | state::AccountAction::Enable)
            )
        })
        .map(|row| (row.actor, row.action.unwrap(), row.detail))
        .collect()
}

/// `disable` and `enable` beside a store that a server holds open: its next read of the session and of the
/// token is refused, and only the token comes back. A second run of each changes nothing and is no error.
/// Break: have a command take a lock that the server holds, or write the switch a second time.
#[test]
fn an_account_goes_off_and_on_beside_a_server() {
    let (_dir, roots, _) = two_accounts();
    let server = AuthStore::open(&roots.state.path).unwrap();
    let bob = server.account_named("bob").unwrap().unwrap();
    token_of(&server, "bob-1", &bob);
    let session = state::Session {
        id: String::from("s-1"),
        verifier: String::from("hashed"),
        account: bob.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(9_000),
    };
    let started = server.start_session(&session, &bob.mark, None).unwrap();
    assert!(started.is_done(), "{started:?}");

    for at in [200, 201] {
        with_store(turn_off("bob"), &roots, at).unwrap();
        assert!(server.session_in_use("s-1").unwrap().is_none());
        assert!(
            server
                .token_in_use("bob-1", tadoru_core::UnixSeconds::new(200), |_| true)
                .unwrap()
                .is_none()
        );
        let bob = server.account_named("bob").unwrap().unwrap();
        assert_eq!(bob.disabled_at, Some(UnixSeconds::new(200)));
    }
    for at in [300, 301] {
        with_store(turn_on("bob"), &roots, at).unwrap();
        assert!(server.session_in_use("s-1").unwrap().is_none());
        assert!(
            server
                .token_in_use("bob-1", tadoru_core::UnixSeconds::new(200), |_| true)
                .unwrap()
                .is_some()
        );
    }
    let cli = || AccountChange::CLI.to_string();
    assert_eq!(
        switches_of_bob(&server),
        [
            (cli(), state::AccountAction::Disable, None),
            (
                cli(),
                state::AccountAction::Enable,
                Some(String::from("1 API token works again"))
            )
        ]
    );
}

/// The last administrator stays on from the host too, and a name with no account is refused. Break: turn the
/// account off by a write of the command.
#[test]
fn the_host_does_not_turn_the_last_administrator_off() {
    let (_dir, roots, _) = two_accounts();
    let refused = with_store(turn_off("alice"), &roots, 200).unwrap_err();
    assert_eq!(refused, last_administrator("alice"));
    let store = AuthStore::open(&roots.state.path).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    assert_eq!(alice.disabled_at, None);
    for command in [turn_off("carol"), turn_on("carol")] {
        let refused = with_store(command, &roots, 200).unwrap_err();
        assert_eq!(refused, "carol has no account");
    }

    // With a second administrator she can go off, and that one is then the last.
    with_store(promote_bob(), &roots, 300).unwrap();
    with_store(turn_off("alice"), &roots, 300).unwrap();
    let refused = with_store(turn_off("bob"), &roots, 300).unwrap_err();
    assert_eq!(refused, last_administrator("bob"));
}

/// An admin that is on again can administer, so the setup token that a start left goes. An account that
/// already was on changes nothing, the token too. Break: leave the token, or take it away each time.
#[test]
fn an_admin_that_is_on_again_ends_the_setup_token() {
    let (_dir, roots, _) = two_accounts();
    with_store(promote_bob(), &roots, 200).unwrap();
    with_store(turn_off("bob"), &roots, 200).unwrap();
    let token = api::setup::path(&roots.state.path);
    std::fs::write(&token, "a token that a start left").unwrap();
    with_store(turn_on("alice"), &roots, 300).unwrap();
    assert!(token.exists(), "alice was on");
    with_store(turn_on("bob"), &roots, 300).unwrap();
    assert!(!token.exists());
}

/// The command counts no login from outside, so it does not know whether an administrator of a login provider can log
/// in, and the token stays for the server to settle. Break: take the token away where the answer is "not known".
#[cfg(debug_assertions)]
#[test]
fn a_command_leaves_the_token_where_only_a_provider_has_an_administrator() {
    let (_dir, roots, _) = two_accounts();
    let store = AuthStore::open(&roots.state.path).unwrap();
    let alice = store.account_named("alice").unwrap().unwrap();
    let issuer = "https://login.home.example";
    let at = Some(UnixSeconds::new(200));
    state::auth::testing::put_outside_identity(&store, "link", &alice.id, issuer, at).unwrap();
    rusqlite::Connection::open(roots.state.path.join(state::publish::FILE))
        .unwrap()
        .execute_batch("UPDATE accounts SET verifier = NULL")
        .unwrap();
    let answer = store.administrator_login(UnixSeconds::new(300)).unwrap();
    assert_eq!(answer, state::AdministratorLogin::NotKnown);
    let token = api::setup::path(&roots.state.path);
    std::fs::write(&token, "a token that a start left").unwrap();
    with_store(turn_off("bob"), &roots, 300).unwrap();
    with_store(turn_on("bob"), &roots, 300).unwrap();
    assert!(token.exists());
}

/// Each line of the two commands, whole: it holds the name of the account and a count, and nothing that
/// proves the account. Break: leave a count out, or say of an account that did not move that it moved.
#[test]
fn the_line_of_a_switch_says_what_moved() {
    let (_dir, roots, _) = two_accounts();
    let store = AuthStore::open(&roots.state.path).unwrap();
    let on = store.account_named("bob").unwrap().unwrap();
    let off = state::Account {
        disabled_at: Some(UnixSeconds::new(200)),
        ..on.clone()
    };
    let empty = state::Account {
        verifier: None,
        ..on.clone()
    };
    let rest = "and the API tokens of the account rest until `tadoru accounts enable bob`";
    let went = |sessions| Some(state::Switched::Off { sessions });
    let came = |tokens| Some(state::Switched::On { tokens, resting: 0 });
    let waits = |tokens| {
        Some(state::Switched::On {
            tokens,
            resting: tokens,
        })
    };
    for (asked, account, switched, line) in [
        (
            "bob",
            &off,
            None,
            String::from("bob is off already, so nothing changed"),
        ),
        (
            "bob",
            &on,
            None,
            String::from("bob is on already, so nothing changed"),
        ),
        (
            "bob",
            &off,
            went(0),
            format!("bob is off now. No session was open, {rest}"),
        ),
        (
            "bob",
            &off,
            went(1),
            format!("bob is off now. 1 session ended, {rest}"),
        ),
        (
            "bob",
            &off,
            went(2),
            format!("bob is off now. 2 sessions ended, {rest}"),
        ),
        (
            "bob",
            &on,
            came(0),
            String::from("bob is on again. It has no API token that works"),
        ),
        (
            "bob",
            &on,
            came(1),
            String::from("bob is on again. 1 API token works again"),
        ),
        (
            "bob",
            &empty,
            came(2),
            String::from(
                "bob is on again. 2 API tokens work again. It has no password yet, so nobody can \
                 log in to it",
            ),
        ),
        (
            "bob",
            &on,
            waits(1),
            String::from("bob is on again. 1 API token works while a login at the provider counts"),
        ),
        (
            "bob",
            &on,
            waits(2),
            String::from("bob is on again. 2 API tokens work while a login at the provider counts"),
        ),
        (
            "rob",
            &on,
            came(1),
            String::from(
                "the account that was called rob is called bob now, and it is on again. 1 API \
                 token works again",
            ),
        ),
    ] {
        assert_eq!(turned(asked, account, switched), line);
    }
}

#[cfg(debug_assertions)]
fn factor_off_of(name: &str) -> AccountCommand {
    AccountCommand::TotpOff {
        name: Some(name.to_string()),
        all: false,
    }
}

#[cfg(debug_assertions)]
fn every_factor() -> AccountCommand {
    AccountCommand::TotpOff {
        name: None,
        all: true,
    }
}

/// The file of the key that seals the second factors, with 32 octets that open none of them.
#[cfg(debug_assertions)]
fn sealed_key(roots: &Roots) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let secrets = roots.state.path.join("secrets");
    let directory = secrets.join("accounts");
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("seal.key");
    std::fs::write(&file, [3; 32]).unwrap();
    for (path, mode) in [(&secrets, 0o700), (&directory, 0o700), (&file, 0o600)] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    file
}

/// Alice and bob with a second factor each, the key file, and the lock file that a start makes.
#[cfg(debug_assertions)]
fn two_factors() -> (tempfile::TempDir, Roots, std::path::PathBuf) {
    let (dir, roots, _) = two_accounts();
    let store = AuthStore::open(&roots.state.path).unwrap();
    for name in ["alice", "bob"] {
        let account = store.account_named(name).unwrap().unwrap();
        state::auth::testing::put_closed_factor(&store, &account.id, Some(UnixSeconds::new(100)))
            .unwrap();
    }
    drop(state::owner::testing::take(&roots.state.path).unwrap());
    let key = sealed_key(&roots);
    (dir, roots, key)
}

#[cfg(debug_assertions)]
fn holders_in(roots: &Roots) -> usize {
    AuthStore::open(&roots.state.path)
        .unwrap()
        .factor_holders()
        .unwrap()
}

/// `totp-off NAME` works beside a server that holds the state root and the store: the factor of that account goes
/// and its session ends, and the other account and the key file stay. The last administrator is no exception. A
/// second run is no error. Break: take the lock of the state root, or remove the key.
#[cfg(debug_assertions)]
#[test]
fn the_factor_of_one_account_goes_beside_a_server() {
    let (_dir, roots, key) = two_factors();
    let _server = state::owner::testing::take(&roots.state.path).unwrap();
    let server = AuthStore::open(&roots.state.path).unwrap();
    let alice = server.account_named("alice").unwrap().unwrap();
    let session = state::Session {
        id: String::from("s-1"),
        verifier: String::from("hashed"),
        account: alice.id.clone(),
        csrf: String::from("forgery-token"),
        created_at: UnixSeconds::new(100),
        expires_at: UnixSeconds::new(9_000),
    };
    // A password alone starts no session where the factor is on, so the factor of this one waits a moment.
    state::auth::testing::put_closed_factor(&server, &alice.id, None).unwrap();
    let started = server.start_session(&session, &alice.mark, None).unwrap();
    assert!(started.is_done(), "{started:?}");
    state::auth::testing::put_closed_factor(&server, &alice.id, Some(UnixSeconds::new(100)))
        .unwrap();

    for _ in 0..2 {
        with_store(factor_off_of("alice"), &roots, 200).unwrap();
        assert!(!server.factor_is_on(&alice.id).unwrap());
        assert!(server.session_in_use("s-1").unwrap().is_none());
        assert_eq!(server.factor_holders().unwrap(), 1, "bob keeps his");
        assert!(key.exists());
    }
    let mut rows = server.account_changes(100).unwrap();
    rows.retain(|row| row.action == Some(state::AccountAction::FactorOff));
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].name.as_str(), rows[0].actor.as_str()),
        ("alice", AccountChange::CLI)
    );
    let refused = with_store(factor_off_of("carol"), &roots, 200).unwrap_err();
    assert_eq!(refused, "carol has no account");
}

/// `--all` beside a server is refused and changes nothing. With the server stopped, the factors go and then the
/// key, and a second run is no error. Break: leave out the lock of the state root.
#[cfg(debug_assertions)]
#[test]
fn every_factor_goes_with_the_server_stopped_alone() {
    let (_dir, roots, key) = two_factors();
    let server = state::owner::testing::take(&roots.state.path).unwrap();
    let refused = with_store(every_factor(), &roots, 200).unwrap_err();
    assert!(refused.contains(FACTORS_WAY_OUT), "{refused}");
    assert_eq!((holders_in(&roots), key.exists()), (2, true));
    drop(server);

    for _ in 0..2 {
        with_store(every_factor(), &roots, 200).unwrap();
        assert_eq!((holders_in(&roots), key.exists()), (0, false));
    }
}

/// A stop between the rows and the key leaves no row and the key, and a second run takes the key though no row is
/// left. Breaks: the key before the rows, or the key kept where no row was.
#[cfg(debug_assertions)]
#[test]
fn a_stop_between_the_rows_and_the_key_ends_at_the_next_run() {
    let (_dir, roots, key) = two_factors();
    let stopped = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            hold_with(|| panic!("the stop of the test"));
            with_store(every_factor(), &roots, 200)
        })
    };
    stopped.join().unwrap_err();
    assert_eq!((holders_in(&roots), key.exists()), (0, true));
    with_store(every_factor(), &roots, 300).unwrap();
    assert!(!key.exists());
}

/// A factor that is there after the removal of all keeps the key, and the words say so. Break: remove the key with
/// no second look.
#[cfg(debug_assertions)]
#[test]
fn a_factor_that_is_left_keeps_the_key() {
    let (_dir, roots, key) = two_factors();
    let again = roots.clone();
    hold_with(move || {
        let store = AuthStore::open(&again.state.path).unwrap();
        let bob = store.account_named("bob").unwrap().unwrap();
        state::auth::testing::put_closed_factor(&store, &bob.id, None).unwrap();
    });
    let refused = with_store(every_factor(), &roots, 200).unwrap_err();
    HELD.with(|hook| *hook.borrow_mut() = None);
    assert_eq!(
        refused,
        "1 account has a second factor or a recovery code, so the key that seals them stays. Run this again"
    );
    assert!(key.exists());
}

/// A key file that cannot go fails the command after the factors went, and the words say what is done. Break: end
/// with success.
#[cfg(debug_assertions)]
#[test]
fn a_key_that_stays_is_said() {
    let (_dir, roots, key) = two_factors();
    std::fs::remove_file(&key).unwrap();
    std::fs::create_dir(&key).unwrap();
    let refused = with_store(every_factor(), &roots, 200).unwrap_err();
    assert!(
        refused.starts_with("no account has a second factor now, but the key"),
        "{refused}"
    );
    assert_eq!((holders_in(&roots), key.exists()), (0, true));
}

/// How long a test waits for a step that must come.
#[cfg(debug_assertions)]
const SOON: std::time::Duration = std::time::Duration::from_secs(60);

#[cfg(debug_assertions)]
fn hold_with(hook: impl FnMut() + 'static) {
    HELD.with(|held| *held.borrow_mut() = Some(Box::new(hook)));
}

/// A share of the lock that a backup holds while it copies.
#[cfg(debug_assertions)]
fn a_backup(roots: &Roots) -> state::prune_lock::PruneLock {
    state::prune_lock::PruneLock::make(&roots.state.path).unwrap();
    state::prune_lock::PruneLock::share(&roots.state.path)
        .unwrap()
        .expect("the lock of a backup")
}

/// `--all` waits for a backup that copies the state root, and changes nothing until that ends. The command itself
/// says when it waits. Break: leave out the lock that a backup holds.
#[cfg(debug_assertions)]
#[test]
fn every_factor_waits_for_a_backup() {
    let (_dir, roots, key) = two_factors();
    let backup = a_backup(&roots);
    let (waits, waiting) = std::sync::mpsc::channel();
    let (ends, ended) = std::sync::mpsc::channel();
    let command = {
        let roots = roots.clone();
        std::thread::spawn(move || {
            // The first word comes from the wait. A command that does not wait sends its first one after the rows went.
            hold_with(move || {
                let _ = waits.send(());
            });
            ends.send(with_store(every_factor(), &roots, 200)).unwrap();
        })
    };
    waiting
        .recv_timeout(SOON)
        .expect("the command never waited");
    assert_eq!((holders_in(&roots), key.exists()), (2, true));
    assert!(ended.try_recv().is_err(), "it ended beside the backup");
    drop(backup);
    ended
        .recv_timeout(SOON)
        .expect("the command never ended")
        .unwrap();
    command.join().unwrap();
    assert_eq!((holders_in(&roots), key.exists()), (0, false));
}

/// Where a directory above the key does not stand as the server makes it, `--all` refuses before it waits for a
/// backup and before a row goes. Breaks: ask for the directories after the rows alone, or after the wait alone.
#[cfg(debug_assertions)]
#[test]
fn a_key_that_could_not_go_keeps_every_factor() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_dir, roots, key) = two_factors();
    let _backup = a_backup(&roots);
    hold_with(|| panic!("the command came to its wait"));
    let accounts = key.parent().unwrap();
    for directory in [accounts, accounts.parent().unwrap()] {
        let mode = |mode| {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o755);
        let refused = with_store(every_factor(), &roots, 200).unwrap_err();
        mode(0o700);
        assert!(
            refused.contains("is not 0700. Nothing changed. Correct that, then run this again"),
            "{refused}"
        );
        assert_eq!((holders_in(&roots), key.exists()), (2, true));
    }
    HELD.with(|hook| *hook.borrow_mut() = None);
}

/// A state root that moved away while the command waited, with another one at its path, keeps its factors and its
/// key, and so does the other one. Break: do not ask again once the store is open.
#[cfg(debug_assertions)]
#[test]
fn a_state_root_that_moved_loses_nothing() {
    let (dir, roots, key) = two_factors();
    let (_other_dir, other, _) = two_factors();
    let mut backup = Some(a_backup(&roots));
    let (path, away) = (roots.state.path.clone(), dir.path().join("away"));
    let moved = away.clone();
    hold_with(move || {
        if let Some(backup) = backup.take() {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::rename(&other.state.path, &path).unwrap();
            drop(backup);
        }
    });
    let refused = with_store(every_factor(), &roots, 200).unwrap_err();
    HELD.with(|hook| *hook.borrow_mut() = None);
    assert!(
        refused.contains("Nothing changed. Put the state root back at its path"),
        "{refused}"
    );
    assert!(away.exists(), "the root moved");
    assert_eq!((holders_in(&roots), key.exists()), (2, true), "the other");
    let mut first = roots.clone();
    first.state.path = away.clone();
    assert_eq!(holders_in(&first), 2);
    assert!(away.join("secrets/accounts/seal.key").exists());
}

/// While a reader keeps the log of the store from its cut, the factors go and the key stays, also in a run that
/// finds no factor. Once the reader ends, the next run takes the key. Breaks: go on where the cut waits, or ask for
/// the cut only where a row went.
#[cfg(debug_assertions)]
#[test]
fn the_key_stays_until_the_log_is_cut() {
    let (_dir, roots, key) = two_factors();
    let file = roots.state.path.join(state::publish::FILE);
    let reader = rusqlite::Connection::open(&file).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let _: i64 = reader
        .query_row("SELECT count(*) FROM second_factors", [], |row| row.get(0))
        .unwrap();
    for run in 0..2 {
        let refused = with_store(every_factor(), &roots, 200).unwrap_err();
        assert!(
            refused.starts_with("no account has a second factor now, but the write-ahead log of ")
                && refused.contains("so the key that sealed them stays")
                && refused.ends_with("then run this again"),
            "{run}: {refused}"
        );
        assert_eq!((holders_in(&roots), key.exists()), (0, true), "{run}");
    }
    drop(reader);
    with_store(every_factor(), &roots, 300).unwrap();
    assert!(!key.exists());
}

/// What comes next is said by each run that removed something, also by one that found the key alone. Break: say it
/// only where a factor went.
#[test]
fn what_comes_next_is_said_with_the_key_alone_too() {
    for (accounts, key, said) in [
        (2, true, true),
        (2, false, true),
        (0, true, true),
        (0, false, false),
    ] {
        let line = what_comes_next(accounts, key);
        assert_eq!(line.is_some(), said, "{accounts} {key}");
        assert!(
            line.is_none_or(|line| line.contains("set up a second factor again")
                && line.contains("after a restore of one"))
        );
    }
}

/// The words after a fault fit it: another user is told to run the command as the owner, and not to change the
/// directory. Break: give the words of a wrong mode.
#[test]
fn a_wrong_owner_is_told_to_change_the_user() {
    use front::secrets::{Cause, Failed, Step};

    let words = |step, cause| way_on(&Failed { step, cause });
    let judged = |fault| words(Step::OpenDirectory, Cause::Judged(fault));
    let owner = judged(tadoru_core::SecretFault::DirectoryWrongOwner);
    assert!(
        owner.contains("as the user that owns the state root")
            && owner.contains("sudo -u tadoru tadoru accounts totp-off --all"),
        "{owner}"
    );
    assert!(!owner.contains("Correct"), "{owner}");
    let mode = judged(tadoru_core::SecretFault::DirectoryWrongMode);
    assert!(mode.starts_with("Correct that"), "{mode}");
    assert!(words(Step::RootMoved, Cause::System(None)).starts_with("Put the state root back"));
}

/// The command takes a name or `--all`, and not both or none. Break: take none for all.
#[test]
fn totp_off_takes_a_name_or_all() {
    use clap::Parser as _;

    let read = |words: &[&str]| {
        crate::Args::try_parse_from(["tadoru", "accounts", "totp-off"].iter().chain(words)).is_ok()
    };
    assert!(read(&["bob"]) && read(&["--all"]));
    assert!(!read(&[]) && !read(&["bob", "--all"]));
}
