//! The writes of the part `auth` of a server in the write queue of the process, each in a child
//! process of its own, so no other test holds the queue beside it.

use rusqlite::Connection;
use sqlite_base::write::{WRITE_WAIT, WriteQueue};
use tadoru_core::{Role, UnixSeconds};

use super::AuthStore;
use crate::Vouch;
use crate::record_times::tests::{HANG, in_a_child};

/// The variable that runs [`a_write_behind_a_writer_in_the_queue_fails_at_its_deadline`] in its
/// child process.
const QUEUE_CHILD: &str = "TADORU_TEST_AUTH_QUEUE_CHILD";

/// A write of the accounts of a server behind another writer that holds its place in the write
/// queue of the process fails "in the write queue" at its deadline, and writes nothing; once the
/// place is free, the same write passes. Break: write the accounts of a server outside the queue,
/// and the write passes at once.
#[test]
fn a_write_behind_a_writer_in_the_queue_fails_at_its_deadline() {
    if std::env::var_os(QUEUE_CHILD).is_none() {
        in_a_child(
            "auth::queue_tests::a_write_behind_a_writer_in_the_queue_fails_at_its_deadline",
            QUEUE_CHILD,
        );
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let store: AuthStore = crate::state_file::testing::auth_store(root.path()).unwrap();
    let (entered, has_entered) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let mut other = Connection::open_in_memory().unwrap();
        WriteQueue::of_the_process()
            .ask()
            .write(&mut other, |_| {
                entered.send(()).unwrap();
                released.recv_timeout(HANG).unwrap();
                Ok(())
            })
            .unwrap();
    });
    has_entered.recv_timeout(HANG).unwrap();
    let add = || {
        store.create_account(
            "alice",
            Role::Admin,
            None,
            None,
            Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
    };
    let asked = std::time::Instant::now();
    let refused = add().unwrap_err().to_string();
    let waited = asked.elapsed();
    assert!(refused.contains("in the write queue"), "{refused}");
    assert!(
        waited >= WRITE_WAIT - std::time::Duration::from_millis(100),
        "{waited:?}"
    );
    assert_eq!(
        store.account_named("alice").unwrap(),
        None,
        "the write wrote nothing"
    );
    release.send(()).unwrap();
    holder.join().unwrap();
    add().unwrap().unwrap();
    assert!(store.account_named("alice").unwrap().is_some());
}

/// A write of a command of a person that waits out its busy timeout behind another writer of the
/// file says that the file was busy and to run the command again, and writes nothing. The control:
/// once the writer ends, the same write passes. Break: give the raw words of SQLite.
#[test]
fn a_command_write_behind_a_busy_file_says_to_run_it_again() {
    let root = tempfile::tempdir().unwrap();
    crate::state_file::testing::state_file(root.path()).unwrap();
    let store = AuthStore::open_waiting(
        root.path(),
        sqlite_base::part::Busy::Timeout(std::time::Duration::from_millis(50)),
    )
    .unwrap();
    let held = crate::state_file::testing::hold_writes(root.path()).unwrap();
    let add = || {
        store.create_account(
            "alice",
            Role::Admin,
            None,
            None,
            Vouch::Host,
            &tadoru_core::Acting::cli("test", "test"),
            UnixSeconds::new(100),
        )
    };
    let refused = add().unwrap_err().to_string();
    assert!(
        refused.contains("another writer held the state file")
            && refused.contains("Run the command again"),
        "{refused}"
    );
    drop(held);
    assert_eq!(store.account_named("alice").unwrap(), None);
    add().unwrap().unwrap();
}

/// The store of a command of a person waits 30 seconds for the lock of the file, on each write,
/// and the store of a server waits in the write queue. Break: give a command another wait.
#[test]
fn a_command_waits_thirty_seconds_for_the_lock_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    crate::state_file::testing::state_file(dir.path()).unwrap();
    let command = AuthStore::open(dir.path()).unwrap();
    assert!(
        matches!(command.busy, sqlite_base::part::Busy::Timeout(wait)
            if wait == std::time::Duration::from_secs(30)),
        "{:?}",
        command.busy
    );
    let server = crate::state_file::testing::auth_store(dir.path()).unwrap();
    assert!(
        matches!(server.busy, sqlite_base::part::Busy::Handled),
        "{:?}",
        server.busy
    );
}
