#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::Connection;
use sqlite_base::part::{self, Busy, FILE, MARKER, MARKER_NEW, Part};

use super::hooks::{self, FAILED, STOPPED};
use super::{
    AtStart, Event, Finished, Kind, NEW_FILE, PublishError, Published, Restored, at_start, finish,
    pending, publish,
};
use crate::auth_lock::AuthLock;

mod cuts;
mod markers;
mod modes;
mod recovery;
mod restore;

/// Every act of a publication over an old file with a `-wal`, a `-shm` and a `-journal`, in order.
const ACTS: [Event; 14] = [
    Event::SyncedNew,
    Event::WroteMarker,
    Event::SyncedMarker,
    Event::PlacedMarker,
    Event::SyncedPlaced,
    Event::MovedWal,
    Event::MovedShm,
    Event::MovedJournal,
    Event::MovedFile,
    Event::SyncedMoves,
    Event::Renamed,
    Event::SyncedRename,
    Event::DeletedMarker,
    Event::SyncedDelete,
];

/// The syncs of a publication.
const SYNCS: [Event; 6] = [
    Event::SyncedNew,
    Event::SyncedMarker,
    Event::SyncedPlaced,
    Event::SyncedMoves,
    Event::SyncedRename,
    Event::SyncedDelete,
];

/// The hold of the accounts that a publisher passes, taken in `root`.
fn lock(root: &Path) -> AuthLock {
    AuthLock::take_waiting(root, || {}).unwrap()
}

/// A state file at `root/name`, made as a start makes one, with one account, `zone`.
fn state_file(root: &Path, name: &str, zone: &str) {
    let path = root.join(name);
    let connection = part::make(&path).unwrap();
    part::migrate_part(&connection, &path, Part::Auth, crate::auth::MIGRATIONS).unwrap();
    connection
        .execute(
            "INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             VALUES (?1, ?1, 'viewer', NULL, NULL, 1, 1)",
            [zone],
        )
        .unwrap();
}

/// An old state file at the name, with a `-wal` and a `-shm` of its own, and the new file of a
/// salvage beside it.
fn salvage_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    state_file(root.path(), FILE, "old");
    std::fs::write(
        root.path().join("state.sqlite-wal"),
        b"the log of the old file",
    )
    .unwrap();
    std::fs::write(
        root.path().join("state.sqlite-shm"),
        b"the index of the old file",
    )
    .unwrap();
    // A journal whose first octet is 0 is no hot journal, so a reader of the old file in a test
    // does not roll it back, and it still moves with its file.
    std::fs::write(
        root.path().join("state.sqlite-journal"),
        b"\0the journal of the old file",
    )
    .unwrap();
    state_file(root.path(), NEW_FILE, "new");
    root
}

/// The old file of [`salvage_root`] and its side files under the name.
const OLD: [&str; 4] = [
    FILE,
    "state.sqlite-journal",
    "state.sqlite-shm",
    "state.sqlite-wal",
];

/// The same under the name aside of a salvage.
const MOVED: [&str; 4] = [
    "state.sqlite.damaged",
    "state.sqlite.damaged-journal",
    "state.sqlite.damaged-shm",
    "state.sqlite.damaged-wal",
];

/// The names in `root`, less the locks of the accounts.
fn names(root: &Path) -> BTreeSet<String> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "auth.gate" && name != "auth.lock")
        .collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The accounts of the state file at `path`, read with no write.
fn zones(path: &Path) -> Vec<String> {
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM accounts ORDER BY name")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// What a salvage over [`salvage_root`] leaves once it is published: the new file alone under the
/// name, and the old file with its side files together under the name aside.
fn salvaged(root: &Path) {
    assert_eq!(names(root), set(&[&MOVED[..], &[FILE]].concat()));
    assert_eq!(zones(&root.join(FILE)), ["new"]);
    assert_eq!(
        std::fs::read(root.join("state.sqlite.damaged-wal")).unwrap(),
        b"the log of the old file"
    );
}

/// What [`salvage_root`] holds where no publication began: the old file with its side files under
/// the name.
fn untouched(root: &Path) {
    assert_eq!(names(root), set(&OLD));
    assert_eq!(
        std::fs::read(root.join("state.sqlite-wal")).unwrap(),
        b"the log of the old file"
    );
}

/// Whether the error is the one of a stop or of a failed sync that a test asked for.
fn asked(error: &PublishError, words: &str) -> bool {
    matches!(error, PublishError::Disk { error, .. } if error.to_string() == words)
}

/// The next ordinary open of a part takes the published file out of rollback-journal mode: the
/// header of the file reads write-ahead logging after it.
fn next_open_sets_the_log(root: &Path) {
    let header = std::fs::read(root.join(FILE)).unwrap();
    assert_eq!(
        &header[18..20],
        [1, 1],
        "the published file is in rollback-journal mode"
    );
    drop(part::open_part(root, Part::Auth, crate::auth::MIGRATIONS, Busy::Handled).unwrap());
    let header = std::fs::read(root.join(FILE)).unwrap();
    assert_eq!(&header[18..20], [2, 2], "the open sets write-ahead logging");
}

/// A fresh publication runs the acts of the steps in their order, ends with no marker and the new
/// file in place, and the next ordinary open sets write-ahead logging, which the marker would
/// refuse. Break: leave the marker, and the open refuses.
#[test]
fn a_fresh_publication_ends_with_no_marker_and_the_file_in_place() {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(None, None);
    let published = publish(root.path(), Kind::Salvage, &held).unwrap();
    assert_eq!(hooks::acts(), ACTS);
    assert_eq!(
        published,
        Published {
            aside: root.path().join("state.sqlite.damaged"),
            moved: ["-wal", "-shm", "-journal", ""]
                .iter()
                .map(|side| root.path().join(format!("state.sqlite.damaged{side}")))
                .collect(),
        }
    );
    salvaged(root.path());
    next_open_sets_the_log(root.path());
}

/// A publication over a file with a hot `-journal`, as a crash in the middle of a write leaves it,
/// moves the journal aside with its file, so the journal never rolls back into the new file: the
/// next ordinary open reads the rows of the new file whole. Break: move `state.sqlite` alone, and
/// the open rolls the old journal back into the new file.
#[test]
fn a_publication_over_a_hot_journal_leaves_no_journal_under_the_name() {
    let made = tempfile::tempdir().unwrap();
    state_file(made.path(), FILE, "old");
    let live = Connection::open(made.path().join(FILE)).unwrap();
    live.execute_batch(
        "PRAGMA cache_size = 1;
         BEGIN;
         WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 3000)
         INSERT INTO accounts
                 (id, name, role, display, verifier, created_at, updated_at)
             SELECT hex(randomblob(16)), hex(randomblob(16)), 'viewer', NULL,
                                     NULL, 1, 1 FROM n;",
    )
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    for name in [FILE, "state.sqlite-journal"] {
        std::fs::copy(made.path().join(name), root.path().join(name)).unwrap();
    }
    drop(live);
    state_file(root.path(), NEW_FILE, "new");
    let held = lock(root.path());

    publish(root.path(), Kind::Salvage, &held).unwrap();
    assert_eq!(
        names(root.path()),
        set(&[FILE, "state.sqlite.damaged", "state.sqlite.damaged-journal"])
    );
    let opened = Connection::open(root.path().join(FILE)).unwrap();
    let checked: String = opened
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(checked, "ok");
    let accounts: i64 = opened
        .query_row("SELECT count(*) FROM accounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(accounts, 1);
    assert_eq!(zones(&root.path().join(FILE)), ["new"]);
}

/// Each side file alone, with no file, as a loss leaves it, moves aside before the new file of a
/// start takes the name. Break: pass over the side files where no file stands.
#[test]
fn a_publication_over_each_side_file_alone_moves_it_aside() {
    for side in ["-wal", "-shm", "-journal"] {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(format!("{FILE}{side}")),
            b"a side file of a lost file",
        )
        .unwrap();
        state_file(root.path(), NEW_FILE, "new");
        let held = lock(root.path());
        publish(root.path(), Kind::Made, &held).unwrap();
        let aside = format!("state.sqlite.damaged{side}");
        assert_eq!(names(root.path()), set(&[FILE, &aside]), "{side}");
        assert_eq!(zones(&root.path().join(FILE)), ["new"]);
    }
}

/// Run a publication over [`salvage_root`] whose sync `failed` fails, and hold what the table of
/// the failed syncs says stands then: the error at once, no act after the failed sync, and the
/// names that the steps before it left.
fn fail_at(failed: Event) -> (tempfile::TempDir, AuthLock) {
    let root = salvage_root();
    let held = lock(root.path());
    hooks::set(Some(failed), None);
    let error = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(asked(&error, FAILED), "{failed:?}: {error}");
    let at = ACTS.iter().position(|act| *act == failed).unwrap();
    assert_eq!(
        hooks::acts(),
        ACTS[..=at],
        "{failed:?}: no act after the failed sync"
    );
    let (moved, old) = (MOVED, OLD);
    let left = names(root.path());
    match failed {
        Event::SyncedNew => assert_eq!(left, set(&[&old[..], &[NEW_FILE]].concat())),
        Event::SyncedMarker => {
            assert_eq!(left, set(&[&old[..], &[NEW_FILE, MARKER_NEW]].concat()));
        }
        Event::SyncedPlaced => assert_eq!(left, set(&[&old[..], &[NEW_FILE, MARKER]].concat())),
        Event::SyncedMoves => assert_eq!(left, set(&[&moved[..], &[NEW_FILE, MARKER]].concat())),
        Event::SyncedRename => assert_eq!(left, set(&[&moved[..], &[FILE, MARKER]].concat())),
        _ => salvaged(root.path()),
    }
    (root, held)
}

/// A failed sync stops the publication at once, with no act after it, and leaves what the table
/// of the failed syncs says: no marker after step 1, its staging name after the sync of the marker,
/// the marker from the sync of its rename to step 5, and the published file after step 6. Break:
/// go on after a failed sync, and an act follows it.
#[test]
fn a_failed_sync_stops_the_publication_at_once() {
    for failed in SYNCS {
        fail_at(failed);
    }
}

/// A connection that this process holds to the old file refuses a publication before it writes
/// its marker, which would leave the connection writing to a file aside or beside the new file.
/// Break: leave out the look at the open files of the process, and the file moves under it.
#[test]
fn an_open_connection_refuses_a_publication_before_its_marker() {
    let root = salvage_root();
    let held = lock(root.path());
    let live = open_old(root.path());
    let before = names(root.path());
    let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::StillOpen { path }
            if path.starts_with(root.path()) && path.to_str().unwrap().contains("state.sqlite")),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);
    drop(live);
    publish(root.path(), Kind::Salvage, &held).unwrap();
    salvaged(root.path());
}

/// A connection of this process to the new file of a salvage, which reads it.
fn open_new(root: &Path) -> Connection {
    let live = Connection::open_with_flags(
        root.join(NEW_FILE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let parts: i64 = live
        .query_row("SELECT count(*) FROM schema_parts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(parts, 1);
    live
}

/// A connection of this process to the old file at the name, which reads it.
fn open_old(root: &Path) -> Connection {
    let live =
        Connection::open_with_flags(root.join(FILE), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let parts: i64 = live
        .query_row("SELECT count(*) FROM schema_parts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(parts, 1);
    live
}

/// A connection that this process holds to the new file refuses a publication before it writes its
/// marker: the connection would write into the file once it holds the name. Break: look at the old
/// file alone.
#[test]
fn an_open_connection_to_the_new_file_refuses_a_publication() {
    let root = salvage_root();
    let held = lock(root.path());
    let live = open_new(root.path());
    let before = names(root.path());
    let refused = publish(root.path(), Kind::Salvage, &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::StillOpen { path } if path == &root.path().join(NEW_FILE)),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);
    drop(live);
}

/// A publication of a first start or a loss refuses where a state file stands under the name, and
/// changes nothing: such a file takes the name only where none stands. Break: let it move the file
/// aside, as a salvage does.
#[test]
fn a_made_publication_refuses_where_a_file_stands() {
    let root = salvage_root();
    let held = lock(root.path());
    let before = names(root.path());
    hooks::set(None, None);
    let refused = publish(root.path(), Kind::Made, &held).unwrap_err();
    assert!(
        matches!(&refused, PublishError::FileStands { path } if path == &root.path().join(FILE)),
        "{refused}"
    );
    assert_eq!(names(root.path()), before);
    assert_eq!(hooks::acts(), []);
}
