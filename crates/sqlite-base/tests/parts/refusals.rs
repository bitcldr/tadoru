//! The files that an open of a part refuses, each left byte for byte and mode for mode as it was,
//! and the modes of the state file and its side files after an open that passes.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::Connection;
use sqlite_base::StoreError;
use sqlite_base::part::{self, Busy, Part};

use super::fixtures::{administrator, open, root, snapshot, steps};

/// What an open that refuses must leave: the same files with the same modes and bytes.
fn refuses_and_changes_nothing(dir: &Path, why: &str) -> StoreError {
    let before = snapshot(dir);
    let refused = part::open_part(dir, Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap_err();
    assert_eq!(snapshot(dir), before, "{why}: {refused}");
    refused
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The name of the state file of `dir` with `side` after it.
fn side(dir: &Path, side: &str) -> PathBuf {
    dir.join(format!("{}{side}", part::FILE))
}

/// A copy into a new directory of the state file of `dir` and of each side file in `sides`, taken
/// while `live` holds the file open: the files that a crash of the process of `live` leaves, with
/// no connection open to them. Each copy is readable by all.
fn crash_copy(dir: &Path, _live: &Connection, sides: &[&str]) -> tempfile::TempDir {
    let copy = tempfile::tempdir().unwrap();
    for name in std::iter::once("").chain(sides.iter().copied()) {
        let to = side(copy.path(), name);
        std::fs::copy(side(dir, name), &to).unwrap();
        set_mode(&to, 0o644);
    }
    copy
}

/// A database of another program, in rollback-journal mode, readable by all; one with no database
/// at all; and an empty file. Each is refused, and nothing is made or written.
#[test]
fn a_file_of_another_program_is_refused_and_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA application_id = 7; CREATE TABLE accounts (id TEXT)")
        .unwrap();
    set_mode(&path, 0o644);
    let refused = refuses_and_changes_nothing(dir.path(), "another program");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );

    for bytes in [
        &b"not a database at all, and longer than a header of one. "[..],
        b"",
    ] {
        std::fs::write(&path, bytes.repeat(4)).unwrap();
        let refused = refuses_and_changes_nothing(dir.path(), "no database");
        assert!(
            matches!(refused, StoreError::NotTheStateFile { .. }),
            "{refused}"
        );
    }
}

/// A database of another program that a crash left with whole commits in its `-wal`, and one that
/// a crash left with a hot `-journal`, are refused with no connection of SQLite opened to them.
/// Break: read the header through SQLite alone, and the open of SQLite recovers the log and folds
/// it in at its close, or rolls the journal back, before it refuses.
#[test]
fn a_file_of_another_program_that_a_crash_left_is_refused_and_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    let live = Connection::open(&path).unwrap();
    live.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; PRAGMA application_id = 7;
         CREATE TABLE accounts (id TEXT); PRAGMA wal_checkpoint(TRUNCATE);
         INSERT INTO accounts VALUES ('a'), ('b');",
    )
    .unwrap();
    let logged = crash_copy(dir.path(), &live, &["-wal"]);
    drop(live);
    let refused = refuses_and_changes_nothing(logged.path(), "a log of another program");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    let live = Connection::open(&path).unwrap();
    // A write larger than the cache spills to the file, so the journal is hot while it runs.
    live.execute_batch(
        "PRAGMA application_id = 7; PRAGMA cache_size = 1; CREATE TABLE accounts (id TEXT);
         BEGIN;
         WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 200)
         INSERT INTO accounts SELECT hex(randomblob(500)) FROM n;",
    )
    .unwrap();
    assert!(
        side(dir.path(), "-journal").exists(),
        "a journal while the write runs"
    );
    let journaled = crash_copy(dir.path(), &live, &["-journal"]);
    drop(live);
    let refused = refuses_and_changes_nothing(journaled.path(), "a journal of another program");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
}

/// A state file whose main file holds the id of the state file, and whose `-wal`, left by a crash
/// with no connection open, holds a whole commit of a header with another id, is refused before
/// SQLite opens it: nothing recovers or folds in the log. Break: skip the read of the log, and
/// SQLite recovers it, refuses on its id, and folds it in at its close.
#[test]
fn a_log_that_a_crash_left_with_another_id_is_refused_and_left() {
    let (dir, path) = root();
    drop(open(dir.path(), Part::Auth));
    let live = administrator(&path);
    live.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA application_id = 7")
        .unwrap();
    let copy = crash_copy(dir.path(), &live, &["-wal"]);
    drop(live);

    let refused = refuses_and_changes_nothing(copy.path(), "a log with another id");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
}

/// A file with the id of the state file and no `schema_parts`, in rollback-journal mode and
/// readable by all, is refused before its mode is narrowed and before write-ahead logging is set.
/// Its refusal says that nothing changed. In write-ahead logging, where the open narrows the modes
/// first, its refusal says that. Break: check `schema_parts` only in the migration, and the file is
/// narrowed and left in write-ahead logging.
#[test]
fn a_file_with_no_table_of_the_versions_is_refused_and_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "PRAGMA application_id = {}; CREATE TABLE accounts (id TEXT)",
            part::APPLICATION_ID
        ))
        .unwrap();
    set_mode(&path, 0o644);
    let refused = refuses_and_changes_nothing(dir.path(), "no schema_parts");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    assert!(
        refused.to_string().ends_with("Nothing was changed"),
        "{refused}"
    );

    // In write-ahead logging the open narrows the modes before SQLite opens the file, so the
    // refusal says so, and does not say that nothing changed.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "PRAGMA journal_mode = WAL; PRAGMA application_id = {}; CREATE TABLE accounts (id TEXT)",
            part::APPLICATION_ID
        ))
        .unwrap();
    set_mode(&path, 0o644);
    let refused =
        part::open_part(dir.path(), Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    let words = refused.to_string();
    assert!(
        words.contains("are now 0600") && !words.contains("Nothing was changed"),
        "{words}"
    );
    assert_eq!(mode(&path), 0o600);
}

/// The page size of the fixtures of a journal, the default of SQLite.
const PAGE: usize = 4096;

/// A hot journal written by hand, as a crash in the commit of a write leaves it: a header that
/// counts one record, and the record of `page`, the old page 1, with its checksum. The checksum of
/// a record is the start of the header plus every 200th byte of the page from its end.
/// `size` is the field of the size of a page of its header.
fn hot_journal_of_size(page: &[u8], pages: u32, size: u32) -> Vec<u8> {
    let nonce: u32 = 0x1234_5678;
    let mut journal = Vec::new();
    journal.extend_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
    for word in [1u32, nonce, pages, 512, size] {
        journal.extend_from_slice(&word.to_be_bytes());
    }
    journal.resize(512, 0);
    journal.extend_from_slice(&1u32.to_be_bytes());
    journal.extend_from_slice(page);
    let mut sum = nonce;
    let mut at = PAGE - 200;
    while at > 0 {
        sum = sum.wrapping_add(u32::from(page[at]));
        at = at.saturating_sub(200);
    }
    journal.extend_from_slice(&sum.to_be_bytes());
    journal
}

/// A state root whose main file holds the id of the state file, beside a hot `-journal` whose page
/// 1 holds the id 7 of another program: what a crash leaves in the commit of a write that set the
/// id of the state file. Both readable by all.
fn journaled_root() -> tempfile::TempDir {
    journaled_root_of_size(u32::try_from(PAGE).unwrap())
}

/// [`journaled_root`], with `size` in the field of the size of a page of the header of the
/// journal. The file of the other program holds a table `schema_parts`, so only the check of the
/// id tells it from the state file.
fn journaled_root_of_size(size: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(part::FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "PRAGMA application_id = 7; CREATE TABLE accounts (id TEXT);
             CREATE TABLE schema_parts (part TEXT PRIMARY KEY, version INTEGER)",
        )
        .unwrap();
    let mut file = std::fs::read(&path).unwrap();
    let pages = u32::try_from(file.len() / PAGE).unwrap();
    std::fs::write(
        side(dir.path(), "-journal"),
        hot_journal_of_size(&file[..PAGE], pages, size),
    )
    .unwrap();
    file[68..72].copy_from_slice(&part::APPLICATION_ID.to_be_bytes());
    std::fs::write(&path, &file).unwrap();
    set_mode(&path, 0o644);
    set_mode(&side(dir.path(), "-journal"), 0o644);
    dir
}

/// A main file with the id of the state file beside a hot journal that puts back a page 1 with
/// another id is refused before SQLite opens it, and every byte, mode and name stays. SQLite itself
/// rolls the journal back, which the end of the test shows, so the fixture is a journal that SQLite
/// takes for hot. Break: skip the read of the journal, and SQLite rolls it back and deletes it
/// before its check of the id refuses.
#[test]
fn a_hot_journal_that_puts_back_another_id_is_refused_and_left() {
    let dir = journaled_root();
    let refused = refuses_and_changes_nothing(dir.path(), "a hot journal of another id");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    assert!(
        refused.to_string().ends_with("Nothing was changed"),
        "{refused}"
    );

    let id: i64 = Connection::open(dir.path().join(part::FILE))
        .unwrap()
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .unwrap();
    assert_eq!(id, 7, "SQLite rolls the journal back");
    assert!(!side(dir.path(), "-journal").exists());
}

/// A `-wal` past the limit of the read before SQLite is not read: the open trusts the header of
/// the main file, and the check of the id through SQLite refuses the log of another id after it,
/// with the words of a refusal after the open. Break: read a log of any length, and the refusal
/// comes before SQLite, with the words that nothing changed.
#[test]
fn a_log_past_the_limit_of_the_read_is_left_to_sqlite() {
    let (dir, path) = root();
    drop(open(dir.path(), Part::Auth));
    let live = administrator(&path);
    live.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA application_id = 7")
        .unwrap();
    let copy = crash_copy(dir.path(), &live, &["-wal"]);
    drop(live);
    // Zeros after the last frame end the log for SQLite, and make it longer than the limit.
    std::fs::OpenOptions::new()
        .write(true)
        .open(side(copy.path(), "-wal"))
        .unwrap()
        .set_len((64 << 20) + 1)
        .unwrap();

    let refused =
        part::open_part(copy.path(), Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    assert!(refused.to_string().contains("are now 0600"), "{refused}");
}

/// A missing file, a missing state root, and a state file beside each marker of a publication are
/// refused, and nothing is made. A marker that cannot be looked at refuses with its cause, not as a
/// pending publication. Break: take every answer of the look at a marker for a marker.
#[test]
fn a_missing_file_and_a_pending_publication_are_refused_and_left() {
    let dir = tempfile::tempdir().unwrap();
    let refused = refuses_and_changes_nothing(dir.path(), "no file");
    assert!(
        matches!(refused, StoreError::NoStateFile { .. }),
        "{refused}"
    );

    let gone = dir.path().join("gone");
    let refused =
        part::open_part(&gone, Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::NoStateFile { .. }),
        "{refused}"
    );
    assert!(!gone.exists());

    for marker in [part::MARKER, part::MARKER_NEW] {
        let (dir, _path) = root();
        std::fs::write(dir.path().join(marker), b"").unwrap();
        let refused = refuses_and_changes_nothing(dir.path(), marker);
        assert!(
            matches!(refused, StoreError::PublicationPending { .. }),
            "{refused}"
        );
    }

    // A state root that its owner cannot search: the look at the marker answers a refusal of
    // access. Root reads past the mode, so the case needs another user.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (dir, _path) = root();
    set_mode(dir.path(), 0o000);
    let refused = part::open_part(dir.path(), Part::Auth, &steps(Part::Auth), Busy::Handled);
    set_mode(dir.path(), 0o700);
    let refused = refused.unwrap_err();
    assert!(
        matches!(refused, StoreError::Unopenable { .. }),
        "{refused}"
    );
}

/// A link and a pipe at the name of the file are refused at once, and the pipe does not hold the
/// open while nobody writes it.
#[test]
fn a_link_and_a_pipe_at_the_name_are_refused_at_once() {
    let (dir, path) = root();
    let target = dir.path().join("real.sqlite");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let refused = refuses_and_changes_nothing(dir.path(), "a link");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );

    std::fs::remove_file(&path).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let root = dir.path().to_path_buf();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let answer = part::open_part(&root, Part::Auth, &steps(Part::Auth), Busy::Handled);
        let _ = sender.send(answer.map(drop));
    });
    let refused = receiver
        .recv_timeout(Duration::from_secs(30))
        .expect("the open of a pipe answers")
        .unwrap_err();
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
}

/// After an open that passes and a write, the file, its `-wal` and its `-shm` are each 0600 while
/// the connection stays open: for a file in write-ahead logging with no side file, for one in
/// rollback-journal mode, and for one whose side files a crash left readable by all. SQLite gives
/// a side file that it makes the mode of the file. Break: narrow after the first read of SQLite,
/// or narrow the main file alone, and a side file stays 0644.
#[test]
fn the_file_and_its_side_files_are_narrowed_before_a_write() {
    let check = |dir: &Path, why: &str| {
        let connection = open(dir, Part::Auth);
        connection
            .execute("INSERT INTO accounts (value) VALUES ('secret')", [])
            .unwrap();
        for name in ["", "-wal", "-shm"] {
            assert_eq!(mode(&side(dir, name)), 0o600, "{why}: {name}");
        }
        drop(connection);
    };

    let (logged, path) = root();
    drop(open(logged.path(), Part::Auth));
    assert!(!side(logged.path(), "-wal").exists());
    set_mode(&path, 0o644);
    check(logged.path(), "write-ahead logging");

    let (rolled, path) = root();
    set_mode(&path, 0o644);
    check(rolled.path(), "rollback-journal mode");

    let (dir, path) = root();
    drop(open(dir.path(), Part::Auth));
    let live = administrator(&path);
    live.execute_batch(
        "PRAGMA wal_autocheckpoint = 0; INSERT INTO accounts (value) VALUES ('before')",
    )
    .unwrap();
    let copy = crash_copy(dir.path(), &live, &["-wal", "-shm"]);
    drop(live);
    check(copy.path(), "side files of a crash");
}

/// A hot journal that the read before SQLite gives up on, here one whose header names no size of a
/// page, which SQLite takes for the size that it holds, proves nothing: the open goes on, SQLite
/// rolls the journal back, and the check of the id after the open refuses the page 1 of another id,
/// with the words of a refusal after the open. Break: skip the check of the id after the open where
/// the read before SQLite passed, and the open takes the file of another program.
#[test]
fn a_journal_that_the_read_gives_up_on_is_refused_after_the_open() {
    let dir = journaled_root_of_size(0);
    let refused =
        part::open_part(dir.path(), Part::Auth, &steps(Part::Auth), Busy::Handled).unwrap_err();
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    let words = refused.to_string();
    assert!(
        words.contains("its application id is 0x7") && words.contains("are now 0600"),
        "{words}"
    );
    assert!(
        !side(dir.path(), "-journal").exists(),
        "SQLite rolled it back"
    );
}

/// A link at the name of a side file refuses the open before any mode changes: the main file stays
/// readable by all, and the refusal says that nothing changed. Break: narrow each name as the look
/// reaches it, and the main file is 0600 when the link refuses.
#[test]
fn a_link_at_a_side_name_refuses_before_any_mode_changes() {
    let (dir, path) = root();
    set_mode(&path, 0o644);
    let elsewhere = dir.path().join("elsewhere");
    std::fs::write(&elsewhere, b"").unwrap();
    std::os::unix::fs::symlink(&elsewhere, side(dir.path(), "-shm")).unwrap();
    let refused = refuses_and_changes_nothing(dir.path(), "a link at -shm");
    assert!(
        matches!(refused, StoreError::NotTheStateFile { .. }),
        "{refused}"
    );
    assert!(
        refused.to_string().ends_with("Nothing was changed"),
        "{refused}"
    );
    assert_eq!(mode(&path), 0o644);
}

/// A pipe at the name of the journal refuses at once, before SQLite opens the file, and the words
/// name the journal as the file that is not regular, beside the name of the state file. Break: give
/// the side the words of the state file, and the refusal says that the state file is no regular
/// file.
#[test]
fn a_pipe_at_the_journal_is_named_in_the_refusal() {
    let (dir, _path) = root();
    let journal = side(dir.path(), "-journal");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &journal,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    let refused = refuses_and_changes_nothing(dir.path(), "a pipe at -journal");
    let StoreError::NotTheStateFile { path, problem } = &refused else {
        panic!("{refused}");
    };
    assert_eq!(path, &dir.path().join(part::FILE));
    assert_eq!(
        problem,
        &format!(
            "{} is not a regular file. Nothing was changed",
            dir.path()
                .canonicalize()
                .unwrap()
                .join(format!("{}-journal", part::FILE))
                .display()
        )
    );
}
