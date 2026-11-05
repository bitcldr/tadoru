//! The tests of the hold, the copy and the rename of one store, on a plain database.
//!
//! Each test that reads the bytes of a file first asserts that the marker is there before the
//! rewrite, so a fixture that left no stale byte fails rather than passes. A child process is
//! this test binary run again with the ignored test [`child_rewrites`], which waits at a gate of
//! its rewrite until the parent lets it go or kills it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::fixture::{FILE, SPEC, dump, fixture, header, holds, make, quick, sides};
use super::hold::busy;
use super::hooks;
use super::*;

/// How long a test waits for a child before it fails.
const PATIENCE: Duration = Duration::from_secs(60);

/// The whole rewrite of `spec` under `root`, as the command runs it: the root, the sweep, the
/// look and the rewrite.
fn rewrite_in(root: &Path, spec: &Spec) -> Result<Rewritten, StoreError> {
    let root = Root::open(root)?.expect("the root is there");
    sweep_copies(&root, spec.file)?;
    let look = look_at(&root, spec)?.expect("the store is there");
    rewrite_spec(&root, spec, &look)
}

/// What the rewrite left, where it refused.
fn left_of(result: &Result<Rewritten, StoreError>) -> Option<Left> {
    match result {
        Err(StoreError::NotRewritten { left, .. }) => Some(*left),
        _ => None,
    }
}

/// R1. The rows stay, each with its rowid or its key, and the bytes of what was deleted go, with
/// no side file left. Breaks: `incremental_vacuum` and a cut of the log for the copy (the stale
/// bytes stay in pages in use); the copy made and not renamed (they stay); a table left out of the
/// copy (the dump differs).
#[test]
fn a_store_keeps_its_rows_and_loses_what_it_dropped() {
    let (dir, path) = fixture("NONE", 4096, true);
    let before = dump(&path);
    let rewritten = rewrite_in(dir.path(), &SPEC).unwrap();
    assert!(!holds(&path, "DROPPED-"), "a stale byte stayed");
    assert!(holds(&path, "LIVE-"), "the scan reads nothing");
    assert_eq!(dump(&path), before);
    assert_eq!(sides(dir.path()), Vec::<String>::new());
    assert!(
        rewritten.after_bytes < rewritten.before_bytes,
        "{rewritten:?}"
    );
    assert_eq!(rewritten.auto_vacuum, AutoVacuum::None);
    assert_eq!(quick(&path), "ok");
}

/// R2. Each mode of auto-vacuum becomes `INCREMENTAL`, with no free page, and the page size, the
/// user version and the application id stay. Breaks: no `PRAGMA auto_vacuum` before the copy
/// (`NONE` and `FULL` stay); each check of the header in the check of the copy (R2 below).
#[test]
fn each_auto_vacuum_becomes_incremental_and_the_header_stays() {
    for (mode, size, wal) in [
        ("NONE", 4096, true),
        ("FULL", 8192, true),
        ("INCREMENTAL", 4096, false),
    ] {
        let (dir, path) = fixture(mode, size, wal);
        let before = dump(&path);
        rewrite_in(dir.path(), &SPEC).unwrap();
        assert_eq!(header(&path, "auto_vacuum"), 2, "{mode}");
        assert_eq!(header(&path, "freelist_count"), 0, "{mode}");
        assert_eq!(header(&path, "page_size"), i64::from(size), "{mode}");
        assert_eq!(dump(&path), before, "{mode}");
        assert!(!holds(&path, "DROPPED-"), "{mode}");
    }
}

/// R2, the check of the header: a copy whose user version a test changes at `copied` is refused,
/// and the store keeps its rows. Break: leave `user_version` out of the check.
#[test]
fn a_copy_with_another_header_is_refused() {
    for (pragma, value) in [("user_version", 8), ("application_id", 9)] {
        let (dir, path) = fixture("NONE", 4096, true);
        let before = dump(&path);
        let copy = dir.path().join(format!("{FILE}{COPY_SUFFIX}"));
        hooks::at(move |gate, _| {
            if gate == Gate::Copied {
                Connection::open(&copy)
                    .unwrap()
                    .execute_batch(&format!("PRAGMA {pragma} = {value}"))
                    .unwrap();
            }
        });
        let result = rewrite_in(dir.path(), &SPEC);
        hooks::clear();
        assert_eq!(
            left_of(&result),
            Some(Left::SameRows),
            "{pragma}: {result:?}"
        );
        assert!(result.unwrap_err().to_string().contains(pragma));
        assert_eq!(dump(&path), before);
        assert!(holds(&path, "DROPPED-"), "the old file is in place");
        assert_eq!(sides(dir.path()), Vec::<String>::new());
    }
}

/// R3. The frames that a killed writer left in the log are folded in and kept, and the log goes.
/// The fixture is the file and its log copied while a writer holds frames in it, which is what a
/// kill leaves. Breaks: the source opened with `immutable=1` (the rows are lost); the log deleted
/// before the fold.
#[test]
fn the_frames_of_a_killed_writer_are_kept() {
    let (dir, path) = fixture("NONE", 4096, true);
    let held = tempfile::tempdir().unwrap();
    {
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA wal_autocheckpoint = 0;
                 INSERT INTO keyed (k, v) VALUES ('LIVE-late-1', 'LIVE-late');
                 INSERT INTO keyed (k, v) VALUES ('LIVE-late-2', 'LIVE-late');",
            )
            .unwrap();
        for side in ["", "-wal"] {
            std::fs::copy(
                format!("{}{side}", path.display()),
                held.path().join(format!("{FILE}{side}")),
            )
            .unwrap();
        }
    }
    let path = held.path().join(FILE);
    assert!(
        std::fs::metadata(format!("{}-wal", path.display()))
            .unwrap()
            .len()
            > 0
    );
    let frozen = Connection::open(format!("file:{}?immutable=1", path.display())).unwrap();
    let late: i64 = frozen
        .query_row(
            "SELECT count(*) FROM keyed WHERE v = 'LIVE-late'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        late, 0,
        "the main file holds the rows already, so this tests nothing"
    );
    drop(frozen);
    drop(dir);

    rewrite_in(held.path(), &SPEC).unwrap();
    let late: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM keyed WHERE v = 'LIVE-late'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(late, 2);
    assert_eq!(sides(held.path()), Vec::<String>::new());
}

/// R4b. A refusal after the hold, here for want of room at S5, leaves the old file with the same
/// rows and no copy, and names both figures. Break: the check of the room left out, and the copy
/// runs.
#[test]
fn a_refusal_for_room_after_the_hold_names_the_figures() {
    let (dir, path) = fixture("NONE", 4096, true);
    let before = dump(&path);
    hooks::give_free(1024);
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    let words = result.unwrap_err().to_string();
    assert!(
        words.contains("needs about 16.") && words.contains("and 1.0 KiB is free"),
        "{words}"
    );
    assert_eq!(dump(&path), before);
    assert!(holds(&path, "DROPPED-"));
    assert_eq!(sides(dir.path()), Vec::<String>::new());
}

/// R8. The new file has the mode 0600 and the user of the process. Break: let `VACUUM INTO` make
/// the file (it takes the umask, 0644 under 022).
#[test]
fn the_new_file_has_the_mode_and_the_user() {
    use std::os::unix::fs::MetadataExt as _;
    let (dir, path) = fixture("NONE", 4096, true);
    rewrite_in(dir.path(), &SPEC).unwrap();
    let metadata = std::fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), rustix::process::geteuid().as_raw());
}

/// R9. A link at the name of the copy, left there, is removed as a link before the rewrite, and its
/// target stays. Break: a follow at the sweep, or the copy made through it.
#[test]
fn a_link_at_the_copy_is_removed_as_a_link() {
    let (dir, path) = fixture("NONE", 4096, true);
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target");
    std::fs::write(&target, b"not the state root's").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(format!("{FILE}{COPY_SUFFIX}"))).unwrap();
    let before = dump(&path);
    rewrite_in(dir.path(), &SPEC).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"not the state root's");
    assert_eq!(dump(&path), before);
    assert_eq!(sides(dir.path()), Vec::<String>::new());
}

/// What a test does to the state root at a gate.
type Swap = fn(&Path);

/// The copy replaced by another file.
fn swap_the_copy(root: &Path) {
    let copy = root.join(format!("{FILE}{COPY_SUFFIX}"));
    std::fs::rename(&copy, root.join("moved")).unwrap();
    std::fs::copy(root.join("moved"), &copy).unwrap();
}

/// The store replaced by a copy of itself, another inode.
fn swap_the_store(root: &Path) {
    let store = root.join(FILE);
    std::fs::copy(&store, root.join("twin")).unwrap();
    std::fs::rename(root.join("twin"), &store).unwrap();
}

/// The state root moved away, and a link to an empty directory put at its path.
fn swap_the_root(root: &Path) {
    let parent = root.parent().unwrap();
    std::fs::rename(root, parent.join("moved-root")).unwrap();
    std::fs::create_dir(parent.join("other-root")).unwrap();
    std::os::unix::fs::symlink(parent.join("other-root"), root).unwrap();
}

/// R9. A swap of the copy, of the store or of the root at a gate is refused before the rename, and
/// nothing is published in either directory. Breaks: no check of the identity of the copy after
/// `copied` or before the rename; no check of the store after the hold; no check of the root.
#[test]
fn a_swap_at_a_gate_is_refused_before_the_rename() {
    let cases: [(Gate, Swap, &str); 5] = [
        (Gate::Copied, swap_the_copy, "copy after copied"),
        (Gate::Checked, swap_the_copy, "copy after checked"),
        (Gate::Held, swap_the_store, "store after held"),
        (Gate::Held, swap_the_root, "root after held"),
        (Gate::Checked, swap_the_root, "root after checked"),
    ];
    for (at, swap, what) in cases {
        hooks::clear();
        let place = tempfile::tempdir().unwrap();
        let root = place.path().join("state");
        std::fs::create_dir(&root).unwrap();
        make(&root, "NONE", 4096, true);
        let before = dump(&root.join(FILE));
        hooks::at(move |gate, state_root| {
            if gate == at {
                swap(state_root);
            }
        });
        let result = rewrite_in(&root, &SPEC);
        hooks::clear();
        assert_eq!(left_of(&result), Some(Left::SameRows), "{what}: {result:?}");
        // The old file stays where the root went, with its stale bytes, and the other directory
        // holds nothing.
        let moved = place.path().join("moved-root");
        let home = if moved.exists() { moved } else { root.clone() };
        let store = home.join(FILE);
        assert!(holds(&store, "DROPPED-"), "{what}: the store was replaced");
        assert_eq!(dump(&store), before, "{what}");
        let other = place.path().join("other-root");
        if other.exists() {
            assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0, "{what}");
        }
    }
}

/// R10. A copy whose two rows swap their values keeps every rowid and every count, and is refused.
/// A gap in the rowids stays. Break: compare the sets of rowids, or the counts, and not each row.
#[test]
fn a_copy_with_two_rows_swapped_is_refused() {
    let (dir, path) = fixture("NONE", 4096, true);
    let before = dump(&path);
    let copy = dir.path().join(format!("{FILE}{COPY_SUFFIX}"));
    hooks::at(move |gate, _| {
        if gate == Gate::Copied {
            let connection = Connection::open(&copy).unwrap();
            let (one, two): (i64, i64) = connection
                .query_row("SELECT min(rowid), max(rowid) FROM things", [], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })
                .unwrap();
            connection
                .execute(
                    "UPDATE things SET name = CASE rowid
                        WHEN ?1 THEN (SELECT name FROM things WHERE rowid = ?2)
                        ELSE (SELECT name FROM things WHERE rowid = ?1) END
                      WHERE rowid IN (?1, ?2)",
                    [one, two],
                )
                .unwrap();
        }
    });
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("a row of things differs")
    );
    assert_eq!(dump(&path), before);

    // A rowid that a delete freed stays free.
    let gap: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM things WHERE rowid = 2", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(gap, 0, "rowid 2 was deleted in the fixture");
    rewrite_in(dir.path(), &SPEC).unwrap();
    assert_eq!(dump(&path), before);
}

/// The header of the first leaf page of `table` in the database at `path`, at the byte of its
/// count of fragmented bytes, raised by `by`. A read of each row still works.
fn fragment(path: &Path, table: &str, by: u8) {
    let connection = Connection::open(path).unwrap();
    let (page, size): (i64, i64) = connection
        .query_row(
            "SELECT pageno, (SELECT page_size FROM pragma_page_size) FROM dbstat
              WHERE name = ?1 AND pagetype = 'leaf' AND pageno > 1 ORDER BY pageno LIMIT 1",
            [table],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    drop(connection);
    let mut bytes = std::fs::read(path).unwrap();
    let at = usize::try_from((page - 1) * size + 7).unwrap();
    bytes[at] = bytes[at].wrapping_add(by);
    std::fs::write(path, bytes).unwrap();
    let rows: i64 = Connection::open(path)
        .unwrap()
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(rows > 0, "the rows still read");
}

/// R15, R15b. A copy whose page holds a wrong count of fragmented bytes reads row by row, and the
/// check of the copy refuses it: the integrity check of a small store, and the quick check of the
/// query log. Breaks: no integrity check, or no quick check (the row comparison passes, and the
/// copy is published).
#[test]
fn a_copy_that_fails_its_check_is_deleted() {
    for check in [Check::Integrity, Check::Quick] {
        let (dir, path) = fixture("NONE", 4096, true);
        let before = dump(&path);
        let copy = dir.path().join(format!("{FILE}{COPY_SUFFIX}"));
        hooks::at(move |gate, _| {
            if gate == Gate::Copied {
                fragment(&copy, "keyed", 3);
            }
        });
        let spec = Spec { check, ..SPEC };
        let result = rewrite_in(dir.path(), &spec);
        hooks::clear();
        assert_eq!(
            left_of(&result),
            Some(Left::SameRows),
            "{check:?}: {result:?}"
        );
        assert!(result.unwrap_err().to_string().contains("check"));
        assert_eq!(dump(&path), before);
        assert_eq!(sides(dir.path()), Vec::<String>::new(), "{check:?}");
    }
}

/// R18. The steps run in the order of their flushes: the fold and the flush of the directory after
/// it (RW-004), the copy, its preparation and its
/// check, the flush of the copy, the rename, the flush of the directory, the close. Breaks: the
/// flush of the copy after the rename; the flush of the directory left out.
#[test]
fn the_steps_run_in_the_order_of_their_flushes() {
    let (dir, _) = fixture("NONE", 4096, true);
    hooks::steps();
    rewrite_in(dir.path(), &SPEC).unwrap();
    assert_eq!(
        hooks::steps(),
        [
            "fold",
            "sync-source",
            "copy",
            "prepare",
            "check",
            "sync-output",
            "aside",
            "rename",
            "sync-directory",
            "close"
        ]
    );
}

/// R19. A flush of the copy or a rename that fails leaves the old file and no copy. A flush of the
/// directory that fails leaves the new file, and says that the old one can come back. Breaks: the
/// error of a flush ignored; the copy left after a failed rename.
#[test]
fn a_failed_flush_or_rename_says_what_it_left() {
    for (fault, left) in [
        (Fault::SyncSource, Left::SameRows),
        (Fault::SyncOutput, Left::SameRows),
        (Fault::Rename, Left::SameRows),
        (Fault::SyncDirectory, Left::Unflushed),
    ] {
        let (dir, path) = fixture("NONE", 4096, true);
        let before = dump(&path);
        hooks::fail(fault);
        let result = rewrite_in(dir.path(), &SPEC);
        hooks::clear();
        assert_eq!(left_of(&result), Some(left), "{fault:?}: {result:?}");
        assert_eq!(dump(&path), before, "{fault:?}");
        assert_eq!(
            holds(&path, "DROPPED-"),
            left == Left::SameRows,
            "{fault:?}"
        );
        assert_eq!(sides(dir.path()), Vec::<String>::new(), "{fault:?}");
        if left == Left::Unflushed {
            assert!(result.unwrap_err().to_string().contains("a power cut"));
        }
    }
}

/// R2, a source in rollback-journal mode already: the rewrite holds it the same way.
#[test]
fn a_source_in_rollback_mode_is_rewritten() {
    let (dir, path) = fixture("FULL", 4096, false);
    let before = dump(&path);
    rewrite_in(dir.path(), &SPEC).unwrap();
    assert_eq!(dump(&path), before);
    assert!(!holds(&path, "DROPPED-"));
    assert_eq!(sides(dir.path()), Vec::<String>::new());
}

// The tests across processes.

/// The variables that tell [`child_rewrites`] what to do.
const CHILD_ROOT: &str = "TADORU_TEST_REWRITE_ROOT";
const CHILD_GATE: &str = "TADORU_TEST_REWRITE_GATE";
const CHILD_MARKS: &str = "TADORU_TEST_REWRITE_MARKS";
const CHILD_HOLD: &str = "TADORU_TEST_REWRITE_HOLD";
const CHILD_REPLACE: &str = "TADORU_TEST_REWRITE_REPLACE";

/// The gate of its name.
fn gate_named(name: &str) -> Gate {
    match name {
        "held" => Gate::Held,
        "copied" => Gate::Copied,
        "checked" => Gate::Checked,
        "synced" => Gate::Synced,
        "exchanged" => Gate::Exchanged,
        _ => Gate::Renamed,
    }
}

/// Wait up to [`PATIENCE`] for `path` to be there.
fn wait_for(path: &Path) -> bool {
    let began = Instant::now();
    while !path.exists() {
        if began.elapsed() > PATIENCE {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// The child: rewrite the plain store of [`CHILD_ROOT`], and wait at [`CHILD_GATE`] until the mark
/// `go` is there. Or, with [`CHILD_HOLD`], hold a connection that read the store until then.
#[test]
#[ignore = "a child of the tests across processes"]
fn child_rewrites() {
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).unwrap());
    let marks = PathBuf::from(std::env::var_os(CHILD_MARKS).unwrap());
    if std::env::var_os(CHILD_HOLD).is_some() {
        let connection = Connection::open(root.join(FILE)).unwrap();
        let _: i64 = connection
            .query_row("SELECT count(*) FROM things", [], |row| row.get(0))
            .unwrap();
        std::fs::write(marks.join("reached"), b"").unwrap();
        assert!(wait_for(&marks.join("go")));
        return;
    }
    let wanted = gate_named(&std::env::var(CHILD_GATE).unwrap());
    let waits = marks.clone();
    let replace = std::env::var_os(CHILD_REPLACE).is_some();
    hooks::at(move |gate, root| {
        if replace && gate == Gate::Publishing {
            replace_the_store(root);
        }
        if gate == wanted {
            std::fs::write(waits.join("reached"), b"").unwrap();
            assert!(wait_for(&waits.join("go")));
        }
    });
    let result = rewrite_in(&root, &SPEC);
    std::fs::write(marks.join("done"), format!("{result:?}")).unwrap();
}

/// A child process of [`child_rewrites`].
struct Child {
    process: std::process::Child,
    marks: tempfile::TempDir,
}

impl Child {
    /// A child that rewrites the store under `root` and waits at `gate`, or holds it where `gate` is
    /// `"hold"`, once it is there.
    fn start(root: &Path, gate: &str) -> Self {
        Self::start_with(root, gate, false)
    }

    /// [`Child::start`], where the child also replaces the store at the gate `Publishing`, where
    /// `replace`.
    fn start_with(root: &Path, gate: &str, replace: bool) -> Self {
        let marks = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "rewrite::tests::child_rewrites",
                "--ignored",
                "--test-threads=1",
            ])
            .env(CHILD_ROOT, root)
            .env(CHILD_MARKS, marks.path())
            .env(CHILD_GATE, gate)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if gate == "hold" {
            command.env(CHILD_HOLD, "1");
        }
        if replace {
            command.env(CHILD_REPLACE, "1");
        }
        let child = Self {
            process: command.spawn().unwrap(),
            marks,
        };
        assert!(
            wait_for(&child.marks.path().join("reached")),
            "the child never reached {gate}"
        );
        child
    }

    /// Let the child go on, and give what its rewrite answered.
    fn finish(mut self) -> String {
        std::fs::write(self.marks.path().join("go"), b"").unwrap();
        let status = self.process.wait().unwrap();
        assert!(status.success(), "the child failed");
        std::fs::read_to_string(self.marks.path().join("done")).unwrap_or_default()
    }

    /// Kill the child where it waits.
    fn kill(mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// What another process gets of the store at `path` while a rewrite holds it, for each try of a
/// writer: a read, `BEGIN IMMEDIATE`, an `INSERT` alone, and an `INSERT` in a deferred transaction
/// and its `COMMIT`. Each is the answer that the file is locked.
fn kept_out(path: &Path) -> Vec<String> {
    let connection = Connection::open(path).unwrap();
    connection.busy_timeout(Duration::ZERO).unwrap();
    let mut answers = Vec::new();
    let mut tried = |what: &str, result: rusqlite::Result<()>| match result {
        Ok(()) => answers.push(format!("{what}: ok")),
        Err(error) if busy(&error) => {}
        Err(error) => answers.push(format!("{what}: {error}")),
    };
    tried(
        "read",
        connection.query_row("SELECT 1 FROM sqlite_schema", [], |_| Ok(())),
    );
    tried(
        "begin immediate",
        connection.execute_batch("BEGIN IMMEDIATE"),
    );
    let _ = connection.execute_batch("ROLLBACK");
    tried(
        "insert",
        connection
            .execute("INSERT INTO keyed (k, v) VALUES ('OTHER-1', 'x')", [])
            .map(drop),
    );
    let _ = connection.execute_batch("BEGIN DEFERRED");
    tried(
        "insert in a transaction",
        connection
            .execute("INSERT INTO keyed (k, v) VALUES ('OTHER-2', 'x')", [])
            .map(drop),
    );
    // The commit of a transaction whose write was refused commits nothing: the dump of the caller
    // holds no row of this process.
    let _ = connection.execute_batch("COMMIT");
    let _ = connection.execute_batch("ROLLBACK");
    answers
}

/// R5a, R5b, R5d. At each gate from the hold to the flush, another process can neither read the
/// store nor write it, whether the store was in write-ahead logging or in rollback-journal mode, and
/// none of its rows is in the result. Breaks: `locking_mode = EXCLUSIVE` set after the first read
/// (the source is held shared, and a writer takes it); no `BEGIN EXCLUSIVE` (a source in rollback
/// mode is held shared); the check on a second connection (it cannot read the source).
#[test]
fn another_process_is_kept_out_at_each_gate() {
    for wal in [true, false] {
        for gate in ["held", "copied", "checked", "synced"] {
            let (dir, path) = fixture("NONE", 4096, wal);
            let before = dump(&path);
            let child = Child::start(dir.path(), gate);
            let answers = kept_out(&path);
            let done = child.finish();
            assert_eq!(answers, Vec::<String>::new(), "wal {wal}, at {gate}");
            assert!(done.starts_with("Ok("), "wal {wal}, at {gate}: {done}");
            assert_eq!(dump(&path), before, "wal {wal}, at {gate}");
            assert!(!holds(&path, "DROPPED-"), "wal {wal}, at {gate}");
        }
    }
}

/// R4a. A store that another process opened and read in write-ahead logging is refused, and its
/// bytes and its log stay as they were, with no copy. Break: the answer of the switch of the
/// journal mode not checked.
#[test]
fn a_store_that_another_process_reads_is_refused_unchanged() {
    let (dir, path) = fixture("NONE", 4096, true);
    let holder = Child::start(dir.path(), "hold");
    let bytes = |side: &str| std::fs::read(format!("{}{side}", path.display())).ok();
    let before = (bytes(""), bytes("-wal"));
    let result = rewrite_in(dir.path(), &SPEC);
    assert_eq!(left_of(&result), Some(Left::Unchanged), "{result:?}");
    let words = result.unwrap_err().to_string();
    assert!(words.contains("something else has it open"), "{words}");
    assert_eq!((bytes(""), bytes("-wal")), before);
    assert!(!dir.path().join(format!("{FILE}{COPY_SUFFIX}")).exists());
    holder.finish();
}

/// How many times the busy handler of the waiting writer ran. Only
/// [`a_writer_that_waits_across_the_rename_loses_no_row_in_silence`] uses it.
static WAITED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The busy handler of the waiting writer: it counts, so the test knows that the writer waits on
/// the held file, and it waits up to 30 seconds.
fn waits(tries: i32) -> bool {
    WAITED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(10));
    tries < 3000
}

/// R5c. A writer of another process that waits in `BEGIN IMMEDIATE` across the rename gets an error
/// at its write, or its row is in the new file: never a commit that answered and a row that is
/// missing. The child goes on only once the busy handler of the writer ran, so the writer waits on
/// the old file (RW-005), for a source in write-ahead logging and one in rollback-journal mode.
/// Break: the hold released once taken (the writer commits into the old file).
#[test]
fn a_writer_that_waits_across_the_rename_loses_no_row_in_silence() {
    for wal in [true, false] {
        for gate in ["held", "copied", "checked"] {
            let (dir, path) = fixture("NONE", 4096, wal);
            let child = Child::start(dir.path(), gate);
            WAITED.store(0, std::sync::atomic::Ordering::SeqCst);
            let writer_path = path.clone();
            let writer = std::thread::spawn(move || -> rusqlite::Result<()> {
                let connection = Connection::open(&writer_path)?;
                connection.busy_handler(Some(waits))?;
                connection.execute_batch("BEGIN IMMEDIATE")?;
                connection.execute("INSERT INTO keyed (k, v) VALUES ('WAITED', 'x')", [])?;
                connection.execute_batch("COMMIT")
            });
            let began = Instant::now();
            while WAITED.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                assert!(began.elapsed() < PATIENCE, "the writer never waited");
                std::thread::sleep(Duration::from_millis(5));
            }
            let done = child.finish();
            assert!(done.starts_with("Ok("), "wal {wal}, at {gate}: {done}");
            let committed = writer.join().unwrap();
            let found: i64 = Connection::open(&path)
                .unwrap()
                .query_row("SELECT count(*) FROM keyed WHERE k = 'WAITED'", [], |row| {
                    row.get(0)
                })
                .unwrap();
            match committed {
                Ok(()) => assert_eq!(
                    found, 1,
                    "wal {wal}, at {gate}: the commit answered and its row is lost"
                ),
                Err(_) => assert_eq!(found, 0, "wal {wal}, at {gate}"),
            }
            assert_eq!(quick(&path), "ok", "wal {wal}, at {gate}");
        }
    }
}

/// A writer of another process that opens the new file after the rename, while the old file is
/// still held, keeps its journal and commits: the close of the old file deletes no file by the
/// name of the store. Break: the source held in `journal_mode = DELETE`, whose close deletes the
/// journal by its name, the writer's journal now (its commit fails).
#[test]
fn a_writer_of_the_new_file_keeps_its_journal_at_the_close_of_the_old() {
    let (dir, path) = fixture("NONE", 4096, true);
    let child = Child::start(dir.path(), "renamed");
    let connection = Connection::open(&path).unwrap();
    connection.busy_timeout(Duration::from_secs(5)).unwrap();
    connection.execute_batch("BEGIN IMMEDIATE").unwrap();
    connection
        .execute("INSERT INTO keyed (k, v) VALUES ('NEW-1', 'x')", [])
        .unwrap();
    assert!(
        dir.path().join(format!("{FILE}-journal")).exists(),
        "the writer has no journal"
    );
    let done = child.finish();
    assert!(done.starts_with("Ok("), "{done}");
    connection.execute_batch("COMMIT").unwrap();
    drop(connection);
    let found: i64 = Connection::open(&path)
        .unwrap()
        .query_row("SELECT count(*) FROM keyed WHERE k = 'NEW-1'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(found, 1);
    assert_eq!(quick(&path), "ok");
}

/// R6. A kill at a gate before the rename leaves the old file whole, with its rows and its stale
/// bytes, and the next rewrite deletes the copy and runs. A kill after the rename leaves the new
/// file. The claim is the crash of the process alone: the kernel keeps what was written. Breaks:
/// the rename before the end of the copy or of its check; the copy not deleted by the next run
/// (its `O_EXCL` make fails).
#[test]
fn a_kill_at_a_gate_leaves_one_whole_file() {
    for gate in [
        "held",
        "copied",
        "checked",
        "synced",
        "exchanged",
        "renamed",
    ] {
        let (dir, path) = fixture("NONE", 4096, true);
        let before = dump(&path);
        Child::start(dir.path(), gate).kill();
        assert_eq!(dump(&path), before, "at {gate}");
        let published = matches!(gate, "exchanged" | "renamed");
        assert_eq!(holds(&path, "DROPPED-"), !published, "at {gate}");
        rewrite_in(dir.path(), &SPEC).unwrap();
        assert_eq!(dump(&path), before, "at {gate}");
        assert!(!holds(&path, "DROPPED-"), "at {gate}");
        assert_eq!(sides(dir.path()), Vec::<String>::new(), "at {gate}");
    }
}

/// The store replaced by a copy of itself with one row more, which the test reads after.
fn replace_the_store(root: &Path) {
    let store = root.join(FILE);
    let twin = root.join("twin");
    std::fs::copy(&store, &twin).unwrap();
    Connection::open(&twin)
        .unwrap()
        .execute("INSERT INTO keyed (k, v) VALUES ('LIVE-replaced', 'x')", [])
        .unwrap();
    std::fs::rename(&twin, &store).unwrap();
}

/// RW-001. A store that another process replaces after the hold, at `copied`, `checked` or
/// `synced`, is refused before the rename, and the file that replaced it stays, with its row.
/// Break: the identity of the store not read again before the rename (the copy of the old file
/// is renamed over the replacement, and its row is gone).
#[test]
fn a_store_replaced_late_is_not_renamed_over() {
    for at in [Gate::Copied, Gate::Checked, Gate::Synced] {
        let (dir, path) = fixture("NONE", 4096, true);
        hooks::at(move |gate, root| {
            if gate == at {
                replace_the_store(root);
            }
        });
        let result = rewrite_in(dir.path(), &SPEC);
        hooks::clear();
        assert_eq!(left_of(&result), Some(Left::SameRows), "{at:?}: {result:?}");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("it was replaced while the rewrite ran"),
            "{at:?}"
        );
        let kept: i64 = Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT count(*) FROM keyed WHERE k = 'LIVE-replaced'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(kept, 1, "{at:?}: the replacement lost its row");
        assert!(
            !dir.path().join(format!("{FILE}{COPY_SUFFIX}")).exists(),
            "{at:?}"
        );
    }
}

/// RW-A-002. A first read that fails for a cause other than another connection is not "unchanged":
/// the fold may have begun. A page of the schema that does not read refuses with the same rows.
/// And a read of the free space that fails after the hold says the same. Breaks: every failure of
/// the first read called unchanged; the error of the free space passed on with no word of the
/// store.
#[test]
fn a_failure_after_the_first_read_began_is_not_unchanged() {
    let (dir, path) = fixture("NONE", 4096, false);
    let mut bytes = std::fs::read(&path).unwrap();
    for byte in &mut bytes[100..4096] {
        *byte = 0xa5;
    }
    std::fs::write(&path, &bytes).unwrap();
    let result = rewrite_in(dir.path(), &SPEC);
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");

    let (dir, _) = fixture("NONE", 4096, true);
    hooks::fail_free();
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    assert!(result.unwrap_err().to_string().contains("free space"));
}

/// RW-A-003. A name that does not read after the rename is not called a file that the rewrite did
/// not check, and the words send nobody to an archive. Break: every failure of that read called
/// `Unchecked`.
#[test]
fn a_name_that_does_not_read_after_the_rename_is_unknown() {
    let (dir, path) = fixture("NONE", 4096, true);
    let before = dump(&path);
    hooks::fail(Fault::StatAfterRename);
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::Unknown), "{result:?}");
    let words = result.unwrap_err().to_string();
    assert!(!words.contains("archive"), "{words}");
    assert!(words.contains("Run the rewrite again"), "{words}");
    assert_eq!(dump(&path), before);
    assert!(!holds(&path, "DROPPED-"), "the rename ran");
}

/// RW-A-006. The held connection keeps its temporary tables and sorts in memory, so no copy of a
/// row goes to a temporary file outside the state root. Break: no `temp_store = MEMORY`.
#[test]
fn the_hold_keeps_its_temporary_storage_in_memory() {
    let (dir, _) = fixture("NONE", 4096, true);
    rewrite_in(dir.path(), &SPEC).unwrap();
    assert_eq!(hooks::temp_store(), Some(2));
}

/// RW-R2-001. A store that another process replaces after the last check, right before the
/// exchange, is held aside by the exchange, found to be another file, and put back: the rewrite
/// refuses, the replacement keeps its row at the name of the store, and no copy or aside file is
/// left. Break: the file held aside deleted whatever it is (the replacement and its row are gone).
#[test]
fn a_store_replaced_after_the_last_check_is_put_back() {
    let (dir, path) = fixture("NONE", 4096, true);
    hooks::at(|gate, root| {
        if gate == Gate::Publishing {
            replace_the_store(root);
        }
    });
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("is back at its name")
    );
    let kept: i64 = Connection::open(&path)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM keyed WHERE k = 'LIVE-replaced'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1, "the replacement lost its row");
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains(COPY_SUFFIX))
        .collect();
    assert_eq!(left, Vec::<String>::new());
}

/// The names of `dir` that hold the aside prefix of the plain store.
fn asides(dir: &Path) -> Vec<String> {
    let prefix = format!("{FILE}{COPY_SUFFIX}-aside-");
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(&prefix))
        .collect()
}

/// The count of the rows of `keyed` with the key `key` in the store at `path`.
fn keyed(path: &Path, key: &str) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT count(*) FROM keyed WHERE k = ?1", [key], |row| {
            row.get(0)
        })
        .unwrap()
}

/// RW-R3-004. A file that another process put at the aside name before the copy moves there is
/// not replaced: the rewrite refuses, the file keeps its row, and the store is the old one. Break:
/// a plain `renameat` (the copy takes the name, and the file and its row are gone).
#[test]
fn a_file_at_the_aside_name_is_not_replaced() {
    let (dir, path) = fixture("NONE", 4096, true);
    let before = dump(&path);
    hooks::at(|gate, root| {
        if gate == Gate::Publishing {
            let store = root.join(FILE);
            let copy = root.join(format!("{FILE}{COPY_SUFFIX}"));
            let aside = aside_name(
                FILE,
                super::aside_tests::identity(&store),
                super::aside_tests::identity(&copy),
                &super::aside_tests::digest(&copy),
            );
            std::fs::copy(&store, root.join(&aside)).unwrap();
            Connection::open(root.join(&aside))
                .unwrap()
                .execute("INSERT INTO keyed (k, v) VALUES ('LIVE-theirs', 'x')", [])
                .unwrap();
        }
    });
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::SameRows), "{result:?}");
    assert!(result.unwrap_err().to_string().contains("is there already"));
    let left = asides(dir.path());
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(keyed(&dir.path().join(&left[0]), "LIVE-theirs"), 1);
    assert_eq!(dump(&path), before);
    assert!(holds(&path, "DROPPED-"), "the old file is in place");
}

/// RW-R3-002. A row that another process commits to the published copy right after the exchange,
/// while a file of another process is held aside: the copy is not discarded, both files stay with
/// their rows, and the refusal names both. Break: the put back with no proof that the copy is the
/// one that was checked (the copy and its new row go).
#[test]
fn a_write_to_the_published_copy_keeps_both_files() {
    let (dir, path) = fixture("NONE", 4096, true);
    hooks::at(|gate, root| match gate {
        Gate::Publishing => replace_the_store(root),
        Gate::Exchanged => {
            Connection::open(root.join(FILE))
                .unwrap()
                .execute("INSERT INTO keyed (k, v) VALUES ('LIVE-since', 'x')", [])
                .unwrap();
        }
        _ => {}
    });
    let result = rewrite_in(dir.path(), &SPEC);
    hooks::clear();
    assert_eq!(left_of(&result), Some(Left::Unknown), "{result:?}");
    assert!(result.unwrap_err().to_string().contains("both are kept"));
    assert_eq!(
        keyed(&path, "LIVE-since"),
        1,
        "the new row of the copy is gone"
    );
    let left = asides(dir.path());
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(keyed(&dir.path().join(&left[0]), "LIVE-replaced"), 1);
}

/// RW-R3-002. A crash right after the exchange, with a file of another process held aside, then a
/// row committed to the published copy, then the next sweep: it keeps both files, each with its
/// row, and the look refuses the store. Break: the sweep puts the file aside back with no proof
/// that the copy is the one that was checked (the new row goes).
#[test]
fn a_row_committed_after_a_crash_at_the_exchange_survives_the_sweep() {
    let (dir, path) = fixture("NONE", 4096, true);
    Child::start_with(dir.path(), "exchanged", true).kill();
    assert_eq!(asides(dir.path()).len(), 1);
    Connection::open(&path)
        .unwrap()
        .execute("INSERT INTO keyed (k, v) VALUES ('LIVE-since', 'x')", [])
        .unwrap();
    let root = Root::open(dir.path()).unwrap().unwrap();
    let swept = sweep_copies(&root, FILE).unwrap();
    assert!(matches!(swept.as_slice(), [Swept::Kept(_)]), "{swept:?}");
    assert_eq!(keyed(&path, "LIVE-since"), 1);
    let left = asides(dir.path());
    assert_eq!(keyed(&dir.path().join(&left[0]), "LIVE-replaced"), 1);
    assert!(look_at(&root, &SPEC).is_err());
}
