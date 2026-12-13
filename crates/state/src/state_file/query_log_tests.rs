//! The tests of the part `query_log` in the state file: its make at a first start and in a file of
//! four parts, its check at step 8, its salvage, its copy whole in a salvage for another part, the
//! run again of its step after a crash, the file of an earlier build in the tree, and the check of
//! its rows through the schema that a copy names.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rusqlite::Connection;
use rusqlite::types::Value;
use sqlite_base::part::{FILE, Part};

use super::query_log::{hooks, rows_read};
use super::{QueryLogFound, StateFileError, open_at_start};
use crate::record_times::tests::{raw, unchecked, written};

/// What the step found of the part under `root`, with each other part as a start leaves it.
fn found(root: &Path) -> Result<QueryLogFound, StateFileError> {
    open_at_start(root, &mut |_| {}).map(|state| state.query_log_found().clone())
}

/// The names under `root` that start with the name of the state file, the file and its side files
/// of a connection aside.
fn aside(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(FILE))
        .filter(|name| ![FILE, "state.sqlite-wal", "state.sqlite-shm"].contains(&name.as_str()))
        .collect();
    names.sort();
    names
}

/// The version of the part in the state file under `root`, 0 where it holds no row.
fn version(root: &Path) -> i64 {
    raw(root)
        .query_row(
            "SELECT coalesce((SELECT version FROM schema_parts WHERE part = 'query_log'), 0)",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Write a store row, a reserved end and two records in the part of the state file under `root`,
/// as the log writes them.
fn logged(root: &Path) {
    raw(root)
        .execute_batch(
            "INSERT INTO query_log_store VALUES (1, x'000102030405060708090a0b0c0d0e0f', 1000, 0);
             INSERT INTO query_log_ids VALUES (1, 1048577);
             INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             VALUES (7, 0, 5, 'name', 3, 'admin', '[]'), (7, 1, 5, 'client', 2, 'admin', NULL);",
        )
        .unwrap();
}

/// Each row of the part in the state file under `root`, table by table.
fn log_rows(root: &Path) -> Vec<(String, Vec<Vec<Value>>)> {
    rows_of(&raw(root), Part::QueryLog)
}

/// Each row of each table of each part but the query log, table by table.
fn other_rows(root: &Path) -> Vec<(String, Vec<Vec<Value>>)> {
    rows_of_parts(
        root,
        &[Part::Auth, Part::Control, Part::RecordTimes, Part::Serials],
    )
}

/// Each row of each table of `parts`, table by table.
fn rows_of_parts(root: &Path, parts: &[Part]) -> Vec<(String, Vec<Vec<Value>>)> {
    let connection = raw(root);
    parts
        .iter()
        .flat_map(|part| rows_of(&connection, *part))
        .collect()
}

/// Each row of each table of `part` that stands on `connection`, in the order of its row ids.
fn rows_of(connection: &Connection, part: Part) -> Vec<(String, Vec<Vec<Value>>)> {
    part.tables()
        .iter()
        .filter_map(|table| {
            let mut statement = connection
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .ok()?;
            let width = statement.column_count();
            let rows = statement
                .query_map([], |row| {
                    (0..width).map(|at| row.get::<_, Value>(at)).collect()
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            Some(((*table).to_owned(), rows))
        })
        .collect()
}

/// A state root whose file holds the four parts of the build before this one, each with what a
/// start wrote and the times with rows, and no part of the query log: a root of the build before.
fn four_parts(root: &Path) {
    written(root);
    raw(root)
        .execute_batch(
            "BEGIN;
             DROP TABLE query_log_redactions;
             DROP TABLE query_log_ids;
             DROP TABLE query_log_store;
             DELETE FROM schema_parts WHERE part = 'query_log';
             COMMIT;",
        )
        .unwrap();
}

/// The number of the first page of `file` past page `from` whose bytes hold `needle`.
fn page_holding(file: &[u8], from: usize, needle: &[u8]) -> usize {
    (from..file.len() / 4096)
        .find(|page| {
            file[page * 4096..(page + 1) * 4096]
                .windows(needle.len())
                .any(|window| window == needle)
        })
        .expect("a page holds the bytes")
}

/// 1: a new root has the part in the state file at version 1 with its three tables, and no file of
/// the part in the tree of the log. Break: leave the part out of `PARTS`.
#[test]
fn a_first_start_makes_the_part_of_the_query_log_in_the_state_file() {
    let root = tempfile::tempdir().unwrap();
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Made);
    assert_eq!(version(root.path()), 1);
    let tables: Vec<String> = log_rows(root.path())
        .into_iter()
        .map(|(table, rows)| {
            assert!(rows.is_empty(), "{table}");
            table
        })
        .collect();
    assert_eq!(
        tables,
        ["query_log_store", "query_log_ids", "query_log_redactions"]
    );
    assert!(!root.path().join("telemetry").join(FILE).exists());
    assert_eq!(aside(root.path()), Vec::<String>::new());
    // The next start reads the part it made.
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Read);
}

/// 2: a file of four parts gets the part in place by its step: the file keeps its inode, nothing
/// goes aside, and every row of the other parts stays. Break: read a missing row of the part as
/// damage, so the start salvages.
#[test]
fn a_state_file_of_four_parts_gets_the_part_in_place() {
    let root = tempfile::tempdir().unwrap();
    four_parts(root.path());
    assert_eq!(version(root.path()), 0);
    let before = other_rows(root.path());
    assert!(
        before
            .iter()
            .any(|(table, rows)| table == "times" && !rows.is_empty())
    );
    let inode = std::fs::metadata(root.path().join(FILE)).unwrap().ino();
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Made);
    assert_eq!(version(root.path()), 1);
    assert_eq!(other_rows(root.path()), before);
    assert_eq!(
        std::fs::metadata(root.path().join(FILE)).unwrap().ino(),
        inode
    );
    assert_eq!(aside(root.path()), Vec::<String>::new());
}

/// 3: a damaged page of the records makes the part come back empty in a new file, with the
/// accounts, the ledger and the witness copied, and the old file aside. Break: the rule `Refuses`,
/// which leaves the file and refuses.
#[test]
fn a_damaged_page_of_the_query_log_comes_back_empty() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    let copied = [Part::Auth, Part::Control, Part::Serials];
    let before = rows_of_parts(root.path(), &copied);
    raw(root.path())
        .execute_batch(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400)
             INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             SELECT i, 0, i, 'name', 1, 'needle-of-the-records-' || printf('%0200d', i), NULL
             FROM n;",
        )
        .unwrap();
    let path = root.path().join(FILE);
    let mut bytes = std::fs::read(&path).unwrap();
    let page = page_holding(&bytes, 2, b"needle-of-the-records-");
    bytes[page * 4096..(page + 1) * 4096].fill(0x5a);
    std::fs::write(&path, bytes).unwrap();
    let found = found(root.path()).unwrap();
    assert!(
        matches!(&found, QueryLogFound::Damaged { moved, .. } if !moved.is_empty()),
        "{found:?}"
    );
    assert!(found.remade());
    assert!(aside(root.path()).contains(&"state.sqlite.damaged".to_owned()));
    assert_eq!(version(root.path()), 1);
    assert!(
        log_rows(root.path())
            .iter()
            .all(|(_, rows)| rows.is_empty())
    );
    assert_eq!(rows_of_parts(root.path(), &copied), before);
}

/// 4: a record whose name of who asked is not text passes the checks of SQLite and of the
/// structure, and step 8 judges it: the part comes back empty, and the problem names its table.
/// Break: skip the judge of a record at step 8.
#[test]
fn a_record_of_the_query_log_whose_who_is_not_text_comes_back_empty() {
    let root = tempfile::tempdir().unwrap();
    found(root.path()).unwrap();
    logged(root.path());
    raw(root.path())
        .execute(
            "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             VALUES (8, 0, 5, 'name', 3, CAST(x'c328ff' AS TEXT), NULL)",
            [],
        )
        .unwrap();
    let path = root.path().join(FILE);
    let connection = raw(root.path());
    for table in Part::QueryLog.tables() {
        let said: String = connection
            .query_row(&format!("PRAGMA integrity_check({table})"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(said, "ok", "{table}");
    }
    assert_eq!(
        super::check::structure(
            &connection,
            &path,
            Part::QueryLog,
            ::query_log::part::MIGRATIONS
        )
        .unwrap(),
        Ok(())
    );
    drop(connection);
    let found = found(root.path()).unwrap();
    assert!(
        matches!(&found, QueryLogFound::Damaged { problem, .. }
            if problem.contains("query_log_redactions")),
        "{found:?}"
    );
    assert!(
        log_rows(root.path())
            .iter()
            .all(|(_, rows)| rows.is_empty())
    );
}

/// 5: a part past the build is damage of the part, which comes back empty at version 1. Break: the
/// rule `Later::Refuses`, which refuses the start.
#[test]
fn a_part_of_the_query_log_past_the_build_comes_back_empty() {
    let root = tempfile::tempdir().unwrap();
    found(root.path()).unwrap();
    logged(root.path());
    raw(root.path())
        .execute(
            "UPDATE schema_parts SET version = 99 WHERE part = 'query_log'",
            [],
        )
        .unwrap();
    let found = found(root.path()).unwrap();
    assert!(matches!(found, QueryLogFound::Damaged { .. }), "{found:?}");
    assert_eq!(version(root.path()), 1);
    assert!(
        log_rows(root.path())
            .iter()
            .all(|(_, rows)| rows.is_empty())
    );
}

/// 6 and 29: a salvage for the times copies the part whole: its store row, its reserved end and
/// each record, a record whose list of deleted files does not read too, and the step reads it.
/// The same record passes step 8 of a start with no salvage. Breaks: make the part by its steps in
/// every salvage; judge a list that does not read as a broken record.
#[test]
fn a_salvage_for_another_part_keeps_the_query_log_whole() {
    let root = tempfile::tempdir().unwrap();
    written(root.path());
    logged(root.path());
    raw(root.path())
        .execute(
            "UPDATE query_log_redactions SET deleted = 'not json' WHERE request = 0",
            [],
        )
        .unwrap();
    let before = log_rows(root.path());
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Read);
    assert_eq!(log_rows(root.path()), before);
    unchecked(root.path(), "UPDATE times SET off = 2");
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Read);
    assert!(aside(root.path()).contains(&"state.sqlite.damaged".to_owned()));
    assert_eq!(log_rows(root.path()), before);
}

/// The images of a `-wal`: cut at the end of each frame that commits, one frame into the last
/// transaction, and inside the last frame. Gives each cut length.
fn cuts(log: &[u8]) -> Vec<usize> {
    let page = usize::try_from(u32::from_be_bytes(log[8..12].try_into().unwrap())).unwrap();
    let frame = 24 + page;
    let frames = (log.len() - 32) / frame;
    let commits: Vec<usize> = (0..frames)
        .filter(|at| {
            let header = 32 + at * frame;
            log[header + 4..header + 8] != [0; 4]
        })
        .collect();
    assert!(!commits.is_empty(), "the log holds no commit");
    let end = |at: usize| 32 + (at + 1) * frame;
    let mut cuts = vec![32];
    cuts.extend(commits.iter().map(|at| end(*at)));
    let last = *commits.last().unwrap();
    let before = commits.iter().rev().nth(1).map_or(0, |at| at + 1);
    if last > before {
        cuts.push(end(before));
    }
    cuts.push(end(last) - page / 2);
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// 7: a crash inside the start of a file of four parts, after the step of the part and before the
/// close, at each cut of its `-wal`: the next start runs the step again or reads it, with no
/// salvage, the file keeps its inode, and every other row stays. Break: the step in two
/// transactions, so a cut between them leaves tables with no row and the next start salvages.
#[test]
fn a_crash_in_the_step_of_the_part_runs_it_again_with_no_salvage() {
    let root = tempfile::tempdir().unwrap();
    four_parts(root.path());
    let before = other_rows(root.path());
    let images = tempfile::tempdir().unwrap();
    let kept = images.path().to_path_buf();
    hooks::after_the_steps(move |path| {
        std::fs::copy(path, kept.join("file")).unwrap();
        let mut log = path.as_os_str().to_owned();
        log.push("-wal");
        std::fs::copy(log, kept.join("wal")).unwrap();
    });
    found(root.path()).unwrap();
    let file = std::fs::read(images.path().join("file")).unwrap();
    let log = std::fs::read(images.path().join("wal")).unwrap();
    let cuts = cuts(&log);
    assert!(cuts.len() >= 3, "{cuts:?}");
    for cut in cuts {
        let image = tempfile::tempdir().unwrap();
        std::fs::write(image.path().join(FILE), &file).unwrap();
        std::fs::write(image.path().join("state.sqlite-wal"), &log[..cut]).unwrap();
        let inode = std::fs::metadata(image.path().join(FILE)).unwrap().ino();
        let found = found(image.path()).unwrap();
        assert!(
            matches!(found, QueryLogFound::Made | QueryLogFound::Read),
            "{cut}: {found:?}"
        );
        assert_eq!(aside(image.path()), Vec::<String>::new(), "{cut}");
        assert_eq!(
            std::fs::metadata(image.path().join(FILE)).unwrap().ino(),
            inode,
            "{cut}"
        );
        assert_eq!(version(image.path()), 1, "{cut}");
        assert_eq!(other_rows(image.path()), before, "{cut}");
    }
}

/// The log of this thread from here on, at the info level and above, kept in memory, until the
/// guard drops.
fn captured() -> (
    tracing::subscriber::DefaultGuard,
    std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
) {
    #[derive(Clone, Default)]
    struct Kept(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    (tracing::subscriber::set_default(subscriber), kept.0)
}

/// 8: the file of the part of an earlier build in the tree of the log is never read: the start
/// warns once, the file keeps each byte with no side file, and the part of the state file holds no
/// reservation. The control: a start with no such file says nothing of it. Break: no warning, or
/// a read of the old file.
#[test]
fn a_part_file_of_an_older_build_in_the_tree_is_never_read() {
    let words = "this file holds the part of the query log of an earlier build";
    let root = tempfile::tempdir().unwrap();
    {
        let (_guard, log) = captured();
        found(root.path()).unwrap();
        let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(!text.contains(words), "{text}");
    }
    let tree = root.path().join("telemetry");
    std::fs::create_dir(&tree).unwrap();
    let older = tree.join(FILE);
    Connection::open(&older)
        .unwrap()
        .execute_batch(
            "CREATE TABLE query_log_ids (one INTEGER PRIMARY KEY, reserved INTEGER NOT NULL);
             INSERT INTO query_log_ids VALUES (1, 5000);",
        )
        .unwrap();
    let bytes = std::fs::read(&older).unwrap();
    let (_guard, log) = captured();
    assert_eq!(found(root.path()).unwrap(), QueryLogFound::Read);
    let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches(words).count(), 1, "{text}");
    assert!(text.contains(&older.display().to_string()), "{text}");
    assert_eq!(std::fs::read(&older).unwrap(), bytes);
    let mut names: Vec<_> = std::fs::read_dir(&tree)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, [FILE]);
    let ids: Vec<(String, Vec<Vec<Value>>)> = log_rows(root.path())
        .into_iter()
        .filter(|(table, _)| table == "query_log_ids")
        .collect();
    assert_eq!(ids, [("query_log_ids".to_owned(), Vec::new())]);
}

/// 17b: a root that shows that a state file stood, with none now, lost its part: the step says
/// `Lost`, which the log takes as a part made again. The control: a first start says `Made`.
/// Break: give `Made` for a lost file.
#[test]
fn a_lost_state_file_says_lost_to_the_log() {
    let root = tempfile::tempdir().unwrap();
    let current = root.path().join("generations").join("current");
    std::fs::create_dir_all(current.parent().unwrap()).unwrap();
    std::fs::write(&current, "1\n").unwrap();
    let found = found(root.path()).unwrap();
    assert!(matches!(found, QueryLogFound::Lost { .. }), "{found:?}");
    assert!(found.remade());
    assert!(!QueryLogFound::Made.remade() && !QueryLogFound::Read.remade());
}

/// A database of the part alone at `path`, with its row in `schema_parts`, and a record whose name
/// of who asked is not text.
fn bad_copy(path: &Path) {
    let connection = sqlite_base::part::make(path).unwrap();
    sqlite_base::part::migrate_part(
        &connection,
        path,
        Part::QueryLog,
        ::query_log::part::MIGRATIONS,
    )
    .unwrap();
    connection
        .execute(
            "INSERT INTO query_log_redactions (job, request, at, column_name, rows, who, deleted)
             VALUES (8, 0, 5, 'name', 3, CAST(x'c328ff' AS TEXT), NULL)",
            [],
        )
        .unwrap();
}

/// 28: the check of the rows reads through the schema that it is given: the record that does not
/// read is in the attached copy, and nothing is wrong in `main`. Break: a read text that names
/// `main`.
#[test]
fn the_check_of_the_part_reads_through_the_schema_it_is_given() {
    let root = tempfile::tempdir().unwrap();
    found(root.path()).unwrap();
    let copy = root.path().join("copy.sqlite");
    bad_copy(&copy);
    let path = root.path().join(FILE);
    let connection = raw(root.path());
    connection
        .execute("ATTACH DATABASE ?1 AS copy", [copy.to_str().unwrap()])
        .unwrap();
    let problem = rows_read(&connection, &path, "copy").unwrap().unwrap_err();
    assert!(problem.contains("query_log_redactions"), "{problem}");
    assert_eq!(rows_read(&connection, &path, "main").unwrap(), Ok(()));
}

/// 28b: the check passes where the part is not made yet: a file of four parts, and an attached
/// copy with `schema_parts` and no row of the part, and no table of it. A read of a table of the
/// part would fail on a missing table. Break: no gate on the version.
#[test]
fn the_check_of_the_part_passes_where_the_part_is_not_made() {
    let root = tempfile::tempdir().unwrap();
    four_parts(root.path());
    let copy = root.path().join("copy.sqlite");
    let made = sqlite_base::part::make(&copy).unwrap();
    sqlite_base::part::migrate_part(
        &made,
        &copy,
        Part::RecordTimes,
        crate::record_times::MIGRATIONS,
    )
    .unwrap();
    drop(made);
    let path = root.path().join(FILE);
    let connection = raw(root.path());
    connection
        .execute("ATTACH DATABASE ?1 AS copy", [copy.to_str().unwrap()])
        .unwrap();
    assert_eq!(rows_read(&connection, &path, "main").unwrap(), Ok(()));
    assert_eq!(rows_read(&connection, &path, "copy").unwrap(), Ok(()));
}

/// 23b: a copy of the part that fails for a cause that is no damage, here a new file that holds the
/// part already, is an error of its own, never a part that does not read, so a restore never
/// refuses it with the words of damage. Break: map every error of the copy to a part that does not
/// read.
#[test]
fn a_failed_copy_of_the_part_of_the_node_is_not_damage() {
    let node = tempfile::tempdir().unwrap();
    found(node.path()).unwrap();
    logged(node.path());
    let new = tempfile::tempdir().unwrap();
    found(new.path()).unwrap();
    let path = new.path().join(FILE);
    let connection = Connection::open(&path).unwrap();
    let how = super::query_log::QueryLogHow::Copied {
        from: node.path().join(FILE),
        source: crate::part_copy::Source::Whole,
    };
    let made = super::query_log::made(&connection, &path, &how, super::query_log::Unread::Left);
    let error = made.unwrap_err();
    let said = error.to_string();
    assert!(
        matches!(
            error,
            StateFileError::Store(crate::error::StoreError::Failed { .. })
        ),
        "{said}"
    );
    assert!(
        said.contains("the copy of the part query_log failed") && !said.contains("does not read"),
        "{said}"
    );
}
