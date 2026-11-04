//! The bytes that a redaction clears (ADR-324): its values, and the pages that it frees, zeroed in
//! its commit. Each test reads the bytes of an online backup or of the file, rather than the rows
//! alone, because a row that reads as cleared says nothing about the free pages of the file.
//!
//! What is claimed is that no free page holds a cleared value. A page still in use can keep a copy
//! in its unused space, where SQLite rebuilt the page or reused a free one, so a marker found there
//! is allowed (ADR-324 point 6), and the tests say so where they meet one.
//!
//! The markers are words that nothing else in the file holds, one for each column and row.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::IpAddr;

use super::gate::{Gate, Point};
use super::scrub::Redacting;
use super::*;

/// How long a test waits for the writer. Only a hung test meets it.
const OUTER: Duration = Duration::from_secs(60);

/// The columns that a redaction of `name` clears, by the word of their marker.
const NAME_COLUMNS: &[&str] = &["name", "rule", "blockname", "chain", "upstream", "path"];

/// The columns that a redaction of `client` clears, by the word of their marker.
const CLIENT_COLUMNS: &[&str] = &["clientname", "clientgroup"];

/// The column that no redaction clears.
const KEPT: &str = "kept";

/// The marker of `column` in row `row`: lower case, because the writer folds a name.
fn marker(column: &str, row: usize) -> String {
    format!("zq{column}w{row:05}vx")
}

/// A row that holds a marker in each column. A long one has a path of about 6 KiB, which does not
/// fit in a page, so its end, with the marker, sits in an overflow page.
fn marked(at: i64, row: usize, long: bool) -> QueryRow {
    let filler = if long {
        "s".repeat(6000)
    } else {
        String::new()
    };
    QueryRow {
        client: Some(IpAddr::from([192, 0, 2, 1])),
        client_name: Some(marker("clientname", row)),
        client_group: Some(marker("clientgroup", row)),
        name: Some(format!("{}.example.", marker("name", row))),
        upstream: Some(marker("upstream", row)),
        block_list: Some(marker(KEPT, row)),
        block_rule: Some(marker("rule", row)),
        block_name: Some(marker("blockname", row)),
        chain: Some(format!("[\"{}\"]", marker("chain", row))),
        path: Some(format!(
            "[{{\"zone\":\"{filler}{}\"}}]",
            marker("path", row)
        )),
        answers: 1,
        ..QueryRow::new(at, 1, 0, Source::Forwarded)
    }
}

/// Whether `bytes` holds `marker`.
fn in_bytes(bytes: &[u8], marker: &str) -> bool {
    bytes
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
}

/// The file beside the database with `suffix`, as bytes. Empty where it is not there.
fn beside(path: &Path, suffix: &str) -> Vec<u8> {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    std::fs::read(PathBuf::from(name)).unwrap_or_default()
}

/// The main file, its write-ahead log and its shared memory, each read whole.
fn files(path: &Path) -> [Vec<u8>; 3] {
    [
        std::fs::read(path).unwrap(),
        beside(path, "-wal"),
        beside(path, "-shm"),
    ]
}

/// Whether any of the files of the database holds `marker`.
fn files_hold(path: &Path, marker: &str) -> bool {
    files(path).iter().any(|bytes| in_bytes(bytes, marker))
}

/// A number from a pragma.
fn number(connection: &Connection, name: &str) -> u64 {
    connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
        .map(|value| u64::try_from(value).unwrap())
        .unwrap()
}

/// The pages of the database that are in use: every page of a tree, its overflow pages included,
/// by `dbstat`, the first page, and the pointer-map pages. Every other page is free.
fn pages_in_use(connection: &Connection) -> BTreeSet<u64> {
    let mut pages: BTreeSet<u64> = connection
        .prepare("SELECT pageno FROM dbstat")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .map(|page| u64::try_from(page.unwrap()).unwrap())
        .collect();
    pages.insert(1);
    if number(connection, "auto_vacuum") != 0 {
        // From page 2, one pointer-map page for each usable page / 5 pages after it.
        let every = number(connection, "page_size") / 5 + 1;
        let mut page = 2;
        while page <= number(connection, "page_count") {
            pages.insert(page);
            page += every;
        }
    }
    pages
}

/// The pages of a file of pages of `page_size` bytes where `marker` starts.
fn pages_holding(bytes: &[u8], marker: &str, page_size: u64) -> Vec<u64> {
    bytes
        .windows(marker.len())
        .enumerate()
        .filter(|(_, window)| *window == marker.as_bytes())
        .map(|(at, _)| at as u64 / page_size + 1)
        .collect()
}

/// An online backup of the database now, as the backup takes one.
struct Copy {
    bytes: Vec<u8>,
    free: u64,
    in_use: BTreeSet<u64>,
    page_size: u64,
    /// The rows of the copy that still hold a value of `name` or of `client_name`.
    named: (i64, i64),
}

impl Copy {
    /// The free pages of the copy that hold `marker`: none is the claim.
    fn free_pages_holding(&self, marker: &str) -> Vec<u64> {
        pages_holding(&self.bytes, marker, self.page_size)
            .into_iter()
            .filter(|page| !self.in_use.contains(page))
            .collect()
    }
}

fn copy_now(path: &Path) -> Copy {
    let place = tempfile::tempdir().unwrap();
    let copy = place.path().join("copy.sqlite");
    crate::backup::online_backup(path, &copy).unwrap();
    let connection = Connection::open(&copy).unwrap();
    let named = connection
        .query_row(
            "SELECT count(name), count(client_name) FROM queries",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    Copy {
        bytes: std::fs::read(&copy).unwrap(),
        free: number(&connection, "freelist_count"),
        in_use: pages_in_use(&connection),
        page_size: number(&connection, "page_size"),
        named,
    }
}

/// Fold and cut the write-ahead log from a connection of the test, so the rows are in the file. A
/// pass of the writer can hold the log for a moment, so it tries again.
fn fold_in(path: &Path) {
    let connection = Connection::open(path).unwrap();
    let stop = Instant::now() + OUTER;
    loop {
        let busy: i64 = connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .unwrap();
        if busy == 0 {
            return;
        }
        assert!(
            Instant::now() < stop,
            "the test could not fold the write-ahead log in"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A connection opened as the writer opens one, with no writer thread.
fn writer_at(path: &Path) -> Connection {
    open_committing_with(
        path,
        Durability::Relaxed,
        Freed::ZeroedInPlace,
        MIGRATIONS,
        &Steps {
            prepare: &|_, _| Ok(()),
            commit: &|commit| commit(),
        },
    )
    .unwrap()
}

/// What may be written: every column.
fn everything() -> Privacy {
    let privacy = Privacy::default();
    privacy.set(true, true);
    privacy
}

/// Write `rows` on `connection`, as the writer does.
fn write(connection: &Connection, rows: &[QueryRow]) {
    write_batch(connection, rows, &everything(), &Live::default()).unwrap();
}

/// A store under `state_root` whose writer runs, with every column written.
fn started(state_root: &Path) -> Telemetry {
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry.store.reload(Retention::default(), true, true);
    telemetry
}

/// Record `rows` marked rows and wait until the writer has written them all.
fn record(telemetry: &Telemetry, rows: std::ops::Range<usize>, long: bool) {
    let last = rows.end;
    for row in rows {
        telemetry.log.record(marked(now_millis(), row, long));
    }
    let reader = telemetry.store.reader().unwrap();
    let stop = Instant::now() + OUTER;
    while reader.count().unwrap() < last as u64 {
        assert!(Instant::now() < stop, "the writer did not write the rows");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A redaction of `column` on a thread of its own, and where its answer comes.
fn redact_aside(
    log: &QueryLog,
    column: Column,
) -> std::sync::mpsc::Receiver<Result<usize, StoreError>> {
    let (done, answer) = std::sync::mpsc::channel();
    let log = log.clone();
    std::thread::spawn(move || {
        let _ = done.send(log.redact(column, true, "alice", now_millis()));
    });
    answer
}

/// A redaction through the writer: at its commit, an online backup holds no row with a cleared
/// value, and no free page that holds one, while the pages that it freed are still free in it. A
/// marker in a page in use is allowed (ADR-324 point 6). The markers of the other columns stay, so
/// the reads look at the right bytes.
fn a_redaction_leaves_no_byte(column: Column, cleared: &[&str], kept: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let path = telemetry.store.path().to_path_buf();
    // Half folded into the file, and half in the write-ahead log.
    record(&telemetry, 0..20, true);
    fold_in(&path);
    record(&telemetry, 20..40, true);
    for row in [0, 39] {
        for word in cleared.iter().chain(kept) {
            assert!(
                files_hold(&path, &marker(word, row)),
                "no {word} of row {row} before"
            );
        }
    }
    assert!(in_bytes(&files(&path)[0], &marker("path", 0)), "the file");
    assert!(in_bytes(&files(&path)[1], &marker("path", 39)), "the log");

    let redacted = Gate::hold(dir.path(), Point::Redacted).unwrap();
    let answer = redact_aside(&telemetry.log, column);
    assert!(redacted.reached(OUTER), "the redaction never committed");

    let copy = copy_now(&path);
    assert!(
        copy.free > 0,
        "the pages that the redaction freed are not free in the copy"
    );
    let cleared_column = if column == Column::Name {
        copy.named.0
    } else {
        copy.named.1
    };
    assert_eq!(cleared_column, 0, "a row of the copy keeps a cleared value");
    for row in 0..40 {
        for word in cleared {
            let found = copy.free_pages_holding(&marker(word, row));
            assert!(
                found.is_empty(),
                "free pages {found:?} of the copy at the commit hold the {word} of row {row}"
            );
        }
        for word in kept {
            assert!(
                in_bytes(&copy.bytes, &marker(word, row)),
                "the copy lost a {word}"
            );
        }
    }

    drop(redacted);
    assert_eq!(answer.recv_timeout(OUTER).unwrap().unwrap(), 40);
}

/// Break: no `Redacting` (the redaction runs at `FAST`), and the copy holds the path in its freed
/// overflow page.
#[test]
fn a_redaction_of_names_leaves_no_byte_of_what_it_cleared() {
    let mut kept = vec![KEPT];
    kept.extend(CLIENT_COLUMNS);
    a_redaction_leaves_no_byte(Column::Name, NAME_COLUMNS, &kept);
}

/// The same for the columns of a client. They are short and sit in the pages of the rows, which stay
/// in use, so this guards the values and the free pages, and no break of the zeroing alone fails it:
/// `a_prune_zeroes_a_row_in_a_page_that_stays` guards `FAST`.
#[test]
fn a_redaction_of_clients_leaves_no_byte_of_what_it_cleared() {
    let mut kept = vec![KEPT];
    kept.extend(NAME_COLUMNS);
    a_redaction_leaves_no_byte(Column::Client, CLIENT_COLUMNS, &kept);
}

/// A prune zeroes the row it removes from a page that stays in use, with no redaction and no scrub
/// after it: the writer opens with `secure_delete = FAST`. Break: `Freed::Left` in the open of the
/// writer, and the middle row stays in the free space of its page.
#[test]
fn a_prune_zeroes_a_row_in_a_page_that_stays() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let old = now_millis() - 40 * 24 * HOUR_MS;
    write(
        &connection,
        &[
            marked(now_millis(), 0, false),
            marked(old, 1, false),
            marked(now_millis(), 2, false),
        ],
    );
    fold_in(&path);
    assert!(
        files_hold(&path, &marker("name", 1)),
        "the row is not in the file"
    );

    prune(&connection, Retention::default(), &path);
    fold_in(&path);
    let [file, _, _] = files(&path);
    assert!(in_bytes(&file, &marker("name", 0)) && in_bytes(&file, &marker("name", 2)));
    for word in NAME_COLUMNS.iter().chain(CLIENT_COLUMNS).chain(&[KEPT]) {
        assert!(
            !in_bytes(&file, &marker(word, 1)),
            "the pruned {word} stays in its page"
        );
    }
}

/// The guard of a redaction sets `secure_delete = ON` and `synchronous = FULL`, and sets back what
/// the writer had when it goes, after a begin that fails too. Settings only: a power failure is not
/// something a test makes. Breaks: a drop that sets nothing back; a drop that sets `FAST` and
/// `NORMAL` whatever the writer had.
#[test]
fn the_guard_sets_the_writer_back() {
    let dir = tempfile::tempdir().unwrap();
    let connection = writer_at(&dir.path().join(FILE));
    let settings = |connection: &Connection| {
        (
            number(connection, "secure_delete"),
            number(connection, "synchronous"),
        )
    };
    // 2 is `FAST` and 1 is `NORMAL`; 1 is `ON` and 2 is `FULL`.
    assert_eq!(settings(&connection), (2, 1));
    {
        let _redacting = Redacting::begin(&connection).unwrap();
        assert_eq!(settings(&connection), (1, 2));
    }
    assert_eq!(settings(&connection), (2, 1));

    // Inside a transaction SQLite refuses the change of `synchronous`, so the begin fails after it
    // set `ON`, and the drop sets `FAST` back.
    connection.execute_batch("BEGIN").unwrap();
    assert!(Redacting::begin(&connection).is_err());
    assert_eq!(number(&connection, "secure_delete"), 2);
    connection.execute_batch("ROLLBACK").unwrap();
    assert_eq!(settings(&connection), (2, 1));

    // A writer that runs at `ON` and `FULL` for every write keeps them after a redaction.
    connection
        .execute_batch("PRAGMA secure_delete = ON; PRAGMA synchronous = FULL;")
        .unwrap();
    drop(Redacting::begin(&connection).unwrap());
    assert_eq!(
        settings(&connection),
        (1, 2),
        "the guard set its own values back"
    );
}
