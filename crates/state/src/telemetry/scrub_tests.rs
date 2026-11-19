//! The bytes that a redaction clears (ADR-324): its values, and the pages that it frees, zeroed in
//! its commit; and after the scrub, no free page and a cut write-ahead log. Each test reads the
//! bytes of the files or of an online backup, rather than the rows alone, because a row that reads
//! as cleared says nothing about the free pages of the file.
//!
//! What is claimed is that no free page and no frame of the log holds a cleared value. A page still
//! in use can keep a copy in its unused space, where SQLite rebuilt the page or reused a free one,
//! so a marker found there is allowed (ADR-324 point 6), and the tests say so where they meet one.
//!
//! The markers are words that nothing else in the file holds, one for each column and row.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::gate::{Gate, Point};
use super::pages::Count;
use super::scrub::{
    CHUNK, Ended, RETRY_AFTER, Redacting, SCRUB_PAGES, Scrub, Stepped, fail_a_chunk, fail_a_read,
    pragma,
};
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

/// The size of the write-ahead log.
fn wal_len(path: &Path) -> usize {
    beside(path, "-wal").len()
}

/// The pages of the database that are in use: every page of a tree, its overflow pages included,
/// by `dbstat`, the first page, and the pointer-map pages. Every other page is free.
pub(crate) fn pages_in_use(connection: &Connection) -> BTreeSet<u64> {
    let mut pages: BTreeSet<u64> = connection
        .prepare("SELECT pageno FROM dbstat")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .map(|page| u64::try_from(page.unwrap()).unwrap())
        .collect();
    pages.insert(1);
    if pragma(connection, "auto_vacuum").unwrap() != 0 {
        // From page 2, one pointer-map page for each usable page / 5 pages after it.
        let every = pragma(connection, "page_size").unwrap() / 5 + 1;
        let mut page = 2;
        while page <= pragma(connection, "page_count").unwrap() {
            pages.insert(page);
            page += every;
        }
    }
    pages
}

/// The pages of a file of pages of `page_size` bytes where `marker` starts.
pub(crate) fn pages_holding(bytes: &[u8], marker: &str, page_size: u64) -> Vec<u64> {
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
        free: pragma(&connection, "freelist_count").unwrap(),
        in_use: pages_in_use(&connection),
        page_size: pragma(&connection, "page_size").unwrap(),
        named,
    }
}

/// Every marker in `bytes`, by the pages where it starts, found in one pass.
fn marker_pages(bytes: &[u8], page_size: u64) -> BTreeMap<String, Vec<u64>> {
    let mut found: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for start in 0..bytes.len().saturating_sub(1) {
        if &bytes[start..start + 2] != b"zq" {
            continue;
        }
        let tail = &bytes[start..bytes.len().min(start + 32)];
        if let Some(end) = tail.windows(2).position(|window| window == b"vx") {
            found
                .entry(String::from_utf8_lossy(&tail[..end + 2]).into_owned())
                .or_default()
                .push(start as u64 / page_size + 1);
        }
    }
    found
}

/// What a scrub that ended claims (ADR-324 point 4): the write-ahead log is cut, no page is free,
/// and each copy of a marker of `markers` that the file still holds sits in a page in use, whose
/// unused space SQLite does not clear (point 6). Gives the number of those copies, which is allowed.
fn assert_scrubbed(path: &Path, markers: &[String]) -> usize {
    assert_eq!(wal_len(path), 0, "the write-ahead log is not cut");
    let connection = Connection::open(path).unwrap();
    assert_eq!(free_pages(&connection), 0, "free pages are left");
    let in_use = pages_in_use(&connection);
    let page_size = pragma(&connection, "page_size").unwrap();
    let found = marker_pages(&std::fs::read(path).unwrap(), page_size);
    let mut kept = 0;
    for marker in markers {
        for page in found.get(marker).into_iter().flatten() {
            assert!(in_use.contains(page), "free page {page} holds {marker}");
            kept += 1;
        }
    }
    kept
}

/// The markers of `words` in `rows`.
fn markers_of(words: &[&str], rows: impl IntoIterator<Item = usize> + Clone) -> Vec<String> {
    words
        .iter()
        .flat_map(|word| rows.clone().into_iter().map(|row| marker(word, row)))
        .collect()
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

fn free_pages(connection: &Connection) -> u64 {
    pragma(connection, "freelist_count").unwrap()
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

/// Steps of `scrub` until it ends, 10 000 at most.
fn scrub_to_the_end(scrub: &mut Scrub, connection: &Connection, path: &Path) -> Ended {
    for _ in 0..10_000 {
        match scrub.step(connection, path) {
            Stepped::Ended(ended) => return ended,
            Stepped::More => {}
            other => panic!("the scrub stopped at {other:?}"),
        }
    }
    panic!("the scrub never ended");
}

/// A store under `state_root` whose writer runs, with every column written, after its start's
/// scrub ended.
fn started(state_root: &Path) -> Telemetry {
    let scrubbed = Gate::hold(state_root, Point::Scrubbed).unwrap();
    let telemetry = TelemetryStore::open(state_root, Retention::default()).unwrap();
    telemetry.store.reload(Retention::default(), true, true);
    assert!(scrubbed.reached(OUTER), "the start's scrub never ended");
    drop(scrubbed);
    // The fold of the writer counts as the pass that is due, so no fold on a snapshot cuts the log
    // of the test for five minutes (ADR-325).
    telemetry.store.fold_now(&telemetry.log).unwrap();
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
/// marker in a page in use is allowed (ADR-324 point 6). After the scrub, the files hold what
/// `assert_scrubbed` claims. The markers of the other columns stay, so the reads look at the right
/// bytes.
fn a_redaction_leaves_no_byte(column: Column, cleared: &[&str], kept: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let path = telemetry.store.path().unwrap().to_path_buf();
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

    let scrubbed = Gate::hold(dir.path(), Point::Scrubbed).unwrap();
    drop(redacted);
    assert_eq!(answer.recv_timeout(OUTER).unwrap().unwrap(), 40);
    assert!(scrubbed.reached(OUTER), "the scrub never ended");
    assert_scrubbed(&path, &markers_of(cleared, 0..40));
}

/// Breaks: no `Redacting` (the redaction runs at `FAST`), and a free page of the copy holds the
/// path; no chunk in the scrub, and it never ends; no checkpoint in it, and the log is not cut.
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

/// What a prune frees to the free list keeps its bytes under `FAST`: the overflow pages of long
/// paths. A scrub gives them back, so no free page holds them after. Breaks: no chunk in the step,
/// and the scrub never ends; the pragma stepped once, and a chunk frees one page.
#[test]
fn a_scrub_gives_back_what_the_prune_left() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let old = now_millis() - 40 * 24 * HOUR_MS;
    // A fifth pruned, so the file is not mostly free and the prune gives nothing back itself.
    let rows: Vec<QueryRow> = (0..100)
        .map(|row| marked(if row < 20 { old } else { now_millis() }, row, true))
        .collect();
    write(&connection, &rows);
    fold_in(&path);
    prune(&connection, Retention::default(), &path);
    fold_in(&path);
    assert!(free_pages(&connection) > CHUNK, "too few free pages");
    assert!(
        files_hold(&path, &marker("path", 0)),
        "the freed overflow page lost the path before the scrub"
    );

    // One step gives back one whole chunk: the pragma is stepped to its end (review CA-02).
    let free = free_pages(&connection);
    let mut scrub = Scrub::owed_at_start();
    assert_eq!(scrub.step(&connection, &path), Stepped::More);
    assert_eq!(free_pages(&connection), free - CHUNK);
    assert_eq!(
        scrub_to_the_end(&mut scrub, &connection, &path),
        Ended::Complete
    );
    assert_eq!(free_pages(&connection), 0);
    assert_scrubbed(&path, &markers_of(&["path"], 0..20));
    assert!(
        files_hold(&path, &marker("path", 99)),
        "a kept row lost its path"
    );
    assert_eq!(
        scrub.step(&connection, &path),
        Stepped::Idle,
        "an ended scrub runs on"
    );
}

/// A file with free pages: 100 long rows, and the first `deleted` removed by SQL.
fn with_free_pages(path: &Path, deleted: usize) -> Connection {
    let connection = writer_at(path);
    let rows: Vec<QueryRow> = (0..100)
        .map(|row| marked(now_millis(), row, true))
        .collect();
    write(&connection, &rows);
    connection
        .execute(
            "DELETE FROM queries WHERE id <= ?1",
            params![deleted as i64],
        )
        .unwrap();
    connection
}

/// While a reader holds the write-ahead log, the scrub moves no page: each step folds the log
/// alone, so the log and the free list stay as they were, and the size prune has no frame of the
/// scrub to count (plan pass SD-P-003). Once the reader ends, the scrub goes on and ends. Break: no
/// checkpoint before the chunk, and the free list falls.
#[test]
fn a_held_log_moves_no_page() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 60);
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .unwrap();

    let free = free_pages(&connection);
    let log = wal_len(&path);
    assert!(free > 0);
    let mut scrub = Scrub::owed_at_start();
    for _ in 0..50 {
        assert_eq!(scrub.step(&connection, &path), Stepped::Held);
    }
    assert_eq!(free_pages(&connection), free, "a held scrub moved pages");
    assert_eq!(wal_len(&path), log, "a held scrub grew the log");

    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(
        scrub_to_the_end(&mut scrub, &connection, &path),
        Ended::Complete
    );
    assert_eq!(free_pages(&connection), 0);
    assert_eq!(wal_len(&path), 0);
}

/// A step that fails keeps the debt, and the next one waits the delay rather than spinning on a full
/// disk. Breaks: the debt dropped at a failure, and the scrub never ends; no delay, and the step
/// right after runs.
#[test]
fn a_failed_chunk_keeps_the_debt_and_waits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 60);
    let free = free_pages(&connection);

    fail_a_chunk::set(1);
    let mut scrub = Scrub::owed_at_start();
    assert_eq!(scrub.step(&connection, &path), Stepped::Failed);
    assert_eq!(
        scrub.step(&connection, &path),
        Stepped::Idle,
        "no wait after a failure"
    );
    assert_eq!(free_pages(&connection), free, "a failed chunk moved pages");
    assert!(scrub.owed(), "a failure dropped the debt");

    std::thread::sleep(RETRY_AFTER + Duration::from_millis(50));
    assert_eq!(
        scrub_to_the_end(&mut scrub, &connection, &path),
        Ended::Complete
    );
}

/// A pragma that cannot be read is an error, never 0: a free list read as 0 would end a scrub as
/// complete (plan pass SD-P-005). Break: an error read as 0.
#[test]
fn a_pragma_that_cannot_be_read_is_an_error() {
    let connection = Connection::open_in_memory().unwrap();
    assert!(matches!(
        pragma(&connection, "no_such_pragma"),
        Err(StoreError::Failed {
            operation: "reading the pages of the query log",
            ..
        })
    ));
    assert_eq!(pragma(&connection, "freelist_count").unwrap(), 0);
}

/// The counters that a recorder of the test saw, by name and labels.
#[derive(Default)]
struct Counted {
    counts: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
}

impl Counted {
    fn of(&self, key: &str) -> u64 {
        self.counts
            .lock()
            .unwrap()
            .get(key)
            .map_or(0, |count| count.load(Ordering::SeqCst))
    }
}

impl metrics::Recorder for Counted {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}={}", label.key(), label.value()))
            .collect();
        let name = format!("{}{{{}}}", key.name(), labels.join(","));
        let mut counts = self.counts.lock().unwrap();
        metrics::Counter::from_arc(Arc::clone(counts.entry(name).or_default()))
    }

    fn register_gauge(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        // A gauge is kept as the bits of its last value, under its name.
        let name = key.name().to_string();
        let mut counts = self.counts.lock().unwrap();
        metrics::Gauge::from_arc(Arc::new(GaugeOf(Arc::clone(
            counts.entry(name).or_default(),
        ))))
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// A gauge that keeps its value, as a whole number, where the counters are.
struct GaugeOf(Arc<AtomicU64>);

impl metrics::GaugeFn for GaugeOf {
    fn increment(&self, value: f64) {
        self.set(f64::from(u32::try_from(self.0.load(Ordering::SeqCst)).unwrap()) + value);
    }

    fn decrement(&self, value: f64) {
        self.set(f64::from(u32::try_from(self.0.load(Ordering::SeqCst)).unwrap()) - value);
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the gauges of the scrub are 0 and 1"
    )]
    fn set(&self, value: f64) {
        self.0.store(value as u64, Ordering::SeqCst);
    }
}

/// A file made without auto-vacuum cannot give its free pages back, so its scrub ends `Limited`,
/// counted so, and the bytes in its free pages stay: the limit is real, and said. A scrub that ends
/// `Complete` is counted so, and the gauge reads 0 at the end. Break: `Limited` reported as
/// `Complete`.
#[test]
fn a_file_without_auto_vacuum_ends_limited_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    connection
        .execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")
        .unwrap();
    assert_eq!(pragma(&connection, "auto_vacuum").unwrap(), 0);
    let rows: Vec<QueryRow> = (0..50).map(|row| marked(now_millis(), row, true)).collect();
    write(&connection, &rows);
    connection
        .execute("DELETE FROM queries WHERE id <= 30", [])
        .unwrap();
    fold_in(&path);
    assert!(free_pages(&connection) > 0);

    let counted = Counted::default();
    let ended = metrics::with_local_recorder(&counted, || {
        let mut scrub = Scrub::owed_at_start();
        let ended = scrub_to_the_end(&mut scrub, &connection, &path);
        assert_eq!(counted.of(names::SCRUB_PENDING), 0);
        ended
    });
    assert_eq!(ended, Ended::Limited);
    assert_eq!(counted.of("dns_querylog_scrubs_total{outcome=limited}"), 1);
    assert_eq!(counted.of("dns_querylog_scrubs_total{outcome=complete}"), 0);
    assert!(
        files_hold(&path, &marker("path", 0)),
        "the free pages of a file without auto-vacuum lost their bytes, so the limit is not real"
    );

    // And the same counter says `complete` for a file with auto-vacuum.
    let other = tempfile::tempdir().unwrap();
    let other_path = other.path().join(FILE);
    let connection = with_free_pages(&other_path, 30);
    metrics::with_local_recorder(&counted, || {
        let mut scrub = Scrub::owed_at_start();
        scrub_to_the_end(&mut scrub, &connection, &other_path);
    });
    assert_eq!(counted.of("dns_querylog_scrubs_total{outcome=complete}"), 1);
}

/// A redaction whose transaction fails changes no row and records nothing, and still owes a scrub,
/// which cuts the write-ahead log that its rolled-back frames grew. The failure comes at the last
/// row, after the changed pages spilled into the log. Break: a debt only after a redaction that
/// committed, and the scrub never comes.
#[test]
fn a_failed_redaction_changes_nothing_and_folds_its_log() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let path = telemetry.store.path().unwrap().to_path_buf();
    record(&telemetry, 0..1000, true);
    fold_in(&path);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER fail_last BEFORE UPDATE ON queries
             WHEN OLD.id = (SELECT MAX(id) FROM queries)
             BEGIN SELECT RAISE(ABORT, 'a test fails the redaction'); END;",
        )
        .unwrap();

    let redacted = Gate::hold(dir.path(), Point::Redacted).unwrap();
    let answer = redact_aside(&telemetry.log, Column::Name);
    assert!(redacted.reached(OUTER));
    assert!(
        wal_len(&path) > 1 << 20,
        "the failed redaction did not spill into the log, so this tests nothing: {}",
        wal_len(&path)
    );
    let scrubbed = Gate::hold(dir.path(), Point::Scrubbed).unwrap();
    drop(redacted);
    assert!(answer.recv_timeout(OUTER).unwrap().is_err());
    assert!(scrubbed.reached(OUTER), "a failed redaction owed no scrub");
    assert_eq!(wal_len(&path), 0);

    let connection = Connection::open(&path).unwrap();
    let named: i64 = connection
        .query_row(
            "SELECT count(*) FROM queries WHERE name IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(named, 1000, "a failed redaction cleared rows");
    let recorded: i64 = connection
        .query_row("SELECT count(*) FROM redactions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(recorded, 0, "a failed redaction was recorded");
    drop(scrubbed);
}

/// The answer of a redaction comes before its scrub ends: it says that the values are cleared, and
/// the scrub follows (plan pass SD-P-001). Break: the scrub before the answer, which then waits for
/// the gate in the scrub.
#[test]
fn the_answer_comes_before_the_scrub_ends() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    record(&telemetry, 0..40, true);
    let chunk = Gate::hold(dir.path(), Point::ScrubChunk).unwrap();
    let answer = redact_aside(&telemetry.log, Column::Name);
    assert_eq!(
        answer
            .recv_timeout(Duration::from_secs(20))
            .expect("the answer waited for the scrub")
            .unwrap(),
        40
    );
    assert!(
        chunk.reached(OUTER),
        "the redaction owed no scrub with pages to give back"
    );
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
            pragma(connection, "secure_delete").unwrap(),
            pragma(connection, "synchronous").unwrap(),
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
    assert_eq!(pragma(&connection, "secure_delete").unwrap(), 2);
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

/// Where the parent test says, in a child process: open the query log and redact its names. The
/// gate across processes holds it after the commit, and the parent kills it there. Run as a test
/// of its own, it does nothing.
#[test]
#[ignore = "a child of a_kill_after_the_commit_keeps_the_redaction"]
fn child_redacts_the_log() {
    if let Some(root) = std::env::var_os(gate::ROOT) {
        let telemetry = TelemetryStore::open(Path::new(&root), Retention::default()).unwrap();
        telemetry.store.reload(Retention::default(), true, true);
        let _ = telemetry
            .log
            .redact(Column::Name, true, "alice", now_millis());
    }
}

/// Where the parent test says, in a child process: open the query log and wait, so its start's
/// scrub runs until the gate across processes holds it.
#[test]
#[ignore = "a child of a_kill_inside_a_chunk_of_the_scrub_is_scrubbed_at_the_next_start"]
fn child_opens_the_log_and_waits() {
    if let Some(root) = std::env::var_os(gate::ROOT) {
        let _telemetry = TelemetryStore::open(Path::new(&root), Retention::default()).unwrap();
        std::thread::sleep(OUTER);
    }
}

/// Run `test` of this file as a child, held by the gate across processes at `point`, and kill it
/// there.
#[cfg(debug_assertions)]
fn kill_a_child_at(test: &str, point: &str, state_root: &Path) {
    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("gate");
    std::fs::write(&file, "").unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("telemetry::scrub_tests::{test}"),
            "--ignored",
            "--test-threads=1",
        ])
        .env(gate::VARIABLE, format!("{point}:{}", file.display()))
        .env(gate::ROOT, state_root)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let reached = gate::reached_marker(&file);
    let began = Instant::now();
    while !reached.exists() && began.elapsed() < OUTER {
        std::thread::sleep(Duration::from_millis(10));
    }
    let running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(reached.exists(), "the child never reached {point}");
    assert!(running, "the child ended at {point}");
}

/// Open the store again after a kill, and wait for its start's scrub.
#[cfg(debug_assertions)]
fn reopened(state_root: &Path) -> Telemetry {
    started(state_root)
}

/// A process killed after the commit of a redaction, before its scrub: the redaction stands, with
/// its record, and the next start scrubs what the old images left in the file and the log. Break:
/// no debt at a start, and the start's scrub never comes.
#[test]
#[cfg(debug_assertions)]
fn a_kill_after_the_commit_keeps_the_redaction() {
    let dir = tempfile::tempdir().unwrap();
    {
        let telemetry = started(dir.path());
        record(&telemetry, 0..30, true);
    }
    let path = dir.path().join(FILE);
    kill_a_child_at("child_redacts_the_log", "redacted", dir.path());
    assert!(
        in_bytes(&files(&path)[0], &marker("path", 0)),
        "the file lost the old image before the start, so this tests nothing"
    );
    assert!(wal_len(&path) > 0, "the commit is not in the log");

    let telemetry = reopened(dir.path());
    let connection = Connection::open(&path).unwrap();
    let named: i64 = connection
        .query_row(
            "SELECT count(*) FROM queries WHERE name IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let recorded: i64 = connection
        .query_row("SELECT count(*) FROM redactions", [], |row| row.get(0))
        .unwrap();
    assert_eq!((named, recorded), (0, 1));
    drop(connection);
    assert_scrubbed(&path, &markers_of(NAME_COLUMNS, 0..30));
    drop(telemetry);
}

/// A process killed inside a chunk of its start's scrub: the next start scrubs again, to the end.
/// Break: no debt at a start.
#[test]
#[cfg(debug_assertions)]
fn a_kill_inside_a_chunk_of_the_scrub_is_scrubbed_at_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    {
        // A fifth deleted, so the open does not give the pages back before the writer starts.
        let connection = with_free_pages(&path, 20);
        fold_in(&path);
        drop(connection);
    }
    kill_a_child_at("child_opens_the_log_and_waits", "scrub-chunk", dir.path());
    // Before any connection opens the file, because the close of the last one folds the log in.
    assert!(
        (0..20).any(|row| files_hold(&path, &marker("path", row))),
        "the killed scrub left no byte to scrub, so this tests nothing"
    );
    assert!(
        free_pages(&Connection::open(&path).unwrap()) > 0,
        "the killed scrub gave every page back"
    );

    let telemetry = reopened(dir.path());
    assert_eq!(free_pages(&Connection::open(&path).unwrap()), 0);
    assert_scrubbed(&path, &markers_of(&["path"], 0..20));
    drop(telemetry);
}

/// The pages of the lists, by `dbstat`.
fn dbstat_pages(connection: &Connection) -> u64 {
    let bytes: i64 = connection
        .query_row(
            "SELECT COALESCE(SUM(pgsize), 0) FROM dbstat WHERE name IN
                 (SELECT name FROM sqlite_schema
                   WHERE tbl_name IN ('stats_domains', 'stats_clients', 'stats_blocked'))",
            [],
            |row| row.get(0),
        )
        .unwrap();
    u64::try_from(bytes).unwrap() / pragma(connection, "page_size").unwrap()
}

/// Rows of the old hour `hour`, each with a name of its own, folded into the lists.
fn fold_an_hour(connection: &Connection, hour: i64, names: usize) {
    let rows: Vec<QueryRow> = (0..names)
        .map(|row| QueryRow {
            client: Some(IpAddr::from([192, 0, 2, u8::try_from(row % 200).unwrap()])),
            name: Some(format!("h{hour}n{row}.example.")),
            ..QueryRow::new(hour * HOUR_MS + 1, 1, 0, Source::Forwarded)
        })
        .collect();
    write(connection, &rows);
    while aggregate(connection, &everything()).unwrap().more {}
}

/// A scrub that gives back pages across a pointer-map page keeps the count of the pages of the lists
/// (ADR-323): it moves pages and frees none of a tree, so a list written after it still counts what
/// `dbstat` reads (plan pass, Codex on lane D). Break: a scrub that runs `VACUUM`, which packs the
/// trees and leaves the count behind.
#[test]
fn a_scrub_across_a_pointer_map_page_keeps_the_count_of_the_lists() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let base = now_millis() / HOUR_MS - 48;
    fold_an_hour(&connection, base, 300);
    connection
        .execute(
            "UPDATE stats_lists_pages SET pages = ?1, known = 1",
            params![i64::try_from(dbstat_pages(&connection)).unwrap()],
        )
        .unwrap();
    // A file of about 3 000 pages, past three pointer-map pages, and most of it given back.
    let rows: Vec<QueryRow> = (0..1500)
        .map(|row| marked(now_millis(), row, true))
        .collect();
    write(&connection, &rows);
    fold_an_hour(&connection, base + 1, 300);
    let before = pragma(&connection, "page_count").unwrap();
    assert!(
        before > 2 * 820,
        "the file does not pass two pointer-map pages: {before}"
    );
    connection
        .execute("DELETE FROM queries WHERE id <= 1400", [])
        .unwrap();
    let mut scrub = Scrub::owed_at_start();
    assert_eq!(
        scrub_to_the_end(&mut scrub, &connection, &path),
        Ended::Complete
    );
    let after = pragma(&connection, "page_count").unwrap();
    // A pointer-map page every 820 pages of 4 KiB, from page 2.
    assert!(
        (after - 2) / 820 < (before - 2) / 820,
        "the scrub did not cross a pointer-map page: {before} to {after}"
    );

    fold_an_hour(&connection, base + 2, 300);
    assert_eq!(
        Count::read(&connection).unwrap().pages(),
        Some(dbstat_pages(&connection)),
        "the count of the lists left `dbstat` behind"
    );
}

/// The property: for any mix of rows, long and short, some pruned (under `FAST`, so the pages that
/// the prune freed keep their bytes) and more written after the prune, so they reuse those pages, a
/// redaction of names leaves no row of an online backup with a name at its commit, and after its
/// scrub the files hold what `assert_scrubbed` claims for every marker of a pruned row and every
/// cleared one, while each kept row keeps its kept marker. A copy in a page in use is allowed, and
/// the test does not count on finding one or none.
#[test]
fn any_mix_of_rows_leaves_no_cleared_byte_in_a_free_page_or_the_log() {
    for seed in 0..12 {
        let mut rng = StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let connection = writer_at(&path);
        let old = now_millis() - 40 * 24 * HOUR_MS;
        let many = rng.random_range(2..400);
        let mut pruned = Vec::new();
        let mut rows = Vec::new();
        for row in 0..many {
            // The first half can be pruned, and the second half comes after the prune.
            if row == many / 2 {
                write(&connection, &rows);
                rows.clear();
                prune(&connection, Retention::default(), &path);
            }
            let gone = row < many / 2 && rng.random_bool(0.3);
            if gone {
                pruned.push(row);
            }
            let at = if gone { old } else { now_millis() };
            rows.push(marked(at, row, rng.random_bool(0.5)));
            if rows.len() >= rng.random_range(1..64) {
                write(&connection, &rows);
                rows.clear();
                if rng.random_bool(0.3) {
                    fold_in(&path);
                }
            }
        }
        write(&connection, &rows);

        let (done, answer) = std::sync::mpsc::channel();
        let mut scrub = Scrub::owed_at_start();
        do_work(
            &connection,
            Work::Redact {
                column: Column::Name,
                purge: true,
                who: "alice".into(),
                at: now_millis(),
                live: Arc::default(),
                done,
            },
            &everything(),
            &mut scrub,
            &mut super::folding::Folding::new(
                Path::new(""),
                Arc::new(Limits::new(Retention::default())),
            ),
            &path,
        );
        answer.recv().unwrap().unwrap();
        assert_eq!(
            copy_now(&path).named.0,
            0,
            "seed {seed}: a row keeps a name"
        );

        scrub_to_the_end(&mut scrub, &connection, &path);
        let kept_rows: Vec<usize> = (0..many).filter(|row| !pruned.contains(row)).collect();
        let mut gone = markers_of(NAME_COLUMNS, kept_rows.iter().copied());
        let every: Vec<&str> = NAME_COLUMNS
            .iter()
            .chain(CLIENT_COLUMNS)
            .chain(&[KEPT])
            .copied()
            .collect();
        gone.extend(markers_of(&every, pruned.iter().copied()));
        assert_scrubbed(&path, &gone);
        let found = marker_pages(
            &std::fs::read(&path).unwrap(),
            pragma(&connection, "page_size").unwrap(),
        );
        for row in kept_rows {
            assert!(
                found.contains_key(&marker(KEPT, row)),
                "seed {seed}: kept {row}"
            );
        }
    }
}

/// The limit of ADR-324 point 6, in the sequence of review R-SD-001: a prune at `FAST` frees the
/// overflow page of a long row whose client name is a marker; a new row with no client takes that
/// page for its own overflow and does not fill its tail; a third row has the same client name, and
/// a redaction of clients clears it. After the scrub, no free page and no frame of the log holds the
/// name, which is the claim, and no row does. The tail of the reused page can still hold it, in a
/// page in use, which is allowed: only a rewrite of the file clears it.
#[test]
fn a_reused_overflow_page_can_keep_a_cleared_name_only_in_a_page_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let name = marker("clientname", 0);
    let old = now_millis() - 40 * 24 * HOUR_MS;
    write(
        &connection,
        &[QueryRow {
            client_name: Some(name.clone()),
            chain: Some("c".repeat(3825)),
            ..QueryRow::new(old, 1, 0, Source::Forwarded)
        }],
    );
    prune(&connection, Retention::default(), &path);
    write(
        &connection,
        &[
            QueryRow {
                path: Some("p".repeat(4029)),
                ..QueryRow::new(now_millis(), 1, 0, Source::Forwarded)
            },
            QueryRow {
                client_name: Some(name.clone()),
                ..QueryRow::new(now_millis(), 1, 0, Source::Forwarded)
            },
        ],
    );
    let (done, answer) = std::sync::mpsc::channel();
    let mut scrub = Scrub::owed_at_start();
    do_work(
        &connection,
        Work::Redact {
            column: Column::Client,
            purge: true,
            who: "alice".into(),
            at: now_millis(),
            live: Arc::default(),
            done,
        },
        &everything(),
        &mut scrub,
        &mut super::folding::Folding::new(
            Path::new(""),
            Arc::new(Limits::new(Retention::default())),
        ),
        &path,
    );
    assert_eq!(answer.recv().unwrap().unwrap(), 1);
    scrub_to_the_end(&mut scrub, &connection, &path);
    let kept = assert_scrubbed(&path, std::slice::from_ref(&name));
    assert_eq!(copy_now(&path).named.1, 0, "a row keeps the client name");
    println!("{kept} copies of the cleared name stay in pages in use");
}

/// Thousands of short rows with names of their own, every other one pruned, then a redaction of
/// names and its scrub (review A-SD-001): the claim holds for every name, and the copies in pages in
/// use, which the balances of the prune and of the update leave, are allowed and counted.
#[test]
fn short_rows_pruned_one_in_two_leave_no_name_in_a_free_page_or_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    let old = now_millis() - 40 * 24 * HOUR_MS;
    let rows: Vec<QueryRow> = (0..3000)
        .map(|row| marked(if row % 2 == 1 { old } else { now_millis() }, row, false))
        .collect();
    for batch in rows.chunks(256) {
        write(&connection, batch);
    }
    fold_in(&path);
    while connection
        .query_row(
            "SELECT count(*) FROM queries WHERE at < ?1",
            [now_millis() - HOUR_MS],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        > 0
    {
        prune(&connection, Retention::default(), &path);
    }
    let (done, answer) = std::sync::mpsc::channel();
    let mut scrub = Scrub::owed_at_start();
    do_work(
        &connection,
        Work::Redact {
            column: Column::Name,
            purge: true,
            who: "alice".into(),
            at: now_millis(),
            live: Arc::default(),
            done,
        },
        &everything(),
        &mut scrub,
        &mut super::folding::Folding::new(
            Path::new(""),
            Arc::new(Limits::new(Retention::default())),
        ),
        &path,
    );
    assert_eq!(answer.recv().unwrap().unwrap(), 1500);
    scrub_to_the_end(&mut scrub, &connection, &path);
    let kept = assert_scrubbed(&path, &markers_of(&["name"], 0..3000));
    println!("{kept} copies of 3000 names stay in pages in use");
}

/// While a reader holds the log, the prune moves no page either: neither the give-back of a file
/// that is mostly free nor the chunk after a delete by size (review R-SD-002). After the one chunk
/// that a read on a cut log cannot stop, full passes of the writer, the prune and the scrub, leave
/// the page count, the free list and the log as they were, so the size prune has no row more to
/// delete for moved pages. Breaks: no checkpoint before the give-back, and each pass moves a chunk;
/// no checkpoint before the chunk of the prune by size, and the file shrinks.
#[test]
fn a_held_log_moves_no_page_in_the_prune_either() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    // A thousand pages at least, most of them free, so the prune gives back.
    let connection = writer_at(&path);
    let rows: Vec<QueryRow> = (0..600)
        .map(|row| marked(now_millis(), row, true))
        .collect();
    for batch in rows.chunks(100) {
        write(&connection, batch);
    }
    connection
        .execute("DELETE FROM queries WHERE id <= 450", [])
        .unwrap();
    fold_in(&path);
    assert!(mostly_free(&connection), "the file is not mostly free");
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .unwrap();
    let count = |connection: &Connection| -> i64 {
        connection
            .query_row("SELECT count(*) FROM queries", [], |row| row.get(0))
            .unwrap()
    };
    let shape = |connection: &Connection| {
        (
            pragma(connection, "page_count").unwrap(),
            free_pages(connection),
            count(connection),
        )
    };

    // Room for the rows: the prune deletes nothing and only gives back.
    let roomy = Retention {
        max_bytes: live_bytes(&connection, &path) + (8 << 20),
        ..Retention::default()
    };
    // The read began on a log that was cut, so the checkpoint before the first chunk cuts it too
    // and cannot see the read: that one chunk moves. The checkpoint after it is held, and from
    // then on no page moves.
    let before = shape(&connection);
    let mut scrub = Scrub::owed_at_start();
    prune(&connection, roomy, &path);
    scrub.run(&connection, &path);
    let first = shape(&connection);
    assert!(
        before.0 - first.0 <= room::GIVE_BACK_PAGES,
        "more than one chunk moved"
    );
    let log = wal_len(&path);
    for _ in 0..20 {
        prune(&connection, roomy, &path);
        scrub.run(&connection, &path);
    }
    assert_eq!(
        shape(&connection),
        first,
        "a held log got pages moved by the give-back"
    );
    assert_eq!(wal_len(&path), log, "a held log grew");
    assert_eq!(
        first.2, before.2,
        "the prune deleted rows for the frames of moved pages"
    );

    // Too little room: the prune deletes by size, and moves no page after its deletes.
    let tight = Retention {
        max_bytes: live_bytes(&connection, &path) / 2,
        ..Retention::default()
    };
    let pages = pragma(&connection, "page_count").unwrap();
    let free = free_pages(&connection);
    prune(&connection, tight, &path);
    assert!(
        count(&connection) < before.2,
        "the prune by size deleted nothing"
    );
    assert_eq!(
        pragma(&connection, "page_count").unwrap(),
        pages,
        "the prune moved pages"
    );
    assert!(free_pages(&connection) >= free, "the prune gave pages back");

    reader.execute_batch("COMMIT").unwrap();
    assert_eq!(
        scrub_to_the_end(&mut scrub, &connection, &path),
        Ended::Complete
    );
}

/// A file without auto-vacuum that is mostly free takes a `VACUUM` in the prune, and while a reader
/// holds the log that rewrite does not run: it writes every page in use to the log, the reader
/// keeps those frames, and the size prune would delete rows for them (review R-SD2-001). The read
/// begins on a cut log, so the checkpoint before the forget of the count cannot see it, and the one
/// after the forget does. Breaks: no check, and the first pass rewrites the file; no check after
/// the forget, the same; no check before it, and each pass forgets the count again and grows the
/// log.
#[test]
fn a_held_log_takes_no_vacuum_in_a_file_without_auto_vacuum() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = writer_at(&path);
    connection
        .execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")
        .unwrap();
    assert_eq!(pragma(&connection, "auto_vacuum").unwrap(), 0);
    let rows: Vec<QueryRow> = (0..600)
        .map(|row| marked(now_millis(), row, true))
        .collect();
    for batch in rows.chunks(100) {
        write(&connection, batch);
    }
    connection
        .execute("DELETE FROM queries WHERE id <= 450", [])
        .unwrap();
    fold_in(&path);
    assert!(mostly_free(&connection), "the file is not mostly free");
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .unwrap();
    let shape = |connection: &Connection| {
        (
            pragma(connection, "page_count").unwrap(),
            free_pages(connection),
            connection
                .query_row("SELECT count(*) FROM queries", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
        )
    };
    let epoch = |connection: &Connection| -> i64 {
        connection
            .query_row("SELECT epoch FROM stats_lists_pages", [], |row| row.get(0))
            .unwrap()
    };
    let roomy = Retention {
        max_bytes: live_bytes(&connection, &path) + (8 << 20),
        ..Retention::default()
    };

    let before = shape(&connection);
    assert!(
        !prune(&connection, roomy, &path).vacuumed,
        "a held log took a VACUUM"
    );
    assert_eq!(shape(&connection), before, "a held log got its pages moved");
    let log = wal_len(&path);
    let forgotten = epoch(&connection);
    for _ in 0..20 {
        assert!(!prune(&connection, roomy, &path).vacuumed);
    }
    assert_eq!(shape(&connection), before, "a held log got its pages moved");
    assert_eq!(wal_len(&path), log, "a held log grew");
    assert_eq!(epoch(&connection), forgotten, "a held log forgot the count");

    // Control: once the reader ends, the same prune rewrites the file.
    reader.execute_batch("COMMIT").unwrap();
    assert!(prune(&connection, roomy, &path).vacuumed);
    assert!(pragma(&connection, "page_count").unwrap() < before.0);
    assert_eq!(free_pages(&connection), 0);
}

/// A redaction after a scrub that ended sets the gauge to 1 before it answers, and a pass of the
/// scrub sets it before its steps, so a recorder that missed the debt reads 1 in the middle of a
/// chunk (review R-SD2-002). Breaks: no gauge in `owe`, and it reads 0 after the second redaction;
/// no gauge before the steps, and the late recorder reads nothing in the chunk.
#[test]
fn the_gauge_reads_1_from_a_redaction_until_its_scrub_ends() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 30);
    let counted = Counted::default();
    let mut scrub = Scrub::owed_at_start();
    metrics::with_local_recorder(&counted, || {
        assert_eq!(
            scrub_to_the_end(&mut scrub, &connection, &path),
            Ended::Complete
        );
        scrub.run(&connection, &path);
    });
    assert_eq!(
        counted.of(names::SCRUB_PENDING),
        0,
        "control: the scrub ended"
    );

    let (done, answer) = std::sync::mpsc::channel();
    metrics::with_local_recorder(&counted, || {
        do_work(
            &connection,
            Work::Redact {
                column: Column::Name,
                purge: true,
                who: "alice".into(),
                at: now_millis(),
                live: Arc::default(),
                done,
            },
            &everything(),
            &mut scrub,
            &mut super::folding::Folding::new(
                Path::new(""),
                Arc::new(Limits::new(Retention::default())),
            ),
            &path,
        );
    });
    assert_eq!(answer.recv().unwrap().unwrap(), 70);
    assert!(scrub.owed());
    assert_eq!(
        counted.of(names::SCRUB_PENDING),
        1,
        "the redaction answered while the gauge said the scrub ended"
    );
    assert!(
        free_pages(&connection) > 0,
        "control: the scrub has a chunk"
    );

    // A recorder that missed the debt, as one installed after the redaction.
    let late = Counted::default();
    let chunk = Gate::hold(dir.path(), Point::ScrubChunk).unwrap();
    let (late_ref, scrub, path_ref) = (&late, &mut scrub, &path);
    std::thread::scope(|scope| {
        // The connection moves to the pass: it is not `Sync`.
        let pass = scope.spawn(move || {
            metrics::with_local_recorder(late_ref, || scrub.run(&connection, path_ref));
        });
        assert!(chunk.reached(OUTER), "the pass took no chunk");
        assert_eq!(
            late.of(names::SCRUB_PENDING),
            1,
            "the gauge said the scrub ended in the middle of a chunk"
        );
        drop(chunk);
        pass.join().unwrap();
    });
}

/// A backup whose copy of the log a redaction overtakes starts its copy again, and ends with the
/// cleared log (review R-SD-003): the archive holds the log as its copy ended, not as it began.
#[test]
fn a_backup_that_a_redaction_overtakes_ends_with_the_cleared_log() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = started(dir.path());
    let path = telemetry.store.path().unwrap().to_path_buf();
    record(&telemetry, 0..40, true);
    let place = tempfile::tempdir().unwrap();
    let source =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut copy = Connection::open(place.path().join("copy.sqlite")).unwrap();
    {
        let backup = rusqlite::backup::Backup::new(&source, &mut copy).unwrap();
        assert_eq!(backup.step(1).unwrap(), rusqlite::backup::StepResult::More);
        assert_eq!(
            telemetry
                .log
                .redact(Column::Name, true, "alice", now_millis())
                .unwrap(),
            40
        );
        backup
            .run_to_completion(64, Duration::from_millis(1), None)
            .unwrap();
    }
    let named: i64 = copy
        .query_row("SELECT count(name) FROM queries", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        named, 0,
        "the copy kept the names that the redaction cleared"
    );
}

/// The gauge of a scrub is set at each pass, so a recorder installed after the writer started, as
/// the server installs it, reads 1 while the scrub is owed and 0 once it ended (review A-SD-003).
/// Break: the gauge set at the start alone, and the late recorder reads nothing.
#[test]
fn the_gauge_reaches_a_recorder_installed_after_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 30);
    let reader = Connection::open(&path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM queries;")
        .unwrap();
    let mut scrub = Scrub::owed_at_start();
    let counted = Counted::default();
    metrics::with_local_recorder(&counted, || scrub.run(&connection, &path));
    assert_eq!(
        counted.of(names::SCRUB_PENDING),
        1,
        "the late recorder missed the debt"
    );
    reader.execute_batch("COMMIT").unwrap();
    metrics::with_local_recorder(&counted, || {
        for _ in 0..1000 {
            scrub.run(&connection, &path);
            if !scrub.owed() {
                break;
            }
        }
    });
    assert_eq!(counted.of(names::SCRUB_PENDING), 0);
}

/// A read of the free list that fails after a chunk is a failed step: the debt stays, nothing ends,
/// and the next step waits (review A-SD-005). Break: a failed read taken as an empty free list, and
/// the scrub ends complete.
#[test]
fn a_failed_read_of_the_free_list_is_a_failed_step() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 60);
    fail_a_read::set(1);
    let mut scrub = Scrub::owed_at_start();
    assert_eq!(scrub.step(&connection, &path), Stepped::Failed);
    assert!(scrub.owed(), "a failed read dropped the debt");
    assert_eq!(scrub.step(&connection, &path), Stepped::Idle);
}

/// The largest sum of the sizes of the deleted files that this process holds open, sampled until
/// `stop`: the temporary files of SQLite, which it deletes as it opens them.
fn sample_temp_files(stop: Arc<std::sync::atomic::AtomicBool>) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let mut most = 0;
        while !stop.load(Ordering::SeqCst) {
            let mut sum = 0;
            if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
                for entry in entries.flatten() {
                    let deleted = std::fs::read_link(entry.path())
                        .is_ok_and(|target| target.to_string_lossy().ends_with("(deleted)"));
                    if deleted && let Ok(metadata) = std::fs::metadata(entry.path()) {
                        sum += metadata.len();
                    }
                }
            }
            most = most.max(sum);
            std::thread::sleep(Duration::from_millis(20));
        }
        most
    })
}

/// One way to redact, for the measure.
#[derive(Debug, Clone, Copy)]
enum Variant {
    /// Names, with the purge, under `ON`.
    Names,
    /// The same under `FAST`, for the cost of `ON`.
    NamesAtFast,
    /// Clients, with the purge, under `ON`.
    Clients,
    /// Names under `ON`, failed at the last row.
    RolledBack,
}

const MIB: u64 = 1024 * 1024;

/// B1 of the plan pass (ADR-324): what a redaction and its scrub cost on a log of
/// `TADORU_QUERIES_MIB` MiB (256 by default), in a directory under `TADORU_BENCH_DIR` (the temporary
/// directory by default). Half the rows carry a path of 200 to 6000 bytes, as a log of a server that
/// forwards or walks half its queries. Each way of redacting runs on its own copy of the file:
/// names with the purge under `ON`, the same under `FAST`, clients under `ON`, and names that fail
/// at the last row. For each it prints the time of the redaction (the `UPDATE` and the commit,
/// with its checkpoint), the size of the write-ahead log after it, the most that the temporary files
/// of SQLite held, the time of the scrub with its steps, and the file before and after.
/// `TADORU_QUERIES_MIB=256 cargo test --release -p state --lib -- --ignored
/// the_cost_of_a_redaction_and_its_scrub --nocapture`.
#[test]
#[ignore = "a measure, run by hand: see `99-reference/benchmarks.md`"]
fn the_cost_of_a_redaction_and_its_scrub() {
    let mib: u64 = std::env::var("TADORU_QUERIES_MIB")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(256);
    let place = std::env::var_os("TADORU_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = tempfile::tempdir_in(place).unwrap();
    let source = dir.path().join("source");
    std::fs::create_dir(&source).unwrap();
    let source = source.join(FILE);

    let began = Instant::now();
    let connection = writer_at(&source);
    let mut rng = StdRng::seed_from_u64(324);
    let mut rows = 0_usize;
    let page_size = pragma(&connection, "page_size").unwrap();
    while pragma(&connection, "page_count").unwrap() * page_size < mib * MIB {
        let batch: Vec<QueryRow> = (0..1000)
            .map(|_| {
                rows += 1;
                let path = rng.random_bool(0.5).then(|| {
                    format!(
                        "[{{\"zone\":\"{}\"}}]",
                        "s".repeat(rng.random_range(200..6000))
                    )
                });
                QueryRow {
                    client: Some(IpAddr::from([10, 0, rng.random(), rng.random()])),
                    client_name: Some(format!("host-{}", rng.random_range(0..500))),
                    client_group: Some(String::from("default")),
                    name: Some(format!("n{}.example.", rng.random_range(0..200_000))),
                    upstream: path.as_ref().map(|_| String::from("192.0.2.53:53")),
                    path,
                    answers: 1,
                    ..QueryRow::new(now_millis(), 1, 0, Source::Forwarded)
                }
            })
            .collect();
        write(&connection, &batch);
    }
    drop(connection);
    fold_in(&source);
    let source_bytes = std::fs::metadata(&source).unwrap().len();
    println!(
        "a log of {rows} rows, {} MiB, written in {:.1} s",
        source_bytes / MIB,
        began.elapsed().as_secs_f64()
    );

    for variant in [
        Variant::Names,
        Variant::NamesAtFast,
        Variant::Clients,
        Variant::RolledBack,
    ] {
        let place = dir.path().join(format!("{variant:?}"));
        std::fs::create_dir(&place).unwrap();
        let path = place.join(FILE);
        std::fs::copy(&source, &path).unwrap();
        let connection = writer_at(&path);
        if matches!(variant, Variant::RolledBack) {
            connection
                .execute_batch(
                    "CREATE TRIGGER fail_last BEFORE UPDATE ON queries
                     WHEN OLD.id = (SELECT MAX(id) FROM queries)
                     BEGIN SELECT RAISE(ABORT, 'a test fails the redaction'); END;",
                )
                .unwrap();
        }
        let column = match variant {
            Variant::Clients => Column::Client,
            _ => Column::Name,
        };
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler = sample_temp_files(Arc::clone(&stop));
        let started = Instant::now();
        let answer = match variant {
            Variant::NamesAtFast => {
                connection
                    .pragma_update(None, "synchronous", "FULL")
                    .unwrap();
                let answer =
                    redact_column(&connection, &path, column, true, "alice", 1, &everything());
                connection
                    .pragma_update(None, "synchronous", "NORMAL")
                    .unwrap();
                answer
            }
            _ => Redacting::begin(&connection).and_then(|_redacting| {
                redact_column(&connection, &path, column, true, "alice", 1, &everything())
            }),
        };
        let redacted = started.elapsed();
        stop.store(true, Ordering::SeqCst);
        let temp = sampler.join().unwrap();
        let wal = wal_len(&path) as u64;
        let free = free_pages(&connection) * page_size;

        let mut scrub = Scrub::owed_in_chunks_of(SCRUB_PAGES);
        let scrub_began = Instant::now();
        let mut steps = 0;
        let mut longest = Duration::ZERO;
        loop {
            let step_began = Instant::now();
            let stepped = scrub.step(&connection, &path);
            longest = longest.max(step_began.elapsed());
            steps += 1;
            match stepped {
                Stepped::Ended(_) => break,
                Stepped::More => {}
                other => panic!("the scrub stopped at {other:?}"),
            }
        }
        let scrubbed = scrub_began.elapsed();
        println!(
            "{variant:?}: answer {}, redaction {:.2} s, -wal after it {} MiB, temporary files \
             {} MiB at most, free pages {} MiB; scrub {:.2} s in {steps} steps, the longest \
             {:.3} s; file {} MiB before, {} MiB after",
            match answer {
                Ok(rows) => format!("{rows} rows"),
                Err(_) => String::from("failed"),
            },
            redacted.as_secs_f64(),
            wal / MIB,
            temp / MIB,
            free / MIB,
            scrubbed.as_secs_f64(),
            longest.as_secs_f64(),
            source_bytes / MIB,
            std::fs::metadata(&path).unwrap().len() / MIB,
        );
        drop(connection);
        std::fs::remove_dir_all(&place).unwrap();
    }
}

/// QP-Y-001: the move off of a store runs no step of an owed scrub: the free pages stay, and the
/// gauge reads 0. The move through the writer is in `unfit_tests.rs`. Break: run a step there.
#[test]
fn a_scrub_left_at_the_move_off_runs_no_step_and_reads_0() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let connection = with_free_pages(&path, 60);
    let before = free_pages(&connection);
    assert!(before > 1, "the file has free pages");
    let counted = Counted::default();
    let mut scrub = Scrub::owed_at_start();
    metrics::with_local_recorder(&counted, || scrub.leave_at_off(&path));
    assert!(!scrub.owed());
    assert_eq!(free_pages(&connection), before);
    assert_eq!(counted.of(names::SCRUB_PENDING), 0);
    assert_eq!(super::scrub::left_at_off::take(&path), Some(true));
}
