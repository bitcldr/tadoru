//! Short ways to build rows in tests, here and in the tests of other crates (`test-support`).
//!
//! Every row goes through [`QueryRow::new`], with both privacy settings on. A test of a setting
//! that is off calls the constructor itself.

#![allow(clippy::expect_used, reason = "a test fails where a fixture is wrong")]

use dns_proto::{InfoCode, Name, Rcode, RecordType};
use tadoru_core::{
    ClientName, Destination, Fault, GroupName, PeerName, Undecided, UnixMillis, Unsigned,
    Validation,
};

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::{Privacy, QueryFacts, QueryRow, Retention, Source, StoredRow};

/// The row of `facts`, with both privacy settings on.
pub fn row(facts: QueryFacts<'_>) -> QueryRow {
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// [`QueryFacts::new`] with the type and the code as numbers, and 0 as no question.
pub fn facts(at: i64, qtype: u16, rcode: u16, source: Source) -> QueryFacts<'static> {
    QueryFacts::new(
        UnixMillis::new(at),
        self::qtype(qtype),
        self::rcode(rcode),
        source,
    )
}

/// The type of a question, or `None` for 0.
pub fn qtype(value: u16) -> Option<RecordType> {
    (value != 0).then(|| RecordType::new(value))
}

/// A response code.
pub fn rcode(value: u16) -> Rcode {
    Rcode::new(value).expect("a code of 12 bits")
}

/// A name from its text. A label of plain letters longer than 63 octets is split into labels of
/// 63, so the long name of a test of a bound stays a name of about the same length.
pub fn name(text: &str) -> Name<'static> {
    if let Some(name) = Name::from_text(text) {
        return name;
    }
    let split: Vec<String> = text
        .split('.')
        .map(|label| {
            label
                .as_bytes()
                .chunks(63)
                .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                .collect::<Vec<_>>()
                .join(".")
        })
        .collect();
    Name::from_text(&split.join(".")).unwrap_or_else(|| panic!("no name holds {text}"))
}

/// The name with the longest text that a name can have: 250 octets in four labels, each octet
/// one that the text writes as an escape of three digits, so 1004 characters. The first four
/// octets spell `key`, five bits each, so the names of different keys differ.
pub fn longest_name(key: u32) -> Name<'static> {
    escaped_name(key, 250)
}

/// A name of `octets` octets (4 to 250) in labels of 63, each written as an escape, so its text
/// is four characters an octet and a dot a label. The first four octets spell `key`.
pub fn escaped_name(key: u32, octets: usize) -> Name<'static> {
    let all: Vec<u32> = (0..4)
        .map(|shift| (key >> (5 * shift)) & 31)
        .chain(std::iter::repeat_n(0, octets.saturating_sub(4)))
        .collect();
    let text: String = all
        .chunks(63)
        .map(|label| {
            let escaped: String = label.iter().map(|octet| format!("\\{octet:03}")).collect();
            escaped + "."
        })
        .collect();
    name(&text)
}

/// The upstream with the longest text: a host of 253 octets and the port with the most digits.
pub fn longest_upstream() -> Destination {
    let label = |octets: usize| "u".repeat(octets);
    upstream(&format!(
        "{}.{}.{}.{}:65535",
        label(63),
        label(63),
        label(63),
        label(61)
    ))
}

/// A client name.
pub fn client(text: &str) -> ClientName {
    ClientName::new(text).expect("a client name")
}

/// A group name.
pub fn group(text: &str) -> GroupName {
    GroupName::new(text).expect("a group name")
}

/// An upstream from the text that its column holds: an address and a port, or a host and a port.
pub fn upstream(text: &str) -> Destination {
    if let Ok(address) = text.parse() {
        return Destination::Address(address);
    }
    // A host with no port, such as the marker of a test, takes the port of DNS.
    let (host, port) = text.rsplit_once(':').unwrap_or((text, "53"));
    Destination::of(
        &PeerName::parse(host).unwrap_or_else(|| panic!("no host name is {host}")),
        port.parse().expect("a port"),
    )
}

/// A DNSSEC state whose word is `word`.
pub fn dnssec(word: &str) -> Validation {
    match word {
        "unchecked" => Validation::Unchecked,
        "secure" => Validation::Secure,
        "insecure" => Validation::Insecure(Unsigned::Proved),
        "bogus" => Validation::Bogus(Fault::Signature),
        "indeterminate" => Validation::Indeterminate(Undecided::Clock),
        other => panic!("no state has the word {other}"),
    }
}

/// Extended DNS Error codes from their numbers.
pub fn codes(codes: Vec<u16>) -> Vec<InfoCode> {
    codes.into_iter().map(InfoCode::new).collect()
}

/// What a read gives back of `row` from a frame on the disk, with both switches on: through a
/// store of the log of segments of its own, which writes the row into a frame as it stops, and a
/// new store on the same state root, which reads it back ([`rows_on_disk`]). So the fields are the
/// ones that a page reads of a synced frame. For a test of a caller that makes rows and does not
/// keep a store.
pub fn stored(row: QueryRow) -> StoredRow {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "query-log-stored-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("a directory for the store");
    let running = store_on_disk(&dir, Privacy::STORE_ALL);
    running.log.record(row);
    let mut rows = rows_on_disk(&dir, running, Privacy::STORE_ALL, 1);
    assert_eq!(
        rows.len(),
        1,
        "the store holds the one row that it was given"
    );
    let _ = std::fs::remove_dir_all(&dir);
    rows.pop().expect("the row")
}

/// Every row that the reads of `store` see, newest first, as the pages of `GET /api/queries` give
/// them: the rows that wait in the snapshot of the flow and those of its synced frames, each with
/// every field that the privacy of the read lets it hold. It waits up to 30 seconds until one walk
/// of the pages sees `want` rows or more, then gives the rows of that walk. A row that the writer
/// takes later is not among them.
///
/// # Panics
///
/// Where the reads do not see `want` rows within 30 seconds, where a walk of the pages makes no
/// progress or passes the 30 seconds, or where a read fails.
pub fn rows(store: &crate::LogStore, want: usize) -> Vec<StoredRow> {
    rows_where(store, &crate::Filter::default(), want)
}

/// [`rows`] of the store of `running` under `state_root`, read back from the disk. Once the reads
/// see `want` rows, the store stops, which writes each row that waits into a frame. A new store on
/// the same state root, with `privacy`, then reads them, so its rows come from the synced frames
/// alone. Both reads must give the same rows: a field that a frame loses or swaps shows here.
///
/// # Panics
///
/// As [`rows`], and where the rows of the frames differ from the rows that the flow showed.
pub fn rows_on_disk(
    state_root: &std::path::Path,
    running: crate::Running,
    privacy: Privacy,
    want: usize,
) -> Vec<StoredRow> {
    let shown = rows(&running.store, want);
    drop(running);
    let again = store_on_disk(state_root, privacy);
    let read = rows(&again.store, want);
    assert_eq!(
        read, shown,
        "the rows of the frames on the disk are the rows that the flow showed"
    );
    read
}

/// [`rows`] of the rows that `filter` matches, as a page of `GET /api/queries` with that filter
/// reads them.
///
/// # Panics
///
/// As [`rows`].
pub fn rows_where(store: &crate::LogStore, filter: &crate::Filter, want: usize) -> Vec<StoredRow> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(flow) = store.flow()
            && let Some(rows) = all_rows(&flow, filter, deadline)
            && rows.len() >= want
        {
            return rows;
        }
        assert!(
            Instant::now() < deadline,
            "the reads of the store did not see {want} rows in 30 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The questions that the hours from `from` to `to` count, as `GET /api/stats/hourly` reads
/// them: from the month files and the view of the open hour that the writer published last.
///
/// # Panics
///
/// Where the run of `store` has no ids, or the read fails.
pub fn questions(store: &crate::LogStore, from: i64, to: i64) -> u64 {
    let flow = store.flow().expect("a run with its ids");
    flow.hourly_of_tests(from, to)
        .expect("a read of the hours")
        .iter()
        .map(|hour| hour.hourly.queries)
        .sum()
}

/// The rows of each synced frame of rows of `store`, in the order of the log. The writer starts a
/// new frame where the `OneIn` of a row differs from that of the rows of the frame, so the count
/// of the frames tells where the sample of the rows changed.
///
/// # Panics
///
/// Where the run of `store` has no ids.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn frames_of_rows(store: &crate::LogStore) -> Vec<u32> {
    let flow = store.flow().expect("a run with its ids");
    flow.published_snapshot()
        .frames()
        .filter(|entry| entry.kind == crate::frame::Kind::Rows)
        .map(|entry| entry.rows)
        .collect()
}

/// What the synced frames of `store` say of its sampling, in the order of the log: for each frame
/// of the kind `Run`, `Some` of its `OneIn` and the first id from which it holds, and for each
/// frame of rows, `None` and the id of its first row. Read from the bodies of the frames in the
/// files under `log/` of the directory where the store runs, so a run that the writer did not
/// write, or wrote with another `OneIn`, shows.
///
/// # Panics
///
/// Where the store has no effective place, or a file of its log does not read.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn sampling_on_disk(store: &crate::LogStore) -> Vec<(Option<crate::OneIn>, u64)> {
    let effective = store.reports().0.effective.expect("a store that runs");
    let mut files = Vec::new();
    let mut folders = vec![effective.directory().join("log")];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).expect("the folder of the log") {
            let path = entry.expect("an entry of the log").path();
            match path.is_dir() {
                true => folders.push(path),
                false => files.push(path),
            }
        }
    }
    files.sort();
    let mut sampling = Vec::new();
    for path in files {
        let bytes = std::fs::read(&path).expect("a file of the log");
        let mut at = 0;
        let mut unpacked = Vec::new();
        while let Ok(crate::frame::Read::Valid { header, body }) =
            crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
        {
            match body {
                crate::frame::Body::Run(run) => sampling.push((Some(run.one_in), run.first_id)),
                crate::frame::Body::Rows(rows) => {
                    if let Some(first) = rows.first() {
                        sampling.push((None, first.id));
                    }
                }
                _ => {}
            }
            at += header.frame_len();
        }
    }
    sampling
}

/// Every row that one walk of the pages of `flow` reads, or `None` where a page is busy or the
/// log clears, so the caller reads again.
///
/// # Panics
///
/// Where the walk passes `deadline` before a page, or a page comes after it, or where a page gives
/// back the cursor that it was asked for, so the walk would read the same page forever. Each page
/// waits at most for the budget that is left before `deadline`.
fn all_rows(
    flow: &crate::flow::Flow,
    filter: &crate::Filter,
    deadline: Instant,
) -> Option<Vec<StoredRow>> {
    let mut rows = Vec::new();
    let mut cursor = crate::Cursor::Newest;
    loop {
        assert!(
            Instant::now() < deadline,
            "a walk of the pages of the store passed its 30 s"
        );
        let ask = crate::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: crate::Order::NEWEST_FIRST,
            cursor,
            limit: crate::MAX_PAGE,
            filter,
        };
        let left = deadline.saturating_duration_since(Instant::now());
        let page = match flow.page_of_tests(&ask, left) {
            Ok(page) => page,
            Err(crate::ReadError::Busy(_) | crate::ReadError::Clearing) => return None,
            Err(error) => panic!("a read of the rows failed: {error:?}"),
        };
        // A page that came after the deadline is not taken, also the last one.
        assert!(
            Instant::now() < deadline,
            "a page of the store came after the 30 s"
        );
        rows.extend(page.rows.into_iter().map(|logged| logged.row));
        match page.before {
            Some(before) => {
                let next = crate::Cursor::Before(before);
                assert_ne!(
                    next, cursor,
                    "a page gave back the cursor that it was asked for"
                );
                cursor = next;
            }
            None => return Some(rows),
        }
    }
}

/// How [`damaged_at_nineteen`] damages the table `queries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// The root names one leaf twice, as a copy of a running state root taken without its `-wal`
    /// can leave it: a scan of the table reads the rows of that leaf twice.
    LeafTwice,
    /// The root names two leaves in the wrong order: the identifiers go back, and no row is read
    /// twice.
    LeavesSwapped,
}

/// The rows that [`damaged_at_nineteen`] writes, enough that `queries` is a root over many leaves.
pub const DAMAGED_ROWS: i64 = 3_000;

/// A query log at version 19 under `state_root`, with [`DAMAGED_ROWS`] rows, whose table `queries`
/// is damaged as `damage` says. The file is closed, so its `-wal` is folded in, and then the child
/// pointers of the root of the table are written over.
///
/// # Panics
///
/// Where the root of the table is not an interior page with two cells of two different children:
/// the bytes would not be the ones that the damage names.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn damaged_at_nineteen(state_root: &std::path::Path, damage: Damage) {
    let (path, root) = whole_at_nineteen(state_root);
    let mut bytes = std::fs::read(&path).expect("the file reads");
    let page_size = match u16::from_be_bytes([bytes[16], bytes[17]]) {
        1 => 65_536,
        size => usize::from(size),
    };
    let page = (usize::try_from(root).expect("a page number") - 1) * page_size;
    assert_eq!(bytes[page], 0x05, "the root of queries is an interior page");
    let cells = u16::from_be_bytes([bytes[page + 3], bytes[page + 4]]);
    assert!(cells >= 2, "the root holds two cells at least");
    let cell = |index: usize| {
        let at = page + 12 + 2 * index;
        page + usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
    };
    let (first, second) = (cell(0), cell(1));
    let child = |at: usize| [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
    let (one, two) = (child(first), child(second));
    assert_ne!(one, two, "the first two cells name two children");
    match damage {
        Damage::LeafTwice => bytes[second..second + 4].copy_from_slice(&one),
        Damage::LeavesSwapped => {
            bytes[first..first + 4].copy_from_slice(&two);
            bytes[second..second + 4].copy_from_slice(&one);
        }
    }
    std::fs::write(&path, bytes).expect("the damaged file writes");
}

/// The file of [`damaged_at_nineteen`] before its damage: a whole query log at version 19 under
/// `state_root` with [`DAMAGED_ROWS`] rows, closed, and the path of the file with the root page of
/// `queries`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn whole_at_nineteen(state_root: &std::path::Path) -> (std::path::PathBuf, u32) {
    let path = state_root.join(crate::FILE);
    let connection = crate::open::open(
        &path,
        crate::open::Durability::Relaxed,
        &crate::MIGRATIONS[..19],
    )
    .expect("the schema of version 19 opens");
    connection.execute_batch("BEGIN").expect("a transaction");
    for id in 1..=DAMAGED_ROWS {
        connection
            .execute(
                "INSERT INTO queries (id, at, name, qtype, rcode, answers, elapsed_us, source)
                 VALUES (?1, ?2, ?3, 1, 0, 1, 10, 'forwarded')",
                rusqlite::params![id, 3_600 + id, format!("host-{id:06}.example.")],
            )
            .expect("a row of version 19 writes");
    }
    connection.execute_batch("COMMIT").expect("the rows commit");
    let root: u32 = connection
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE name = 'queries'",
            [],
            |row| row.get(0),
        )
        .expect("the root of queries");
    drop(connection);
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    assert!(
        !std::path::Path::new(&wal).exists(),
        "the close folds the -wal in"
    );

    (path, root)
}

/// Make the state file of `state_root` with the part of the query log at the steps of this build,
/// as the step of the start of the server makes it, for the tests and the benches. A file that
/// stands stays as it is. Gives the path of the file.
pub fn state_file(state_root: &std::path::Path) -> std::path::PathBuf {
    use sqlite_base::part;

    let path = state_root.join(part::FILE);
    if std::fs::symlink_metadata(&path).is_err() {
        let connection = part::make(&path).expect("the make of the state file");
        part::migrate_part(
            &connection,
            &path,
            part::Part::QueryLog,
            crate::part::MIGRATIONS,
        )
        .expect("the steps of the part of the query log");
    }
    path
}

/// Write the job file `redaction.pending` of the tree `tree` with `job`, started at `started_at`,
/// as a job that has done nothing yet. For the tests of what a restore says of a pending job.
pub fn write_job(tree: &std::path::Path, job: &crate::backup::PendingJob, started_at: i64) {
    let requests = |requests: &[crate::backup::PendingRequest]| {
        requests
            .iter()
            .map(|request| crate::frame::Request {
                who: request.who.clone(),
                at: request.at,
                number: request.number,
                column: request.column,
                purge: request.purge,
            })
            .collect()
    };
    let raw = crate::frame::Job {
        id: job.id,
        started_at,
        requests: requests(&job.requests),
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: job.next.as_ref().map(|next| crate::frame::Next {
            id: next.id,
            requests: requests(&next.requests),
        }),
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    let bytes = crate::frame::write(0, &crate::frame::Body::Job(Box::new(raw)))
        .expect("a job of the tests writes");
    std::fs::write(tree.join(crate::backup::JOB_FILE), bytes).expect("the job file writes");
}

/// Write the first segment of the tree of the query log in `state_root`, made where it is
/// missing, with its head and two start frames at `now`, each synced, and no seal. Gives the path
/// of the segment, for a test that cuts its tail.
pub fn write_starts(state_root: &std::path::Path, now: i64) -> std::path::PathBuf {
    use std::sync::Arc;

    let out: Arc<dyn crate::KeepBackupsOut> = Arc::new(|| Ok(Some(Box::new(()) as crate::Hold)));
    let tree = crate::durable::Tree::make(state_root, crate::backup::TREE, out)
        .expect("the tree of the tests");
    let mut segment = crate::segment::open_next(&tree, [7; 16], 1, now, 1 << 20)
        .expect("the first segment of the tests");
    segment.append_start(1, now).expect("a start frame");
    segment
        .append_start(1, now + 1)
        .expect("a second start frame");
    let path = tree.path().join(segment.place().path());
    drop(segment);
    path
}

/// The names of the rows that the segments of the tree `tree` hold, decoded from their frames,
/// in the order of the files and their frames, `None` for a row with no name. A file of the tree
/// is read to its first frame that does not read. For the tests of the binary, which read the
/// tree of a server or of an archive.
pub fn names_in_tree(tree: &std::path::Path) -> Vec<Option<String>> {
    let mut files = Vec::new();
    let mut walk = vec![tree.join("log")];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            match path.is_dir() {
                true => walk.push(path),
                false if path.extension().is_some_and(|extension| extension == "seg") => {
                    files.push(path);
                }
                false => {}
            }
        }
    }
    files.sort();
    let mut names = Vec::new();
    for file in files {
        let bytes = std::fs::read(&file).expect("a segment of the tree reads");
        let (mut at, mut unpacked) = (0, Vec::new());
        while let Ok(crate::frame::Read::Valid { header, body }) =
            crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
        {
            if let crate::frame::Body::Rows(rows) = &body {
                names.extend(rows.iter().map(|row| row.name.map(str::to_owned)));
            }
            at += header.frame_len();
        }
    }
    names
}

/// Make the state file of `state_root` with the part of the query log, as the step of the start
/// of the server makes it, where none stands. A file that stands stays as it is.
pub fn make_part(state_root: &std::path::Path) {
    state_file(state_root);
}

/// The store of the log of segments on the disk of `state_root`, placed with `privacy`, once its
/// run has its ids. For the tests of the routes and of the server.
pub fn store_on_disk(state_root: &std::path::Path, privacy: Privacy) -> crate::Running {
    placed_on_disk(crate::LogStore::start_unplaced(), state_root, privacy)
}

/// [`store_on_disk`] on the manual clock `clock`: the writer flushes, closes an hour and prunes
/// only at a step of the test, as [`step_store`] gives.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn store_on_disk_at(
    state_root: &std::path::Path,
    privacy: Privacy,
    clock: &std::sync::Arc<crate::flow::Manual>,
) -> crate::Running {
    placed_on_disk(
        crate::LogStore::start_unplaced_on(std::sync::Arc::clone(clock)),
        state_root,
        privacy,
    )
}

fn placed_on_disk(
    mut running: crate::Running,
    state_root: &std::path::Path,
    privacy: Privacy,
) -> crate::Running {
    place_on_disk(&mut running.placer, state_root, privacy);
    until_ready(&running.store);
    running
}

/// Hand `placer` the place on the disk of `state_root`, with `privacy` and the default retention,
/// as the binary places its store, and make the part of the log first. The start runs on its own
/// thread, so this does not wait for it.
pub fn place_on_disk(placer: &mut crate::Placer, state_root: &std::path::Path, privacy: Privacy) {
    make_part(state_root);
    placer.place(
        crate::Asked::disk(state_root, Retention::default()),
        privacy,
        false,
        std::sync::Arc::new(|| Ok(Some(Box::new(()) as crate::Hold))),
    );
}

/// [`place_on_disk`], where a backup holds the lock of the tree while `held` is set: the start
/// publishes its flow, and the run gets no ids until `held` clears.
pub fn place_on_disk_held(
    placer: &mut crate::Placer,
    state_root: &std::path::Path,
    privacy: Privacy,
    held: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    make_part(state_root);
    placer.place(
        crate::Asked::disk(state_root, Retention::default()),
        privacy,
        false,
        std::sync::Arc::new(move || {
            Ok((!held.load(std::sync::atomic::Ordering::Acquire))
                .then(|| Box::new(()) as crate::Hold))
        }),
    );
}

/// Step `clock`, the clock of a store of [`store_on_disk_at`], by `by`, then wait up to 30 seconds
/// until its writer ended each turn that the clock asked for: the flush, the close of the hours,
/// the view of the open hour and the prune.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn step_store(clock: &crate::flow::Manual, by: Duration) {
    clock.step(by);
    // A ticker of the test can step the clock meanwhile, so the wait is for this step alone.
    let stepped = clock.mono();
    let deadline = Instant::now() + Duration::from_secs(30);
    while clock.writer_waits() < stepped {
        assert!(
            Instant::now() < deadline,
            "the writer did not end its turns of {stepped:?} within 30 s"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Wait up to 30 seconds until the intake of the flow of `store` took every item that the queue
/// took, and ended its work on each.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn until_taken(store: &crate::LogStore) {
    let Ok(flow) = store.flow() else {
        return;
    };
    let shared = std::sync::Arc::clone(flow.shared_of_tests());
    let deadline = Instant::now() + Duration::from_secs(30);
    while shared.queued.load(Ordering::Acquire) != 0
        || shared.handled.load(Ordering::Acquire) != shared.sent.load(Ordering::Acquire)
    {
        assert!(
            Instant::now() < deadline,
            "the intake did not take its queue"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Wait up to 30 seconds until every row that the intake of the flow of `store` took is in the
/// snapshot of the flow: until the intake took its queue, and then published its open rows at a
/// tick that read `clock` past the moment of that wait. The clock is `clock`, the manual clock of the store, which
/// this steps by a tick of the intake.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn until_published(store: &crate::LogStore, clock: &crate::flow::Manual) {
    until_taken(store);
    let taken = clock.mono();
    clock.step(crate::flow::PUBLISH_EVERY);
    let deadline = Instant::now() + Duration::from_secs(30);
    // A tick that read the clock past `taken` came after the step, so after the intake took
    // every row: the tick at `taken` itself can come before the last take.
    while clock.intake_published() <= taken {
        assert!(
            Instant::now() < deadline,
            "the intake did not publish its rows within 30 s"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The fault of a read whose thread gave no answer, for the tests of the answers of a route.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub const fn fault_ended() -> crate::Fault {
    crate::Fault::ended()
}

/// The leases of the reads of the flow of `store` that are out now: each body of a read and each
/// chunk of it that a transport holds keeps one. None where no flow runs.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn leases(store: &crate::LogStore) -> Option<u64> {
    let flow = store.flow().ok()?;
    Some(flow.shared_of_tests().barrier().leases())
}

/// The items that the queue of the flow of `store` holds now, or none where no flow runs.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn queued(store: &crate::LogStore) -> Option<usize> {
    let flow = store.flow().ok()?;
    Some(flow.shared_of_tests().queued.load(Ordering::Acquire))
}

/// A hold of the intake of one flow: the intake waits at the top of its loop while this lives,
/// for [`HELD_AT_MOST`] at most, so the queue fills as no item leaves it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub struct HeldIntake {
    key: usize,
    gate: std::sync::Arc<JobGate>,
}

/// The holds of the intakes, by the address of the shared state of their flow.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
type IntakeHolds = std::sync::Mutex<Vec<(usize, std::sync::Arc<JobGate>)>>;

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
static INTAKE_HOLDS: IntakeHolds = std::sync::Mutex::new(Vec::new());

/// Hold the intake of the flow of `store` at the top of its loop, from its next turn until the
/// value drops.
///
/// # Panics
///
/// Where the store has no flow that runs.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn hold_intake(store: &crate::LogStore) -> HeldIntake {
    let flow = store.flow().expect("a store that runs");
    let key = std::sync::Arc::as_ptr(flow.shared_of_tests()) as usize;
    let gate = std::sync::Arc::new(JobGate::default());
    INTAKE_HOLDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push((key, std::sync::Arc::clone(&gate)));
    // The intake looks at its holds at the top of its loop: an item wakes it there.
    flow.feed().wake();
    HeldIntake { key, gate }
}

/// Where the intake of the flow whose shared state is at the address `key` is held, wait until
/// the hold lets go.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub(crate) fn intake_holds(key: usize) {
    let gate = INTAKE_HOLDS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(held, _)| *held == key)
        .map(|(_, gate)| std::sync::Arc::clone(gate));
    if let Some(gate) = gate {
        gate.hold();
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl HeldIntake {
    /// Wait up to `within` until the intake reached the hold. Whether it did.
    #[must_use]
    pub fn until_held(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.0 == 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self
                .gate
                .moved
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        true
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for HeldIntake {
    fn drop(&mut self) {
        INTAKE_HOLDS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(key, _)| *key != self.key);
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.1 = true;
        self.gate.moved.notify_all();
    }
}

/// A thread that steps a manual clock by a second each 50 ms of real time, until it drops: so the
/// intake shows the rows that a test sends within a moment, as on the clock of the system, and
/// the writer flushes each 3 seconds. An hour of the clock takes 3 minutes.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub struct Ticking {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Start a [`Ticking`] of `clock`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn tick(clock: &std::sync::Arc<crate::flow::Manual>) -> Ticking {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread = {
        let (clock, stop) = (std::sync::Arc::clone(clock), std::sync::Arc::clone(&stop));
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(50));
                clock.step(Duration::from_secs(1));
            }
        })
    };
    Ticking {
        stop,
        thread: Some(thread),
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for Ticking {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Wait up to 30 seconds until the run of `store` has its ids.
pub fn until_ready(store: &crate::LogStore) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while store.flow().is_err() {
        assert!(
            Instant::now() < deadline,
            "the store did not start: {:?}",
            store.reports().0
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Wait up to 30 seconds until the reads of `store` see `rows` rows: those that wait in the
/// snapshot of the flow and those of its synced frames.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn until_rows(store: &crate::LogStore, rows: usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(flow) = store.flow() {
            let snapshot = flow.published_snapshot();
            let synced: u64 = snapshot
                .frames()
                .filter(|entry| entry.kind == crate::frame::Kind::Rows)
                .map(|entry| u64::from(entry.rows))
                .sum();
            let seen = u64::try_from(snapshot.waiting().count())
                .unwrap_or(u64::MAX)
                .saturating_add(synced);
            if seen >= u64::try_from(rows).unwrap_or(u64::MAX) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "the store never held {rows} rows"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The jobs of the reads of a flow, held at their start until this drops: each job has its lease
/// and owns the place of its caller, and has read nothing. For the tests of the routes that
/// hold a place while a read runs.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub struct HeldReads {
    flow: std::sync::Arc<crate::flow::Flow>,
    gate: std::sync::Arc<JobGate>,
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[derive(Default)]
struct JobGate {
    /// The jobs that reached the hold, and whether the hold let go.
    state: std::sync::Mutex<(usize, bool)>,
    moved: std::sync::Condvar,
}

/// The longest that a held job waits for its test: only a test that hangs meets it.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
const HELD_AT_MOST: Duration = Duration::from_secs(60);

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl JobGate {
    fn hold(&self) {
        let deadline = Instant::now() + HELD_AT_MOST;
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.0 += 1;
        self.moved.notify_all();
        while !state.1 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            state = self
                .moved
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

/// Hold each job of the reads of the flow of `store` at its start, from now until the value
/// drops. A job that is held for 60 seconds goes on.
///
/// # Panics
///
/// Where the store has no flow that runs.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn hold_reads(store: &crate::LogStore) -> HeldReads {
    let flow = store.flow().expect("a store that runs");
    let gate = std::sync::Arc::new(JobGate::default());
    {
        let gate = std::sync::Arc::clone(&gate);
        flow.flow_reads().thread_hooks().set(move |point| {
            if point == crate::reads::ThreadPoint::Start {
                gate.hold();
            }
        });
    }
    HeldReads { flow, gate }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl HeldReads {
    /// Wait up to `within` until `jobs` jobs reached the hold. Whether they did.
    #[must_use]
    pub fn until_held(&self, jobs: usize, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.0 < jobs {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self
                .gate
                .moved
                .wait_timeout(state, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        true
    }
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for HeldReads {
    fn drop(&mut self) {
        self.flow.flow_reads().thread_hooks().clear();
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.1 = true;
        self.gate.moved.notify_all();
    }
}

/// Make the next `count` records of a redaction in the part of the state root `state_root` fail,
/// as a write that fails: a job whose record fails 3 times ends with its record lost.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_redaction_records(state_root: &std::path::Path, count: u32) {
    crate::part::record_faults::fail_in(state_root, count);
}

/// The ticket of the request `request` of the job `job`, for a test of the answers of a route.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub const fn ticket(job: u64, request: u32) -> crate::flow::Ticket {
    crate::flow::Ticket { job, request }
}

/// The most chunks of one body of an answer that were alive at once, as the cuts of chunks on
/// this thread saw them since the last call, which starts the count again.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn most_chunks_at_once() -> usize {
    crate::reads::body::MOST_LIVE.with(|most| most.replace(0))
}

#[cfg(test)]
#[path = "testing_tests.rs"]
mod tests;
