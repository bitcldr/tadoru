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

use crate::{Privacy, QueryFacts, QueryRow, Retention, Source, StoredRow, TelemetryStore};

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

/// What a read gives back of `row` once the writer wrote it, with both switches on: through a
/// store of its own, so the columns are the ones the writer writes. For a test of a caller that
/// makes rows and does not keep a store.
pub fn stored(row: QueryRow) -> StoredRow {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "query-log-stored-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("a directory for the store");
    let telemetry = TelemetryStore::open(&dir, Retention::default()).expect("a store");
    telemetry
        .store
        .reload(Retention::default(), Privacy::STORE_ALL);
    telemetry.log.record(row);
    let reader = telemetry.store.reader().expect("a reader");
    let stop = Instant::now() + Duration::from_secs(30);
    while reader.count().unwrap_or(0) < 1 {
        assert!(Instant::now() < stop, "the row was not written in 30 s");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut rows = reader
        .between(i64::MIN, i64::MAX, None, 1)
        .expect("a read")
        .rows;
    drop(reader);
    drop(telemetry);
    let _ = std::fs::remove_dir_all(&dir);
    rows.pop().expect("the row")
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
