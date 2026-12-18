//! The bodies of the answers: the one share of the lease that a body and its chunks hold, the
//! size of each chunk, the end of a body in the call of its last bytes, a writer that panics, the
//! `Debug` of a body and a chunk, the kind of a fault, and the JSON of a page cut in chunks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::body::{Body, BodyChunk, CHUNK_BYTES, PageBody, Write};
use super::fault::BACKUP_HOLDS;
use super::page_json::page_json;
use super::page_seeds::seeded_page;
use super::testing::{Asked, DAY, TestLog, read};
use super::{Barrier, Fault, FaultKind, ReadError};
use crate::cursor::{Cursor, Logged, Order, Page};
use crate::index::INDEX_CACHE;
use crate::rollup::MonthError;
use crate::segment::SegmentError;
use crate::{Kind, PolicyState, Source, StoredRow};

/// The longest that a test waits for a thread.
const PATIENCE: Duration = Duration::from_secs(60);

/// How long a test looks for a step that must not come.
const NOT_YET: Duration = Duration::from_millis(300);

/// A barrier of a test alone.
fn barrier() -> Arc<Barrier> {
    Arc::new(Barrier::new())
}

/// A writer of the tests: a head, parts of the sizes `sizes` each of one letter, and a tail. It
/// panics at the part `panic_at`, and counts its drops.
struct Parts {
    head: Vec<u8>,
    sizes: Vec<usize>,
    tail: Vec<u8>,
    panic_at: Option<usize>,
    dropped: Arc<AtomicUsize>,
}

impl Parts {
    fn new(sizes: Vec<usize>) -> Self {
        Self {
            head: b"<".to_vec(),
            sizes,
            tail: b">".to_vec(),
            panic_at: None,
            dropped: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// What the writer writes, all at once.
    fn whole(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.head(&mut out);
        for at in 0..self.parts() {
            self.part(at, &mut out);
        }
        self.tail(&mut out);
        out
    }
}

impl Write for Parts {
    fn parts(&self) -> usize {
        self.sizes.len()
    }

    fn head(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.head);
    }

    fn part(&self, at: usize, out: &mut Vec<u8>) {
        assert!(self.panic_at != Some(at), "the writer of the test fails");
        let letter = b'a' + u8::try_from(at % 26).unwrap();
        out.extend(std::iter::repeat_n(letter, self.sizes[at]));
    }

    fn tail(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.tail);
    }
}

impl Drop for Parts {
    fn drop(&mut self) {
        self.dropped.fetch_add(1, Ordering::SeqCst);
    }
}

/// Every chunk of `body`, up to the first `None`.
fn every_chunk<W: Write>(body: &mut Body<W>) -> Vec<BodyChunk> {
    std::iter::from_fn(|| body.next_chunk()).collect()
}

/// A job of the tests on `barrier`: it sets the bit and waits until no lease is out. Whether it
/// saw none within [`PATIENCE`], and how long it waited.
fn job(barrier: &Arc<Barrier>) -> Receiver<(bool, Duration)> {
    barrier.shut();
    let held = Arc::clone(barrier);
    let (done, answer) = channel();
    std::thread::spawn(move || {
        let began = Instant::now();
        let quiet = held.drain(PATIENCE);
        done.send((quiet, began.elapsed())).unwrap();
    });
    answer
}

/// The job has not moved in [`NOT_YET`].
fn waits(job: &Receiver<(bool, Duration)>, what: &str) {
    assert!(job.recv_timeout(NOT_YET).is_err(), "{what}: the job moved");
}

/// The job moved, with no lease out.
fn moves(job: &Receiver<(bool, Duration)>, what: &str) -> Duration {
    let (quiet, waited) = job.recv_timeout(PATIENCE).expect(what);
    assert!(quiet, "{what}: the job saw a lease out at its end");
    waited
}

/// A row with the name `name` and every other field set.
fn row_named(name: &str) -> StoredRow {
    StoredRow {
        at: DAY,
        client: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        client_name: Some(String::from("laptop")),
        client_group: Some(String::from("default")),
        via: None,
        name: Some(String::from(name)),
        qtype: 1,
        rcode: 0,
        answers: 1,
        elapsed_us: 1_200,
        source: Source::Forwarded,
        upstream: Some(String::from("192.0.2.1:53")),
        dnssec: None,
        policy: PolicyState::Applied,
        block_group: None,
        block_origin: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: Some(format!("[\"{name}\"]")),
        extended_errors: Some(Vec::new()),
        kind: Kind::Query,
        path: None,
        transport: Some(tadoru_core::Transport::Udp),
        authoritative: Some(false),
    }
}

/// A page of `rows` rows, each named `name`.
fn page_named(name: &str, rows: usize) -> Page {
    Page {
        rows: (0..rows)
            .map(|n| Logged {
                id: i64::try_from(n).unwrap() + 1,
                row: row_named(name),
            })
            .collect(),
        before: None,
        after: 0,
        caught_up: true,
        limit: rows.max(1),
        dropped_in_range: 0,
        unreadable: 0,
    }
}

/// The `Debug` of a page body and of its chunks, before, during and after the chunks, gives
/// the kind and the sizes and no byte of a row. Break: the `Debug` of a body gives the rows of
/// its page. Break: `BodyChunk` derives `Debug`, and its text lists its bytes.
#[test]
fn the_debug_of_a_body_and_a_chunk_holds_no_row() {
    let barrier = barrier();
    let page = page_named("secret.example", 200);
    let mut body = PageBody::new(page, Order::NEWEST_FIRST, barrier.lease().unwrap());
    let mut texts = vec![format!("{body:?}")];
    let first = body.next_chunk().unwrap();
    texts.push(format!("{body:?}"));
    texts.push(format!("{first:?}"));
    let rest: Vec<BodyChunk> = std::iter::from_fn(|| body.next_chunk()).collect();
    assert!(!rest.is_empty(), "the page is more than one chunk");
    texts.push(format!("{body:?}"));
    texts.extend(rest.iter().map(|chunk| format!("{chunk:?}")));
    for text in &texts {
        assert!(!text.contains("secret"), "{text}");
        // The sizes alone: a list of the bytes of a chunk, or of the rows of the page, is longer.
        assert!(text.len() < 200, "{text}");
        assert!(
            text.starts_with("PageBody") || text.starts_with("BodyChunk"),
            "{text}"
        );
    }
    assert!(texts[0].contains("parts: 200"), "{}", texts[0]);
    assert!(texts[2].contains(&CHUNK_BYTES.to_string()), "{}", texts[2]);
}

/// A body dropped while a chunk is held: the count stays 1. When the chunk drops, it is 0.
/// Break: a chunk holds a `Weak` of the share, and the count is 0 once the body drops.
#[test]
fn a_chunk_holds_the_lease_after_its_body_drops() {
    let barrier = barrier();
    let mut body = Body::new(Parts::new(vec![CHUNK_BYTES; 3]), barrier.lease().unwrap());
    let chunk = body.next_chunk().unwrap();
    drop(body);
    assert_eq!(barrier.leases(), 1, "the chunk holds the share");
    drop(chunk);
    assert_eq!(barrier.leases(), 0);
}

/// With the bit set, the count is the same before and after each call of `next_chunk`,
/// whether its chunk lives or drops: the chunks share the one lease of the body. Break:
/// `next_chunk` takes a `Lease::share` for each chunk, and the count is 2 while a chunk lives.
#[test]
fn next_chunk_never_touches_the_count() {
    let barrier = barrier();
    let mut body = Body::new(
        Parts::new(vec![CHUNK_BYTES / 2, CHUNK_BYTES * 2, 7, CHUNK_BYTES]),
        barrier.lease().unwrap(),
    );
    barrier.shut();
    let mut held = Vec::new();
    loop {
        let before = barrier.leases();
        let chunk = body.next_chunk();
        assert_eq!(barrier.leases(), before, "a call of next_chunk");
        assert_eq!(barrier.leases(), 1);
        let Some(chunk) = chunk else { break };
        held.push(chunk);
        if held.len() == 2 {
            held.remove(0);
        }
    }
    drop(held);
    assert_eq!(barrier.leases(), 0);
    barrier.open_unchanged();
}

/// A chunk held and not written holds the job until it drops. A body read up to its last
/// chunk, kept and never polled again, holds no share: once that chunk drops, the count is 0 and
/// the job moves, with no call that gives `None`. Break: the body keeps its share until a
/// call gives `None`, and the job waits for the body.
#[test]
fn the_body_ends_in_the_call_of_its_last_bytes() {
    let barrier = barrier();
    let parts = Parts::new(vec![CHUNK_BYTES, CHUNK_BYTES, CHUNK_BYTES / 3]);
    let dropped = Arc::clone(&parts.dropped);
    let length = parts.whole().len();
    let mut body = Body::new(parts, barrier.lease().unwrap());
    let mut given = 0;
    let mut last = None;
    while given < length {
        let chunk = body.next_chunk().unwrap();
        given += chunk.bytes().len();
        last = Some(chunk);
    }
    assert_eq!(given, length);
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "the writer went with the last bytes"
    );
    let job = job(&barrier);
    waits(&job, "a chunk held");
    drop(last);
    moves(&job, "the last chunk dropped");
    assert_eq!(barrier.leases(), 0, "the body that lives holds no share");
    assert!(body.next_chunk().is_none());
    drop(body);
    barrier.open_unchanged();
}

/// The chunks of a body drop on one thread while a job waits on another: the job wakes when
/// the last drops, well before the end of its wait. Break: the drop of a lease takes it from
/// the count with no wake, and the job sees the count only at the end of its wait.
#[test]
fn the_drop_of_the_last_chunk_wakes_the_job() {
    let barrier = barrier();
    let mut body = Body::new(Parts::new(vec![CHUNK_BYTES * 3]), barrier.lease().unwrap());
    let chunks = every_chunk(&mut body);
    assert_eq!(chunks.len(), 4);
    let job = job(&barrier);
    waits(&job, "the chunks live");
    let holder = std::thread::spawn(move || {
        drop(chunks);
        drop(body);
    });
    holder.join().unwrap();
    let waited = moves(&job, "the chunks dropped on their thread");
    assert!(
        waited < PATIENCE / 2,
        "the job woke at the end of its wait: {waited:?}"
    );
    barrier.open_unchanged();
}

/// A writer of the seed `seed`: up to 8 parts of 0 to 40 KiB, many on the edges of a chunk.
fn seeded_parts(seed: u64) -> Parts {
    let mut rng = StdRng::seed_from_u64(seed);
    let edges = [
        0,
        1,
        CHUNK_BYTES - 1,
        CHUNK_BYTES,
        CHUNK_BYTES + 1,
        2 * CHUNK_BYTES,
    ];
    let count = rng.random_range(0..=8);
    let sizes = (0..count)
        .map(|_| {
            if rng.random_bool(0.4) {
                edges[rng.random_range(0..edges.len())]
            } else {
                rng.random_range(0..=40 * 1024)
            }
        })
        .collect();
    let mut parts = Parts::new(sizes);
    if rng.random_bool(0.2) {
        parts.head.clear();
    }
    if rng.random_bool(0.2) {
        parts.tail.clear();
    }
    parts
}

/// Over 500 seeded writers, the chunks joined equal what the writer writes at once. Each
/// chunk holds 1 to `CHUNK_BYTES` bytes, each but the last exactly `CHUNK_BYTES`, and `None` stays
/// `None`. Break: the room of a chunk is `CHUNK_BYTES + 1`.
#[test]
fn the_chunks_join_to_the_whole_answer() {
    let barrier = barrier();
    for seed in 0..500 {
        let parts = seeded_parts(seed);
        let whole = parts.whole();
        let mut body = Body::new(parts, barrier.lease().unwrap());
        let chunks = every_chunk(&mut body);
        for _ in 0..3 {
            assert!(body.next_chunk().is_none(), "seed {seed}: None stays None");
        }
        let joined: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.bytes().to_vec())
            .collect();
        assert!(
            joined == whole,
            "seed {seed}: the chunks join to the answer"
        );
        for (n, chunk) in chunks.iter().enumerate() {
            let size = chunk.as_ref().len();
            assert!(
                (1..=CHUNK_BYTES).contains(&size),
                "seed {seed}: chunk {n} of {size}"
            );
            if n + 1 < chunks.len() {
                assert_eq!(size, CHUNK_BYTES, "seed {seed}: chunk {n}");
            }
        }
        drop(chunks);
        assert_eq!(barrier.leases(), 0, "seed {seed}");
    }
}

/// A sealed segment that cannot be opened fails the read with a `Fault` of the kind `Io`,
/// whose text names its file. Break: `kind` gives `Damaged` for each fault.
#[test]
fn a_segment_that_does_not_open_is_an_io_fault() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut log = TestLog::new(INDEX_CACHE);
    log.open_at(DAY);
    let times: Vec<i64> = (0..20).map(|n| DAY + 1_000 * n).collect();
    log.wait(&times, &[1]);
    log.flush();
    log.open_at(DAY + 3_600_000);
    let (_, place) = log.sealed[0];
    let file = log.tree.path().join(place.path());
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let answer = read(
        &log.reads,
        &log.snapshots,
        Asked::every(Order::NEWEST_FIRST, Cursor::Newest, 100),
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let Err(ReadError::Fault(fault)) = answer else {
        panic!("not a fault: {answer:?}");
    };
    assert_eq!(fault.kind(), FaultKind::Io, "{fault}");
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    assert!(fault.to_string().contains(&name), "{fault}");
}

/// A failed syscall of `step` on a file of the store, with `errno`.
fn failed(errno: rustix::io::Errno) -> crate::durable::DurableError {
    crate::durable::DurableError::Failed {
        path: std::path::PathBuf::from("telemetry/log/2026/12/001.seg"),
        step: crate::durable::Step::Write,
        source: std::io::Error::from_raw_os_error(errno.raw_os_error()),
    }
}

/// A file system or a quota with no room is `NoRoom`, by itself and inside the error of a segment
/// or a month file, and any other failed syscall is `Io`. Break: the kind looks at the refusal of
/// the account alone.
#[test]
fn a_full_disk_or_quota_is_a_fault_of_no_room() {
    use rustix::io::Errno;
    for errno in [Errno::NOSPC, Errno::DQUOT] {
        assert_eq!(Fault::from(failed(errno)).kind(), FaultKind::NoRoom);
        let segment = SegmentError::Durable(failed(errno));
        assert_eq!(Fault::from(segment).kind(), FaultKind::NoRoom);
        let month = MonthError::Durable(failed(errno));
        assert_eq!(Fault::from(month).kind(), FaultKind::NoRoom);
    }
    assert_eq!(Fault::from(failed(Errno::IO)).kind(), FaultKind::Io);
}

/// A month file kept while a backup holds the month files is `Busy`. One kept for frames that this
/// build cannot write past is `Damaged`, as it fails again until the file changes, and a hold of
/// the backups whose lock failed is `Io`. The text of the reason is that of the close. Breaks: each
/// kept month file is `Busy`; a failed lock is `Busy`.
#[test]
fn a_month_file_is_busy_only_while_a_backup_holds_it() {
    let close = include_str!("../rollup/close.rs");
    let declared = format!("const BACKUP_HOLDS: &str = {BACKUP_HOLDS:?};");
    assert!(
        close.contains(&declared),
        "the close keeps a month file for {BACKUP_HOLDS:?}"
    );
    let kept =
        |why: &'static str| Fault::from(MonthError::Kept("rollups/2026-12.month".into(), why));
    assert_eq!(kept(BACKUP_HOLDS).kind(), FaultKind::Busy);
    for why in [
        "it holds frames that this build does not know",
        "it holds frames that do not read at its end",
    ] {
        assert_eq!(kept(why).kind(), FaultKind::Damaged, "{why}");
    }
    let lock = MonthError::Backups("the lock of prune.lock failed: EIO".into());
    assert_eq!(Fault::from(lock).kind(), FaultKind::Io);
    let held = SegmentError::BackupsHold("a backup holds the log".into());
    assert_eq!(Fault::from(held).kind(), FaultKind::Busy);
}

/// A writer that panics at the third of six parts, after two chunks were given and kept.
/// The body is kept outside `catch_unwind`, which wraps the call alone. Each later call panics
/// again, so a body that gave cut JSON never ends as a whole one. The writer dropped at the
/// panic. The two chunks share the one lease: the count is 1 while they live, the job waits until
/// both drop, and then the count is 0 with the body still alive. Break: the guard ends the
/// body with no mark of the panic, and the next call gives `None`. Break: the guard marks
/// the panic and keeps the writer and the share, and the count stays 1.
#[test]
fn a_body_whose_writer_panicked_panics_again_and_lets_the_lease_go() {
    let barrier = barrier();
    let mut parts = Parts::new(vec![CHUNK_BYTES; 6]);
    parts.head.clear();
    parts.panic_at = Some(2);
    let dropped = Arc::clone(&parts.dropped);
    let mut body = Body::new(parts, barrier.lease().unwrap());
    let first = body.next_chunk().unwrap();
    let second = body.next_chunk().unwrap();
    assert_eq!(barrier.leases(), 1);
    let panicked = catch_unwind(AssertUnwindSafe(|| body.next_chunk()));
    assert!(panicked.is_err(), "the writer panics at its third part");
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        1,
        "the writer dropped at the panic"
    );
    for _ in 0..2 {
        let again = catch_unwind(AssertUnwindSafe(|| body.next_chunk()));
        assert!(
            again.is_err(),
            "a body that panicked gives no end: {again:?}"
        );
    }
    assert_eq!(barrier.leases(), 1, "the two chunks share one lease");
    let job = job(&barrier);
    waits(&job, "two chunks live");
    drop(first);
    waits(&job, "one chunk lives");
    assert_eq!(barrier.leases(), 1);
    drop(second);
    moves(&job, "both chunks dropped");
    assert_eq!(barrier.leases(), 0, "the body that lives holds no share");
    drop(body);
    barrier.open_unchanged();
}

/// The chunks of the body of a page, joined, are the bytes of the writer of the whole page,
/// and they read as JSON, over 300 seeded pages. Break: the body writes the tail before the
/// last row.
#[test]
fn the_chunks_of_a_page_join_to_its_whole_json() {
    let barrier = barrier();
    for seed in 0..300 {
        let (page, order) = seeded_page(seed, 60, 1_200);
        let whole = page_json(page.clone(), order);
        let mut body = PageBody::new(page, order, barrier.lease().unwrap());
        let joined: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
            .flat_map(|chunk| chunk.bytes().to_vec())
            .collect();
        assert!(joined == whole, "seed {seed}: the chunks join to the page");
        let read: serde_json::Value =
            serde_json::from_slice(&joined).unwrap_or_else(|error| panic!("seed {seed}: {error}"));
        assert!(read["rows"].is_array(), "seed {seed}");
        assert_eq!(barrier.leases(), 0, "seed {seed}");
    }
}
