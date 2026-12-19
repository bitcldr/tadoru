//! The pages of a flow: a body and its chunks hold the job of a redaction until the last of them
//! drops, also in `Bytes`, a page refuses while a job holds, a row shows what the privacy of the
//! read lets it hold, and a cursor of a page before stays good where the ceiling fell, across a
//! start, and while the start has given no ids yet. A page of a start with a job file refuses as
//! the job does, and one of a start that stopped, with the job file or with no ids, ends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::cursor::{Cursor, Direction, Order, Sort};
use crate::durable::Tree;
use crate::flow::testing::{NOW, PATIENCE, Run, free, send, shown, taken, until};
use crate::flow::{Cleared, Outcome, Ticket};
use crate::frame::Kind;
use crate::keep_out::KeepBackupsOut;
use crate::reads::{Ask, BodyChunk, Busy, CHUNK_BYTES, FaultKind, PageBody, ReadError};
use crate::{Column, Filter, Privacy, QueryRow, Source};

const NEWEST: Order = Order {
    sort: Sort::Time,
    direction: Direction::Descending,
};

/// The rows of a page that the tests send, at most.
const LIMIT: usize = 1000;

/// A page of `run` from `cursor`, newest first, of every row.
fn page(run: &Run, cursor: Cursor) -> Result<PageBody, ReadError> {
    page_from(run, cursor, i64::MIN)
}

/// A page of `run` from `cursor`, newest first, of every row at `from` or later.
fn page_from(run: &Run, cursor: Cursor, from: i64) -> Result<PageBody, ReadError> {
    let filter = Filter::default();
    run.flow().page(&Ask {
        from,
        to: i64::MAX,
        order: NEWEST,
        cursor,
        limit: LIMIT,
        filter: &filter,
    })
}

/// Every chunk of `body`, in its order.
fn chunks(mut body: PageBody) -> Vec<BodyChunk> {
    std::iter::from_fn(|| body.next_chunk()).collect()
}

/// The JSON of a whole page of `run` from `cursor`.
fn json(run: &Run, cursor: Cursor) -> serde_json::Value {
    json_from(run, cursor, i64::MIN)
}

/// The JSON of a whole page of `run` from `cursor`, of the rows at `from` or later.
fn json_from(run: &Run, cursor: Cursor, from: i64) -> serde_json::Value {
    let bytes: Vec<u8> = chunks(page_from(run, cursor, from).unwrap())
        .iter()
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    serde_json::from_slice(&bytes).unwrap()
}

/// The ids of the rows of the JSON of a page, in its order.
fn ids(page: &serde_json::Value) -> Vec<i64> {
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_i64().unwrap())
        .collect()
}

/// The `after` cursor of the JSON of a page, as the id that it names.
fn after(page: &serde_json::Value) -> i64 {
    let text = page["after"].as_str().unwrap();
    text.strip_prefix("v1.").unwrap().parse().unwrap()
}

/// The leases of the barrier of `run` that are out.
fn leases(run: &Run) -> u64 {
    run.flow().shared().barrier().leases()
}

/// Whether a lease of the barrier of `run` is refused now. A lease that is granted drops at once.
fn refused(run: &Run) -> bool {
    run.flow().shared().barrier().lease().is_none()
}

/// Send `count` rows at [`NOW`], each with the longest name of its own key from `from`.
fn send_long(run: &Run, from: u32, count: u32) {
    let feed = run.flow().feed();
    for key in from..from + count {
        let mut facts = crate::testing::facts(NOW, 1, 0, Source::Cache);
        facts.name = Some(crate::testing::longest_name(key));
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
}

/// Step the clock by flushes until the files of `run` hold `count` rows.
fn on_disk(run: &Run, count: usize) {
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == count);
}

/// Write `bytes` as the file `file` of the store of `run` through the layer of files, so that the
/// recorder of `run` knows it. A file in `set-aside/` goes at the first step of a job, so while it
/// stays the job waits.
fn plant(run: &Run, file: &str, bytes: &[u8]) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    if let Some((folder, _)) = file.rsplit_once('/') {
        tree.make_folders(folder).unwrap();
    }
    let out = tree.backups_out().unwrap().unwrap();
    tree.replace(&out, file, bytes).unwrap();
}

/// Count each time a step of the job of `run` waits for a lease of the reads.
fn lease_waits(run: &Run) -> Arc<AtomicUsize> {
    let waits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&waits);
    run.flow()
        .shared()
        .redaction_hooks
        .lease_waits
        .every(move || {
            counted.fetch_add(1, Ordering::AcqRel);
        });
    waits
}

/// Let the job of `run` go past its step 4.
fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Ask the clear of the names at [`NOW`].
fn ask(run: &Run) -> Ticket {
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap()
}

/// Step the clock by a tenth of a second until `holds`.
fn tick_until(run: &Run, what: &str, holds: impl Fn() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Step the clock until the wait of `ticket` gives `Done`.
fn until_done(run: &Run, ticket: Ticket) -> Cleared {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(cleared) => return cleared,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        assert!(began.elapsed() < PATIENCE, "the end of {ticket:?}");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Step the clock by a second `seconds` times. The file at `aside` stays each time: the job waits.
fn job_waits(run: &Run, aside: &std::path::Path, seconds: u32, what: &str) {
    for _ in 0..seconds {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(aside.exists(), "a step of the job while {what}");
    }
}

/// A started run with a file in `set-aside/` and 60 rows that wait, each with a name of 1004
/// characters, so a page of them is more than twice [`CHUNK_BYTES`].
fn with_long_rows() -> (Run, std::path::PathBuf) {
    let run = Run::started();
    plant(&run, "set-aside/old-0001.seg", b"raw rows");
    let aside = run.telemetry().join("set-aside/old-0001.seg");
    send_long(&run, 0, 60);
    taken(&run);
    shown(&run, 60);
    (run, aside)
}

/// A page body of more than two chunks, half read, holds the job of a request: for ten seconds
/// the file in `set-aside/` stays. The body drops, and a chunk that it gave is still held: the
/// file stays. The chunk drops: `Done`. Each chunk holds 1 to `CHUNK_BYTES` bytes. Breaks: a body
/// gives its answer as one chunk; the body drops its share at its first chunk.
#[test]
fn a_page_body_holds_the_job_until_its_last_chunk_drops() {
    let (run, aside) = with_long_rows();
    let whole = chunks(page(&run, Cursor::Newest).unwrap());
    assert!(whole.len() > 2, "{} chunks", whole.len());
    for chunk in &whole {
        assert!((1..=CHUNK_BYTES).contains(&chunk.bytes().len()));
    }
    drop(whole);
    assert_eq!(leases(&run), 0);
    let mut body = page(&run, Cursor::Newest).unwrap();
    let first = body.next_chunk().unwrap();
    let second = body.next_chunk().unwrap();
    assert_eq!(leases(&run), 1, "one share for the body and its chunks");
    let waits = lease_waits(&run);
    let ticket = ask(&run);
    assert!(refused(&run), "a lease after the request");
    tick_until(&run, "the job waits for a lease", || {
        waits.load(Ordering::Acquire) >= 2 || !aside.exists()
    });
    job_waits(&run, &aside, 10, "a body is half read");
    drop(body);
    drop(first);
    assert_eq!(leases(&run), 1, "the share of the chunk that is held");
    job_waits(&run, &aside, 10, "a chunk is held");
    drop(second);
    assert_eq!(leases(&run), 0);
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    assert!(!aside.exists());
}

/// A chunk in `Bytes::from_owner`, cloned twice, with its body dropped: the lease is out until
/// the last `Bytes` drops. Break: a chunk holds its bytes and no share.
#[test]
fn a_chunk_in_bytes_holds_the_lease_until_the_last_clone_drops() {
    let (run, _aside) = with_long_rows();
    let mut body = page(&run, Cursor::Newest).unwrap();
    let chunk = body.next_chunk().unwrap();
    drop(body);
    let first = bytes::Bytes::from_owner(chunk);
    let (second, third) = (first.clone(), first.clone());
    assert_eq!(leases(&run), 1);
    drop(first);
    drop(second);
    assert_eq!(leases(&run), 1, "the last clone");
    drop(third);
    assert_eq!(leases(&run), 0);
    assert!(!refused(&run));
}

/// A job held after its request: a page of the flow gives `Clearing`. After `Done`, it answers.
/// Breaks: the flow makes its reads on a barrier of their own; on the barrier that grants every
/// lease.
#[test]
fn a_page_of_the_flow_refuses_while_a_job_holds() {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    shown(&run, 10);
    assert_eq!(ids(&json(&run, Cursor::Newest)).len(), 10);
    let ticket = ask(&run);
    assert!(
        matches!(page(&run, Cursor::Newest), Err(ReadError::Clearing)),
        "a page while the job holds"
    );
    open_gate(&run);
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    page(&run, Cursor::Newest).unwrap();
}

/// A row taken with `store_names` on, then the switch off before its sync: the page gives it with
/// no name. Break: the view of the page holds both switches on.
#[test]
fn a_page_shows_what_the_privacy_of_the_read_lets_a_row_hold() {
    let run = Run::started();
    send(&run, 0, 1, NOW);
    taken(&run);
    shown(&run, 1);
    let before = json(&run, Cursor::Newest);
    assert_eq!(before["rows"][0]["name"], "host-0.example.");
    run.flow().set_privacy(Privacy {
        store_names: false,
        store_clients: true,
    });
    let after = json(&run, Cursor::Newest);
    assert_eq!(ids(&after), ids(&before));
    assert!(
        after["rows"][0].get("name").is_none(),
        "{}",
        after["rows"][0]
    );
}

/// The time of the 10 rows that wait of [`with_waiting_tail`], after the 110 rows on the disk.
const TAIL: i64 = NOW + 30_000;

/// A run with 110 rows on the disk and 10 that wait at [`TAIL`], and the `after` of a page of
/// them: the id of the last row. The page asks for the rows from [`TAIL`] on, so the rows on the
/// disk, which the reads of the flow read too, are outside it.
fn with_waiting_tail() -> (Run, i64) {
    let run = Run::started();
    send(&run, 0, 110, NOW);
    taken(&run);
    on_disk(&run, 110);
    send(&run, 110, 10, TAIL);
    taken(&run);
    shown(&run, 10);
    let first = json_from(&run, Cursor::Newest, TAIL);
    assert_eq!(ids(&first).len(), 10);
    let last = after(&first);
    assert_eq!(ids(&first)[0], last);
    (run, last)
}

/// The cursor of a page with the last ten rows that wait. Their frame cannot be encoded, so they
/// count as dropped and leave the chunks, and the ceiling falls by ten: with the writer held
/// before its sync, a page from the newest says so. A page from the kept cursor gives no row at
/// or below it, and its `after` stays. Breaks: `issued` is the ceiling of the snapshot; `issued`
/// is 0.
#[test]
fn a_cursor_stays_good_where_the_ceiling_falls() {
    let (run, last) = with_waiting_tail();
    let shared = Arc::clone(run.flow().shared());
    shared.unencodable.lock().unwrap().push(Kind::Rows);
    let (entered, held) = channel::<()>();
    let (go, gate) = channel::<()>();
    shared.before_sync.set(move || {
        entered.send(()).unwrap();
        let _ = gate.recv_timeout(PATIENCE);
    });
    run.step(crate::flow::FLUSH_EVERY);
    held.recv_timeout(PATIENCE).unwrap();
    assert_eq!(
        run.flow().snapshot().waiting().count(),
        0,
        "the tail dropped"
    );
    let newest = json_from(&run, Cursor::Newest, TAIL);
    assert_eq!(ids(&newest), [] as [i64; 0]);
    assert_eq!(after(&newest), last - 10, "the ceiling fell");
    let kept = json_from(&run, Cursor::After(last), TAIL);
    assert_eq!(ids(&kept), [] as [i64; 0], "no row at or below the cursor");
    assert_eq!(after(&kept), last);
    go.send(()).unwrap();
    run.flush_until("the sync after the drop", |flow| {
        flow.shared().lock().in_flight.is_none()
    });
    let kept = json_from(&run, Cursor::After(last), TAIL);
    assert_eq!((ids(&kept).len(), after(&kept)), (0, last));
}

/// The ten rows that wait are lost at the stop, as their frame cannot be encoded. A new flow on
/// the tree reads the kept cursor with no row at or below it, and then gives each row of the new
/// run once. While the start has given no ids, a page of that cursor refuses as busy, and the
/// caller asks again. Breaks: `issued` is the ceiling of the snapshot; `issued` is 0; a page reads
/// with an `issued` of 0 while the run has no ids.
#[test]
fn a_cursor_stays_good_across_a_start_that_lost_rows() {
    let (mut run, last) = with_waiting_tail();
    run.flow()
        .shared()
        .unencodable
        .lock()
        .unwrap()
        .push(Kind::Rows);
    assert!(run.stop());
    // Two hours on, the start of the rollups closes the hour of the rows, and writes. The take-up
    // of the job by the start holds every op of the disk: the bit opens at once after it, and the
    // start then waits at the write of the close, before it gives the ids.
    run.step(Duration::from_secs(2 * 3600));
    let still = Arc::new(Mutex::new(None));
    crate::part::hooks::at_resume(&run.state_file(), {
        let (still, recorder) = (Arc::clone(&still), Arc::clone(&run.recorder));
        move || {
            *still.lock().unwrap() = Some(recorder.hold());
        }
    });
    run.start(free());
    until("the open of the bit at resume", || {
        still.lock().unwrap().is_some() && !refused(&run)
    });
    assert!(
        run.recorder.until_waiting(1, PATIENCE),
        "the start waits at a write"
    );
    assert!(run.flow().shared().lock().ids.is_none(), "no ids yet");
    assert!(
        matches!(
            page(&run, Cursor::After(last)),
            Err(ReadError::Busy(Busy::NoProgress))
        ),
        "a page with no ids"
    );
    drop(still.lock().unwrap().take());
    run.until_started();
    let first = run.flow().shared().lock().ids.as_ref().unwrap().next();
    let kept = json(&run, Cursor::After(last));
    // The synced id of the new run before its first sync is the id before its first id, past
    // `last`, as every row on the disk is at or below it: the page goes on from there.
    let first = i64::try_from(first).unwrap();
    assert!(first > last, "{first} after {last}");
    assert_eq!((ids(&kept).len(), after(&kept)), (0, first - 1));
    send(&run, 200, 5, run.flow().shared().clock.wall_ms());
    taken(&run);
    shown(&run, 5);
    let newer = json(&run, Cursor::After(last));
    let mut seen = ids(&newer);
    assert_eq!(seen.len(), 5, "{seen:?}");
    assert!(seen.iter().all(|id| *id > last), "{seen:?}");
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), 5);
}

/// A start with a job file, held by a backup before it gives the ids: the bit stays set, and a
/// page refuses as the job does, not as busy. Break: the page looks at the ids before the bit.
#[test]
fn a_page_of_a_start_with_a_job_file_refuses_as_clearing() {
    let mut run = Run::started();
    assert!(run.stop());
    std::fs::write(run.telemetry().join("redaction.pending"), b"a job file").unwrap();
    let held = Arc::new(AtomicBool::new(true));
    let tried = Arc::new(AtomicUsize::new(0));
    let keep_out: Arc<dyn KeepBackupsOut> = {
        let (held, tried) = (Arc::clone(&held), Arc::clone(&tried));
        Arc::new(move || {
            tried.fetch_add(1, Ordering::AcqRel);
            Ok((!held.load(Ordering::Acquire)).then(|| Box::new(()) as crate::keep_out::Hold))
        })
    };
    run.start(keep_out);
    tick_until(&run, "two tries of the start", || {
        tried.load(Ordering::Acquire) >= 2
    });
    assert!(run.flow().shared().lock().ids.is_none(), "no ids yet");
    assert!(refused(&run), "the bit of the job file");
    let answer = page(&run, Cursor::Newest);
    assert!(matches!(answer, Err(ReadError::Clearing)), "{answer:?}");
    held.store(false, Ordering::Release);
}

/// A start with a job file whose writes stop, here as the hold of the backups fails, never ends
/// the job: the bit stays set until a restart, and a page ends with a fault of the kind `Ended`,
/// not as clearing, so no caller asks again forever. Break: a page with the bit set is clearing
/// whatever the writer did.
#[test]
fn a_page_of_a_start_with_a_job_file_that_stopped_ends() {
    let mut run = Run::started();
    assert!(run.stop());
    std::fs::write(run.telemetry().join("redaction.pending"), b"a job file").unwrap();
    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: std::path::PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    run.start(keep_out);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert!(run.flow().shared().lock().ids.is_none(), "no ids");
    assert!(refused(&run), "the bit of the job file");
    let answer = page(&run, Cursor::Newest);
    assert!(
        matches!(&answer, Err(ReadError::Fault(fault)) if fault.kind() == FaultKind::Ended),
        "{answer:?}"
    );
}

/// A start whose writes stop before it has its ids, here as the hold of the backups fails, never
/// gives them: a page ends with a fault of the kind `Ended`, not as busy, so no caller asks again
/// forever. Break: a page with no ids is busy whatever the writer did.
#[test]
fn a_page_of_a_start_that_stopped_with_no_ids_ends() {
    let keep_out: Arc<dyn KeepBackupsOut> = Arc::new(|| {
        Err(crate::StoreError::Unopenable {
            path: std::path::PathBuf::from("prune.lock"),
            problem: String::from("the hold of the test fails"),
        })
    });
    let mut run = Run::new();
    run.start(keep_out);
    run.until("the stop", |flow| flow.health().writes_stopped.is_some());
    assert!(run.flow().shared().lock().ids.is_none(), "no ids");
    assert!(!refused(&run), "the bit is open");
    let answer = page(&run, Cursor::Newest);
    assert!(
        matches!(&answer, Err(ReadError::Fault(fault)) if fault.kind() == FaultKind::Ended),
        "{answer:?}"
    );
}
