//! A job under load and a job after a job: a full queue with rows near the bound of the intake
//! at step 2, a purge of the clients asked after step 3 of a clear of the names, and a frame of
//! rows whose CRC does not hold, up to the boundary, in step 4.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::fault_tests::{
    after_step_2, attach_again, frames_under, spread_synced, step_until_job, synced,
};
use super::finish_tests::{client_of, client_row, open_gate, until_done};
use super::rewrite_tests::{cleared, sealed};
use super::walk_tests::{Cleared, Needles, walk};
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, taken, until};
use crate::flow::{FLUSH_BYTES, FLUSH_ROWS, Held, TAKE_BOUND};
use crate::frame::{self, Before, Body, CRC_AT, Envelope, Kind};
use crate::reads::Ask;
use crate::{Column, Cursor, Direction, Filter, Order, Privacy, QueryRow, Sort, Source, Top};

/// A row of the load: the name `n`, and a path of `len` bytes, which a clear of the names clears.
fn load_row(n: u64, len: usize) -> QueryRow {
    let mut facts = crate::testing::facts(NOW, 1, 0, Source::Forwarded);
    facts.name = Some(crate::testing::name(&format!("load-{n}.example.")));
    facts.path = Some("p".repeat(len));
    QueryRow::new(facts, Privacy::STORE_ALL)
}

/// The senders of the load.
const SENDERS: u64 = 4;

/// The numbers of the rows of one sender start at its index times this.
const SPAN: u64 = 1_000_000;

/// The length of the path of a row of the load, as `flow/writer_tests.rs` finds it: 4,096 rows
/// pass `FLUSH_BYTES` encoded, and stay within the bound of the intake in memory. With it, the
/// least encoded size of a row of the load.
fn load_size() -> (usize, usize) {
    let sizes = |n: u64, len: usize| {
        let held = Held::of(&load_row(n, len), Privacy::STORE_ALL);
        (held.bytes(), held.encoded_bytes())
    };
    let most = SENDERS * SPAN;
    let len = (100..4_000)
        .find(|len| {
            FLUSH_ROWS * sizes(most, *len).0 < TAKE_BOUND - 64_000
                && FLUSH_ROWS * sizes(0, *len).1 > FLUSH_BYTES + 64_000
        })
        .expect("a size of row");
    (len, sizes(0, len).1)
}

/// The rows of each frame of rows under the folder `log`, by a decode, and the id and the name
/// of every 97th row.
fn rows_of_frames(log: &Path) -> (Vec<usize>, Vec<(u64, String)>) {
    let (mut frames, mut names) = (Vec::new(), Vec::new());
    frames_under(log, &mut |_, body| {
        if let Body::Rows(rows) = body {
            frames.push(rows.len());
            for row in rows.iter().filter(|row| row.id % 97 == 0) {
                names.extend(row.name.map(|name| (row.id, name.to_owned())));
            }
        }
    });
    (frames, names)
}

/// Senders of the load that run until `stop`: each sends the rows of its span, with a short
/// sleep after each hundred, and counts them in `sent`.
fn senders(
    run: &Run,
    len: usize,
    stop: &Arc<AtomicBool>,
    sent: &Arc<AtomicU64>,
) -> Vec<JoinHandle<()>> {
    (0..SENDERS)
        .map(|thread| {
            let (feed, stop, sent) = (run.flow().feed(), Arc::clone(stop), Arc::clone(sent));
            std::thread::spawn(move || {
                let mut n = 0;
                while !stop.load(Ordering::Acquire) && n < SPAN {
                    feed.record_stamped(load_row(thread * SPAN + n, len));
                    sent.fetch_add(1, Ordering::AcqRel);
                    n += 1;
                    if n % 100 == 0 {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            })
        })
        .collect()
}

/// What O3-1 finds at the first wait of the writer past step 2: the items in the queue, the
/// bytes that wait, and whether the sends of the epoch before the job are drained.
type AtTheBump = (usize, usize, bool);

/// O3-1. The disk holds still from before a request of a clear of the names, so the writer waits
/// at the write of the request. Four senders fill the intake to its bound and the queue past
/// its depth, so the queue drops rows, all in the epoch before the job. The disk goes on while
/// the senders go on. The job bumps the epoch at step 2. At the first wait of the writer past
/// it, with no step of the clock, items wait in the queue, the rows that wait are at the bound,
/// and the sends of the old epoch are not drained: only a flush in step 2 frees room for them.
/// The senders go on until after the boundary. The job ends with `Done`. Each frame of rows at
/// the boundary and at the end holds at most `FLUSH_ROWS` rows and `FLUSH_BYTES` of rows, by the
/// size of a row before its clear. Each kept row is on the disk once, the kept and the lost rows
/// add up to the rows sent, and each lost row counts as a drop of a full queue. No file holds a
/// name of a row up to the line, and each row past it keeps its name. Breaks: the writer runs no
/// flush while the job is in step 2; the check of `FLUSH_BYTES` in `write_rows` is off while a
/// job runs.
#[test]
fn a_job_with_a_full_queue_and_rows_at_the_bound_ends() {
    let (len, encoded) = load_size();
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    let epoch = shared.epoch_now();
    let still = run.recorder.hold();
    let asker = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            super::ask(&shared, (Column::Name, false), ("admin", NOW), PATIENCE)
        })
    };
    assert!(
        run.recorder.until_waiting(1, PATIENCE),
        "the write of the request at the hold"
    );
    let (stop, sent) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
    );
    let senders = senders(&run, len, &stop, &sent);
    // With no step of the clock: no flush comes due before the job has to wait.
    until("the intake at its bound and drops", || {
        shared.pending() >= TAKE_BOUND - 64_000 && shared.dropped.lost_to_a_full_queue() > 0
    });
    assert_eq!(shared.epoch_now(), epoch);
    assert!(!after_step_2(&run));
    let bump: Arc<Mutex<Option<AtTheBump>>> = Arc::new(Mutex::new(None));
    shared.redaction_hooks.before_wait.every({
        let (shared, bump) = (Arc::clone(&shared), Arc::clone(&bump));
        move || {
            let past = shared.lock().redaction.after_step_2;
            let mut bump = bump.lock().unwrap();
            if past && bump.is_none() {
                *bump = Some((
                    shared.queued.load(Ordering::Acquire),
                    shared.pending(),
                    shared.epoch_drained(epoch),
                ));
            }
        }
    });
    let found = Arc::new(Mutex::new(None));
    shared.redaction_hooks.after_boundary.set({
        let (found, telemetry) = (Arc::clone(&found), run.telemetry());
        move || {
            let job = match super::job_of(&std::fs::read(telemetry.join(super::JOB_FILE)).unwrap())
            {
                super::Found::Job(job) => job,
                super::Found::None | super::Found::Unreadable => panic!("no job at the boundary"),
            };
            *found.lock().unwrap() = Some((
                job.boundary.unwrap(),
                rows_of_frames(&telemetry.join("log")),
            ));
        }
    });
    open_gate(&run);
    drop(still);
    let ticket = asker.join().unwrap().unwrap();
    until("the first wait past step 2", || {
        bump.lock().unwrap().is_some()
    });
    shared.redaction_hooks.before_wait.clear();
    let (queued, pending, drained) = bump.lock().unwrap().unwrap();
    assert!(queued > 0, "no item in the queue at the bump");
    assert!(
        pending >= TAKE_BOUND - 64_000,
        "{pending} bytes wait at the bump"
    );
    assert!(!drained, "the old epoch drained before a flush");
    let began = Instant::now();
    while found.lock().unwrap().is_none() {
        assert!(
            began.elapsed() < PATIENCE,
            "the boundary: not within {PATIENCE:?}"
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    // The senders go on past the boundary for a time.
    for _ in 0..20 {
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    stop.store(true, Ordering::Release);
    for sender in senders {
        sender.join().unwrap();
    }
    until_done(&run, ticket);
    run.flush_until("every kept row", |_| {
        shared.pending() == 0 && shared.queued.load(Ordering::Acquire) == 0
    });
    let (boundary, (frames, names)) = found.lock().unwrap().take().unwrap();
    let (after, _) = rows_of_frames(&run.telemetry().join("log"));
    for rows in frames.iter().chain(&after) {
        assert!(
            *rows <= FLUSH_ROWS && *rows * encoded <= FLUSH_BYTES,
            "a frame of {rows} rows of {encoded} bytes"
        );
    }
    let ids = run.ids_on_disk();
    let once: BTreeSet<u64> = ids.iter().copied().collect();
    assert_eq!(once.len(), ids.len(), "a row twice on the disk");
    let lost = shared.dropped.ever();
    assert_eq!(lost, shared.dropped.lost_to_a_full_queue());
    assert_eq!(ids.len() as u64 + lost, sent.load(Ordering::Acquire));
    // Each row past the line keeps its name, and some are there.
    let mut past = 0;
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            for row in rows.iter().filter(|row| row.id > boundary.line) {
                assert!(row.name.is_some(), "the row {} past the line", row.id);
                past += 1;
            }
        }
    });
    assert!(past > 0, "no row past the line");
    let needles = Needles {
        names: names
            .into_iter()
            .filter(|(id, _)| *id <= boundary.line)
            .map(|(_, name)| name)
            .collect(),
        ..Needles::default()
    };
    assert!(!needles.names.is_empty());
    let cleared_of = Cleared {
        line: boundary.line,
        rows: vec![Column::Name],
        lists: Vec::new(),
        through: Some(boundary.segment),
    };
    let found = walk(run.root.path(), &needles, &cleared_of).found;
    assert!(found.is_empty(), "{found:#?}");
}

/// The rows A of O5-1.
const A: std::ops::Range<u64> = 10..16;

/// The rows B of O5-1.
const B: std::ops::Range<u64> = 20..26;

/// The rows C of O5-1.
const C: std::ops::Range<u64> = 30..36;

/// Send the rows `numbers` of [`client_row`] at `at`, sync them, and give their ids.
fn send_rows(run: &Run, numbers: std::ops::Range<u64>, at: i64) -> BTreeSet<u64> {
    let before: BTreeSet<u64> = run.ids_on_disk().into_iter().collect();
    let feed = run.flow().feed();
    for n in numbers.clone() {
        feed.record_stamped(client_row(n, at));
    }
    taken(run);
    synced(run);
    let ids: BTreeSet<u64> = run
        .ids_on_disk()
        .into_iter()
        .filter(|id| !before.contains(id))
        .collect();
    assert_eq!(ids.len(), numbers.count());
    ids
}

/// The rows of the log of `run` by id: whether each holds its name, and whether it holds its
/// client.
fn fields(run: &Run) -> std::collections::BTreeMap<u64, (bool, bool)> {
    let mut fields = std::collections::BTreeMap::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            for row in rows {
                fields.insert(row.id, (row.name.is_some(), row.client.is_some()));
            }
        }
    });
    fields
}

/// The values of the clients of the rows `numbers` of [`client_row`].
fn client_needles(numbers: impl IntoIterator<Item = u64>) -> Needles {
    let mut needles = Needles::default();
    for n in numbers {
        let (client, name, group, via) = client_of(n);
        needles.addresses.extend([client, via]);
        needles.client_texts.extend([name, group]);
    }
    needles
}

/// The texts of the client of the row `n` of [`client_row`] as a JSON answer quotes them.
fn quoted_client(n: u64) -> [String; 3] {
    let (client, name, group, _) = client_of(n);
    [
        format!("\"{client}\""),
        format!("\"{name}\""),
        format!("\"{group}\""),
    ]
}

/// The client keys of every hourly list under the folder `telemetry`.
fn client_keys(telemetry: &Path) -> Vec<String> {
    let mut keys = Vec::new();
    for folder in ["log", "rollups"] {
        frames_under(&telemetry.join(folder), &mut |_, body| {
            if let Body::HourlyLists(lists) = body {
                keys.extend(
                    lists
                        .lists
                        .clients
                        .entries
                        .iter()
                        .map(|entry| entry.key.to_owned()),
                );
            }
        });
    }
    keys
}

/// The text of a page of the newest rows of `run`.
fn page_text(run: &Run) -> String {
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: Order {
            sort: Sort::Time,
            direction: Direction::Descending,
        },
        cursor: Cursor::Newest,
        limit: 100,
        filter: &filter,
    };
    let mut page = run.flow().page(&ask).unwrap();
    let out: Vec<u8> = std::iter::from_fn(|| page.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    String::from_utf8(out).unwrap()
}

/// The text of the top list of the clients of `run`.
fn top_text(run: &Run) -> String {
    let mut top = run
        .flow()
        .top(Top::Clients, NOW - HOUR, NOW + 2 * HOUR, 100)
        .unwrap();
    let out: Vec<u8> = std::iter::from_fn(|| top.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    String::from_utf8(out).unwrap()
}

/// O5-1. Rows A, then a clear of the names. Once its boundary is written, rows B, then a purge
/// of the clients, which goes to the next job. The second job pauses after the first ends, and
/// rows C come after its boundary. Both jobs end in the run. The line of the second job is above
/// each id of B and above the line of the first. A holds no name and no client, B keeps its
/// names and holds no client, C keeps both. No file, no hourly list, no page and no top list of
/// the clients names a client of A or B. The controls: after the first job, the hourly lists
/// name a client of A, and at the end the page and the top list name the clients of C. Break:
/// the change-over in memory gives the next job the boundary of the job that ended, past its
/// step 1, while its job file holds none.
#[test]
fn a_purge_of_clients_after_step_3_of_a_clear_draws_its_own_line() {
    let run = Run::started();
    let at = NOW;
    let a = send_rows(&run, A, at);
    let first = run
        .flow()
        .redact(Column::Name, false, "admin", at, PATIENCE)
        .unwrap();
    let one = step_until_job(&run, "the boundary of the first job", |job| {
        job.id == first.job() && job.boundary.is_some()
    })
    .boundary
    .unwrap();
    let at = run.flow().shared().clock.wall_ms();
    let b = send_rows(&run, B, at);
    let second = run
        .flow()
        .redact(Column::Client, true, "admin", at, PATIENCE)
        .unwrap();
    assert_ne!(second.job(), first.job());
    // The gate shuts again once the first job ends, so the second waits after its step 4.
    run.flow().shared().redaction_hooks.after_publish.set({
        let shared = Arc::clone(run.flow().shared());
        move || {
            shared
                .redaction_hooks
                .let_finish
                .store(false, std::sync::atomic::Ordering::Release);
        }
    });
    step_until_job(&run, "the end of step 4 of the first job", cleared);
    // A control: a clear with no purge keeps the clients in the hourly lists.
    let keys = client_keys(&run.telemetry());
    assert!(
        A.into_iter()
            .any(|n| keys.contains(&client_of(n).0.to_string())),
        "no client of A in {keys:?}"
    );
    open_gate(&run);
    until_done(&run, first);
    let two = step_until_job(&run, "the boundary of the second job", |job| {
        job.id == second.job() && job.boundary.is_some()
    })
    .boundary
    .unwrap();
    let at = run.flow().shared().clock.wall_ms();
    let c = send_rows(&run, C, at);
    step_until_job(&run, "the end of step 4 of the second job", cleared);
    open_gate(&run);
    until_done(&run, second);
    assert!(two.line > one.line, "{} after {}", two.line, one.line);
    assert!(
        b.iter().all(|id| *id > one.line && *id <= two.line),
        "{b:?}"
    );
    assert!(c.iter().all(|id| *id > two.line), "{c:?}");
    let fields = fields(&run);
    for (rows, kept) in [
        (&a, (false, false)),
        (&b, (true, false)),
        (&c, (true, true)),
    ] {
        for id in rows {
            assert_eq!(fields.get(id), Some(&kept), "row {id}");
        }
    }
    let names = Needles {
        names: A.map(|n| format!("host-{n}.example.")).collect(),
        ..Needles::default()
    };
    let by_first = Cleared {
        line: one.line,
        rows: vec![Column::Name],
        lists: Vec::new(),
        through: Some(one.segment),
    };
    let found = walk(run.root.path(), &names, &by_first).found;
    assert!(found.is_empty(), "{found:#?}");
    let by_second = Cleared {
        line: two.line,
        rows: vec![Column::Client],
        lists: vec![Column::Client],
        through: Some(two.segment),
    };
    let found = walk(run.root.path(), &client_needles(A.chain(B)), &by_second).found;
    assert!(found.is_empty(), "{found:#?}");
    let keys = client_keys(&run.telemetry());
    for n in A.chain(B) {
        let client = client_of(n).0.to_string();
        assert!(!keys.contains(&client), "{client} in {keys:?}");
    }
    let (page, top) = (page_text(&run), top_text(&run));
    for n in A.chain(B) {
        for value in quoted_client(n) {
            assert!(!page.contains(&value), "{value} in the page");
            assert!(!top.contains(&value), "{value} in the top list");
        }
    }
    // The controls: the page and the top list name the clients of C.
    for n in C {
        assert!(page.contains(&quoted_client(n)[0]), "{n} not in {page}");
    }
    assert!(
        C.into_iter().any(|n| top.contains(&quoted_client(n)[0])),
        "no client of C in {top}"
    );
}

/// A frame of a file: its place, its length and its kind, and the ids and the names of its rows.
struct Seen {
    at: usize,
    len: usize,
    kind: Kind,
    ids: Vec<u64>,
    names: Vec<String>,
}

/// The frames of the file at `path`.
fn frames_of(path: &Path) -> Vec<Seen> {
    let bytes = std::fs::read(path).unwrap();
    let (mut at, mut frames, mut unpacked) = (0, Vec::new(), Vec::new());
    while let Ok(frame::Read::Valid { header, body }) =
        frame::read(&bytes, at, Before::default(), &mut unpacked)
    {
        let (ids, names) = match &body {
            Body::Rows(rows) => (
                rows.iter().map(|row| row.id).collect(),
                rows.iter()
                    .filter_map(|row| row.name.map(str::to_owned))
                    .collect(),
            ),
            _ => (Vec::new(), Vec::new()),
        };
        frames.push(Seen {
            at,
            len: header.frame_len(),
            kind: header.kind,
            ids,
            names,
        });
        at += header.frame_len();
    }
    frames
}

/// The unpacked body of the frame at `at` of `bytes`, by its envelope, with no check of its CRC.
fn unpacked_raw(bytes: &[u8], at: usize) -> Vec<u8> {
    let rest = &bytes[at..];
    let envelope = Envelope::parse(rest).unwrap();
    let packed = &rest[envelope.header_len as usize..envelope.frame_len()];
    zstd::bulk::decompress(packed, envelope.unpacked_len as usize).unwrap()
}

/// The files under the folder `folder` whose raw bytes hold `needle`.
fn holding(folder: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![folder.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|at| at == needle))
            {
                found.push(path);
            }
        }
    }
    found
}

/// O2-1. Small segments of frames of three rows each. While the run is stopped, the CRC of the
/// second frame of rows of a sealed segment with three frames of rows or more is damaged, between
/// two valid frames. The controls: after the start, the segment holds the bytes of the whole
/// damaged frame, and an unpack of its body with no check of its CRC shows a name of its rows.
/// Then a clear of the names ends. No file under `log/` holds the bytes of the damaged frame,
/// the walk finds no name and no span that does not decode, and the rows of the valid frames of
/// that segment keep their ids. Breaks: step 4 keeps the bytes of a frame that does not read;
/// step 4 refuses a segment with a frame that does not read.
#[test]
fn a_damaged_frame_up_to_the_boundary_goes_in_step_4() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(free());
    run.until_started();
    for _ in 0..12 {
        spread_synced(&run, 3, NOW);
    }
    let (number, path, frames) = sealed(&run)
        .into_iter()
        .map(|(number, (path, _, _))| {
            let frames = frames_of(&run.telemetry().join(&path));
            (number, path, frames)
        })
        .find(|(_, _, frames)| {
            frames
                .iter()
                .filter(|frame| frame.kind == Kind::Rows)
                .count()
                >= 3
        })
        .expect("a sealed segment with three frames of rows");
    let rows: Vec<&Seen> = frames
        .iter()
        .filter(|frame| frame.kind == Kind::Rows)
        .collect();
    let damaged = rows[1];
    let kept: Vec<u64> = rows
        .iter()
        .filter(|frame| frame.at != damaged.at)
        .flat_map(|frame| frame.ids.clone())
        .collect();
    let file = run.telemetry().join(&path);
    assert!(run.stop());
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[damaged.at + CRC_AT] ^= 0xff;
    std::fs::write(&file, &bytes).unwrap();
    let frame_bytes = bytes[damaged.at..damaged.at + damaged.len].to_vec();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(
        sealed(&run).contains_key(&number),
        "the start reads it as sealed"
    );
    // The controls: the damaged frame is in the segment, and its body holds a name.
    assert_eq!(
        holding(&run.telemetry().join("log"), &frame_bytes),
        std::slice::from_ref(&file)
    );
    let needle = damaged.names[0].clone();
    let unpacked = unpacked_raw(&std::fs::read(&file).unwrap(), damaged.at);
    assert!(
        unpacked
            .windows(needle.len())
            .any(|at| at == needle.as_bytes()),
        "the name in the unpacked body"
    );
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the end of step 4", cleared);
    let boundary = job.boundary.unwrap();
    assert!(number <= boundary.segment);
    open_gate(&run);
    until_done(&run, ticket);
    let held = holding(&run.telemetry().join("log"), &frame_bytes);
    assert!(held.is_empty(), "{held:?}");
    let needles = Needles {
        names: rows.iter().flat_map(|frame| frame.names.clone()).collect(),
        ..Needles::default()
    };
    let cleared_of = Cleared {
        line: boundary.line,
        rows: vec![Column::Name],
        lists: Vec::new(),
        through: Some(boundary.segment),
    };
    walk(run.root.path(), &needles, &cleared_of).assert_clean(&[], "after the job");
    let ids: BTreeSet<u64> = run.ids_on_disk().into_iter().collect();
    for id in &kept {
        assert!(ids.contains(id), "the row {id} of a valid frame");
    }
}
