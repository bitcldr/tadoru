//! The crash images of the store that the server runs, each beside every state of the part
//! `query_log` of the state file that can stand beside it. The part records each write that it
//! commits: the begin of a start, each later reservation of ids, and the record of a redaction.
//! At each commit the test records the commit in the recorder of the disk and keeps a copy of the
//! state file, made by `VACUUM INTO` on a connection of its own, which holds the committed data
//! of the log of SQLite. A history kept apart from the images says what each image must keep.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::durable::hooks::Recorder;
use crate::durable::images::{Entry, Image};
use crate::flow::testing::{NOW, PATIENCE, row, until};
use crate::flow::{FLUSH_EVERY, Manual, Outcome};
use crate::reads::{Ask, ReadError};
use crate::{Column, Filter, LogStore, Privacy, Running};

/// The name of the state file in the state root.
const STATE: &str = sqlite_base::part::FILE;

/// The least starts of the matrix: the run gives 196, and far fewer means that the matrix lost
/// images.
const STARTS_AT_LEAST: usize = 180;

/// The name of the job file of a redaction in the tree.
const JOB: &str = "redaction.pending";

/// The names of the rows of the run that the redaction clears: `host-<n>.example.`.
const CLEARED: &str = "host-";

/// The number of the row that each start again takes after its checks, `host-99.example.`,
/// which no redaction cleared.
const NEW: u64 = 99;

/// Whether `name` is of a row that the redaction of the run cleared.
fn cleared(name: &str) -> bool {
    name.starts_with(CLEARED) && name != format!("{CLEARED}{NEW}.example.")
}

/// The state root of a run, the recorder at it, and the copies of the part.
struct Recorded {
    root: tempfile::TempDir,
    copies: tempfile::TempDir,
    recorder: Arc<Recorder>,
    /// The copy before the first commit, then one for each commit, in order, with its label.
    states: Arc<Mutex<Vec<(String, PathBuf)>>>,
}

/// What the run did, kept apart from the images: each id that a page gave and each id that a
/// sync covered, each with the mark of the recorder by which it was so.
#[derive(Default)]
struct History {
    given: Vec<(usize, BTreeSet<u64>)>,
    synced: Vec<(usize, BTreeSet<u64>)>,
}

impl History {
    /// The highest id that a page gave before a cut after `cut` ops.
    fn given_at(&self, cut: usize) -> Option<u64> {
        self.given
            .iter()
            .filter(|(mark, _)| *mark <= cut)
            .filter_map(|(_, ids)| ids.last().copied())
            .max()
    }

    /// Keep the ids of a page that `recorder` saw by now.
    fn gave(&mut self, recorder: &Recorder, rows: &[(u64, Option<String>)]) {
        self.given
            .push((recorder.mark(), rows.iter().map(|(id, _)| *id).collect()));
    }

    /// The ids that an image cut after `cut` ops holds.
    fn synced_at(&self, cut: usize) -> BTreeSet<u64> {
        self.synced
            .iter()
            .filter(|(mark, _)| *mark <= cut)
            .flat_map(|(_, ids)| ids.iter().copied())
            .collect()
    }
}

/// Copy the part of `from` into a new file `to` by `VACUUM INTO`.
fn copy_part(from: &Path, to: &Path) {
    let connection = rusqlite::Connection::open(from).unwrap();
    connection
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
}

/// A state root with the part made, a copy of the part as it stands, and a recorder at the root
/// that records each commit of the part and keeps a copy of it.
fn recorded() -> Recorded {
    let root = tempfile::tempdir().unwrap();
    let copies = tempfile::tempdir().unwrap();
    crate::testing::make_part(root.path());
    let file = root.path().join(STATE);
    let first = copies.path().join("0-none.sqlite");
    copy_part(&file, &first);
    let states = Arc::new(Mutex::new(vec![(String::from("none"), first)]));
    let recorder = Recorder::attach(root.path());
    crate::part::hooks::at_each_commit(&file, {
        let (recorder, states, folder, file) = (
            Arc::clone(&recorder),
            Arc::clone(&states),
            copies.path().to_path_buf(),
            file.clone(),
        );
        move |label| {
            recorder.commit(label);
            let mut states = states.lock().unwrap();
            let copy = folder.join(format!("{}-{label}.sqlite", states.len()));
            copy_part(&file, &copy);
            states.push((label.to_owned(), copy));
        }
    });
    Recorded {
        root,
        copies,
        recorder,
        states,
    }
}

/// The id and the name of each row of a page of every row of `store`, read again while the
/// store answers that it clears or is busy.
fn rows(store: &LogStore) -> Vec<(u64, Option<String>)> {
    rows_stepping(store, None)
}

/// [`rows`], with `clock` stepped by 10 seconds before each read again, so a job of a
/// redaction that waits for the end of an hour ends soon.
fn rows_stepping(store: &LogStore, clock: Option<&Manual>) -> Vec<(u64, Option<String>)> {
    let filter = Filter::default();
    let ask = Ask {
        from: i64::MIN,
        to: i64::MAX,
        order: crate::cursor::Order {
            sort: crate::cursor::Sort::Time,
            direction: crate::cursor::Direction::Descending,
        },
        cursor: crate::cursor::Cursor::Newest,
        limit: 1000,
        filter: &filter,
    };
    let began = Instant::now();
    let mut body = loop {
        match store.flow().unwrap().page(&ask) {
            Ok(body) => break body,
            Err(ReadError::Clearing | ReadError::Busy(_)) if began.elapsed() < PATIENCE => {
                if let Some(clock) = clock {
                    clock.step(Duration::from_secs(10));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{error:?}"),
        }
    };
    let bytes: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
        .flat_map(|chunk| chunk.bytes().to_vec())
        .collect();
    let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_u64().unwrap(),
                row["name"].as_str().map(str::to_owned),
            )
        })
        .collect()
}

/// The names of the rows that the segments under `telemetry` hold, decoded from their frames.
fn names_on_disk(telemetry: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut walk = vec![telemetry.join("log")];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let (mut at, mut unpacked) = (0, Vec::new());
            while let Ok(crate::frame::Read::Valid { header, body }) =
                crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
            {
                if let crate::frame::Body::Rows(rows) = &body {
                    names.extend(rows.iter().filter_map(|row| row.name.map(str::to_owned)));
                }
                at += header.frame_len();
            }
        }
    }
    names
}

/// The highest id that a sync covers in the flow of `store`.
fn synced(store: &LogStore) -> u64 {
    store
        .flow()
        .map(|flow| flow.published_snapshot().synced().unwrap_or(0))
        .unwrap_or(0)
}

/// Let the intake take each row sent, and publish them, until the reads see `count` rows.
fn shown(running: &Running, clock: &Manual, count: usize) {
    crate::testing::until_taken(&running.store);
    clock.step(Duration::from_secs(1));
    crate::testing::until_rows(&running.store, count);
}

/// Wait until the reads see `count` rows, then flush and wait until a sync covers each. Keep in
/// `history` what a page gave and what the sync covered, from the mark of the recorder.
fn sync_rows(
    running: &Running,
    clock: &Manual,
    recorded: &Recorded,
    history: &mut History,
    count: usize,
) {
    shown(running, clock, count);
    let seen = rows(&running.store);
    assert_eq!(seen.len(), count);
    let newest = seen.iter().map(|(id, _)| *id).max().unwrap();
    history.gave(&recorded.recorder, &seen);
    crate::testing::step_store(clock, FLUSH_EVERY);
    until("a sync of the rows", || synced(&running.store) >= newest);
    history.synced.push((
        recorded.recorder.mark(),
        seen.iter().map(|(id, _)| *id).collect(),
    ));
}

/// Let the job of a redaction of the flow of `store` go past its step 4, as a test build holds
/// it there until a test lets it go.
fn open_gate(store: &LogStore) {
    store
        .flow()
        .unwrap()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, std::sync::atomic::Ordering::Release);
}

/// Step the clock by 10 seconds at a time until the job of `ticket` ended.
fn until_done(flow: &crate::flow::Flow, clock: &Manual, ticket: crate::flow::Ticket) {
    let began = Instant::now();
    loop {
        match flow.wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(_) => return,
            Outcome::Pending | Outcome::TimedOut if began.elapsed() < PATIENCE => {
                clock.step(Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(2));
            }
            outcome => panic!("the redaction: {outcome:?}, {:?}", flow.health()),
        }
    }
}

/// The run: a start up to its first sync, a second reservation of ids, rows that wait, and a
/// redaction of the names that records its end. Gives the history, and the mark of the end.
fn the_run(recorded: &Recorded) -> (History, usize, i64) {
    let mut history = History::default();
    let clock = Manual::at(NOW);
    let mut running = LogStore::start_unplaced_on(Arc::clone(&clock));
    for n in 1..=3 {
        running.log.record_stamped(row(NOW, n));
    }
    crate::testing::place_on_disk(
        &mut running.placer,
        recorded.root.path(),
        Privacy::STORE_ALL,
    );
    crate::testing::until_ready(&running.store);
    open_gate(&running.store);
    sync_rows(&running, &clock, recorded, &mut history, 3);
    // A second range of ids: the intake asks for it at its next row, and the flush commits it.
    running
        .store
        .flow()
        .unwrap()
        .shared()
        .lock()
        .ids
        .as_mut()
        .unwrap()
        .due_for_tests();
    for n in 4..=6 {
        running.log.record_stamped(row(NOW + 1, n));
    }
    sync_rows(&running, &clock, recorded, &mut history, 6);
    assert!(
        recorded
            .states
            .lock()
            .unwrap()
            .iter()
            .any(|(label, _)| label == "reserve"),
        "the run reserved a second range"
    );
    // Rows that wait, which a page gives and no sync covers yet.
    for n in 7..=8 {
        running.log.record_stamped(row(NOW + 2, n));
    }
    shown(&running, &clock, 8);
    history.gave(&recorded.recorder, &rows(&running.store));
    // The redaction of the names of every row sent so far.
    let flow = running.store.flow().unwrap();
    let ticket = flow
        .redact(Column::Name, false, "admin", clock.wall_ms(), PATIENCE)
        .unwrap();
    // The job waits for the end of the hour of the rows, so the clock runs fast until it ends.
    until_done(&flow, &clock, ticket);
    drop(flow);
    assert!(
        rows(&running.store)
            .iter()
            .all(|(_, name)| name.as_deref().is_none_or(|name| !cleared(name))),
        "the redaction cleared the names"
    );
    let end = recorded.recorder.mark();
    drop(running);
    // Each image starts again at the wall time of the start of the run, as after a step of the
    // clock back: the line of the clock then gives no id past those of the run, so only the end
    // that the part holds and the newest id of the log keep the ids apart.
    (history, end, NOW)
}

/// Whether the job of the redaction ended before the cut of `image`, by its ops: the record
/// committed, and the tree holds no job file. Each cleared name must then stay cleared.
fn job_ended(image: &Image) -> bool {
    image.commits().iter().any(|label| label == "record")
        && image.file(&format!("telemetry/{JOB}")).is_none()
}

/// What a start again on an image checks: the tree without the state file, the commits before
/// the cut, the synced ids, the highest id that a page gave, and whether the job ended.
type Key = (
    Vec<(String, Entry)>,
    usize,
    BTreeSet<u64>,
    Option<u64>,
    bool,
);

/// The key of an image: two images with one key start the same way and meet the same checks.
fn key(image: &Image, history: &History) -> Key {
    let tree = image
        .tree()
        .iter()
        .filter(|(path, _)| !path.starts_with(STATE))
        .map(|(path, entry)| (path.clone(), entry.clone()))
        .collect();
    (
        tree,
        image.commits().len(),
        history.synced_at(image.cut),
        history.given_at(image.cut),
        job_ended(image),
    )
}

/// Whether the choices of an image are within the few that this matrix takes for each write
/// that no sync covered: kept, lost, its size alone, and a prefix of half its bytes, for one
/// write at most. The tests of the layer and of the segment cover each prefix of a write.
fn taken(image: &Image) -> bool {
    let said = image.describe();
    if said.contains("LostSector") || said.contains("Pages") {
        return false;
    }
    let prefixes: Vec<&str> = said
        .split("; ")
        .filter(|op| op.contains("Prefix("))
        .collect();
    match prefixes.as_slice() {
        [] => true,
        [op] => half_prefix(op),
        _ => false,
    }
}

/// Whether the choice of one op, as `describe` gives it, `<n> [write <path> <at>+<len>]:
/// Prefix(<kept>)`, keeps half of the bytes of its write.
fn half_prefix(op: &str) -> bool {
    let len = op
        .split_once("]:")
        .and_then(|(line, _)| line.rsplit_once('+'))
        .and_then(|(_, len)| len.parse::<usize>().ok());
    let kept = op
        .split_once("Prefix(")
        .and_then(|(_, rest)| rest.split_once(')'))
        .and_then(|(kept, _)| kept.parse::<usize>().ok());
    matches!((len, kept), (Some(len), Some(kept)) if kept == len / 2)
}

/// Start a store on the image `image` beside the part `part`, at the wall time `wall`, and
/// check it against `history`.
/// A store started again on an image: its state root, the store, its clock with a ticker, and
/// whether the start checked that no cleared name reads back.
struct Again {
    root: tempfile::TempDir,
    running: Running,
    clock: Arc<Manual>,
    _ticking: crate::testing::Ticking,
    checked_cleared: bool,
}

fn start_again(image: &Image, part: &Path, wall: i64, history: &History) -> Again {
    let said = image.describe().to_owned();
    let root = tempfile::tempdir().unwrap();
    image.write_to(root.path()).unwrap();
    for name in image.names("") {
        if name.starts_with(STATE) {
            std::fs::remove_file(root.path().join(name)).unwrap();
        }
    }
    std::fs::copy(part, root.path().join(STATE)).unwrap();
    let clock = Manual::at(wall);
    let mut running = LogStore::start_unplaced_on(Arc::clone(&clock));
    let ticking = crate::testing::tick(&clock);
    crate::testing::place_on_disk(&mut running.placer, root.path(), Privacy::STORE_ALL);
    crate::testing::until_ready(&running.store);
    open_gate(&running.store);
    let read = rows_stepping(&running.store, Some(&clock));
    let ids: Vec<u64> = read.iter().map(|(id, _)| *id).collect();
    let unique: BTreeSet<u64> = ids.iter().copied().collect();
    assert_eq!(
        unique.len(),
        ids.len(),
        "{said}: an id reads twice: {ids:?}"
    );
    let lost: Vec<u64> = history
        .synced_at(image.cut)
        .difference(&unique)
        .copied()
        .collect();
    assert!(lost.is_empty(), "{said}: synced rows lost: {lost:?}");
    let checked_cleared = job_ended(image);
    if checked_cleared {
        let found: Vec<String> = read
            .iter()
            .filter_map(|(_, name)| name.clone())
            .chain(names_on_disk(&root.path().join("telemetry")))
            .filter(|name| cleared(name))
            .collect();
        assert!(
            found.is_empty(),
            "{said}: cleared names read back: {found:?}"
        );
    }
    // A new row gets an id that no page gave.
    running.log.record_stamped(row(wall, NEW));
    let began = Instant::now();
    let newest = loop {
        let now = rows_stepping(&running.store, Some(&clock));
        if now.len() > ids.len() {
            break now.iter().map(|(id, _)| *id).max().unwrap();
        }
        assert!(
            began.elapsed() < PATIENCE,
            "{said}: the new row never read, beside {ids:?}: {:?}",
            running.store.reports()
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    let given = history.given_at(image.cut).unwrap_or(0);
    assert!(
        newest > given,
        "{said}: the new row took {newest}, at or below {given} that a page gave"
    );
    Again {
        root,
        running,
        clock,
        _ticking: ticking,
        checked_cleared,
    }
}

/// Each crash image from the attach of the recorder to the end of the run, beside each
/// committed state of the part before its cut, the state before the first commit included,
/// starts again: each synced row reads once, a new row gets an id above each id that a page
/// gave before the cut, and where the job ended before the cut, its record committed and its
/// job file gone, no cleared name reads back, in a page or in a frame of the log. Two images
/// start apart where any of these checks differs for them. The run covers the start to its
/// first sync, a second reservation of ids, rows that wait, and a redaction that records its
/// end. Break: the rename of a segment that the job wrote again is not synced, so the removal of
/// the job file reaches the disk first.
#[test]
fn each_image_starts_again_beside_each_state_of_the_part() {
    let recorded = recorded();
    let (history, end, wall) = the_run(&recorded);
    let states = recorded.states.lock().unwrap().clone();
    let labels: Vec<&str> = states.iter().map(|(label, _)| label.as_str()).collect();
    assert!(
        labels.starts_with(&["none", "begin"]) && labels.contains(&"reserve"),
        "{labels:?}"
    );
    assert!(labels.contains(&"record"), "{labels:?}");
    let mut seen = BTreeSet::new();
    let (mut images, mut starts, mut cleared_checks) = (0, 0, 0);
    let began = Instant::now();
    recorded.recorder.each_image(0, &mut |image| {
        if image.cut > end || !taken(image) {
            return;
        }
        images += 1;
        if !seen.insert(key(image, &history)) {
            return;
        }
        for (_, part) in &states[..=image.commits().len()] {
            let again = start_again(image, part, wall, &history);
            cleared_checks += usize::from(again.checked_cleared);
            drop(again);
            starts += 1;
            if starts % 100 == 0 {
                eprintln!("{starts} starts at {:?}", began.elapsed());
            }
        }
    });
    eprintln!(
        "{images} images, {} distinct, {starts} starts, {cleared_checks} past the end of the job, in {:?}",
        seen.len(),
        began.elapsed()
    );
    drop(recorded.copies);
    assert!(starts > STARTS_AT_LEAST, "{starts} starts");
    assert!(cleared_checks > 0, "no start came after the end of the job");
}

/// The records of redactions that the part of the state root `root` holds.
fn records_in(root: &Path) -> i64 {
    let connection = rusqlite::Connection::open(root.join(STATE)).unwrap();
    connection
        .query_row("SELECT count(*) FROM query_log_redactions", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// The commit of the record lost: each crash image whose tree holds the job file of the
/// redaction, beside each state of the part before its cut that holds no record, also where the
/// image is cut after the record committed. The start goes on with the job and ends it: the job
/// file goes, the part holds its record, and no name that the job clears reads back, in a page or
/// in a frame of the log. Break: skip the job file at a start whose part holds no record.
#[test]
fn a_lost_record_of_a_redaction_ends_its_job_at_the_start() {
    let recorded = recorded();
    let (history, end, wall) = the_run(&recorded);
    let states = recorded.states.lock().unwrap().clone();
    let record = states
        .iter()
        .position(|(label, _)| label == "record")
        .expect("the run recorded its redaction");
    let job = format!("telemetry/{JOB}");
    let mut seen = BTreeSet::new();
    let mut starts = 0;
    recorded.recorder.each_image(0, &mut |image| {
        if image.cut > end
            || !taken(image)
            || image.file(&job).is_none()
            || !seen.insert(key(image, &history))
        {
            return;
        }
        let parts = image.commits().len().min(record - 1);
        for (_, before) in &states[..=parts] {
            let said = image.describe().to_owned();
            let again = start_again(image, before, wall, &history);
            let began = Instant::now();
            while again.root.path().join(&job).exists() {
                assert!(began.elapsed() < PATIENCE, "{said}: the job never ended");
                again.clock.step(Duration::from_secs(10));
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(records_in(again.root.path()) > 0, "{said}: no record");
            let found: Vec<String> = rows_stepping(&again.running.store, Some(&again.clock))
                .into_iter()
                .filter_map(|(_, name)| name)
                .chain(names_on_disk(&again.root.path().join("telemetry")))
                .filter(|name| cleared(name))
                .collect();
            assert!(
                found.is_empty(),
                "{said}: cleared names read back: {found:?}"
            );
            starts += 1;
        }
    });
    eprintln!("{starts} starts with the record lost");
    assert!(starts > 0, "no image holds the job past its record");
}
