//! Step 4 of a redaction on a segment that one trailer cannot hold: the reserve of the numbers of
//! its parts, the wait for the floor of the seals, the parts and the first part, each cut of it,
//! a retry, the count of the rows that carry a value, the stats, and the reads of the parts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fault_tests::{attach_again, frames_under, job_file, step_until_job};
use super::split_clear_tests::{Frame, segment};
use super::split_more_tests::Cuts;
use crate::durable::Tree;
use crate::durable::images::Image;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, step_shown, taken, until};
use crate::frame::{self, Body, GapCause, Job, MAX_ENTRIES};
use crate::index::Carried;
use crate::segment::{self, OpenSegment, Place, Shape};
use crate::{Column, Filter};

/// The store of the logs that the tests write before the first start.
pub(super) const STORE: [u8; 16] = [7; 16];

/// The time of the rows of the segments that the tests write before the start.
pub(super) const DAY: i64 = NOW - 2 * HOUR;

/// The rows of segment 1, from id 1.
pub(super) const FIRST_ROWS: u64 = 5;

/// A log of [`STORE`] before its first start: segment 1, sealed, with 5 rows from id 1, then the
/// segment 2 that one trailer cannot hold, with `frames` past its head, the rows of which take the
/// ids from 6, each with a name and a client.
pub(super) fn log_of(run: &Run, frames: &[Frame]) {
    log_of_at(run, frames, DAY);
}

/// [`log_of`], with the rows, the heads and the gaps at `at` and after it.
pub(super) fn log_of_at(run: &Run, frames: &[Frame], at: i64) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let place = Place::of_day(at, 1).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    let mut open =
        OpenSegment::open(&tree, place, 1, STORE, at, segment::segment_bytes(1024)).unwrap();
    let rows = (1..=FIRST_ROWS)
        .map(|id| crate::reads::testing::row(id, at + id as i64, 1))
        .collect();
    open.append(&Body::Rows(rows)).unwrap();
    open.sync().unwrap();
    open.seal(segment::Rule::Size).unwrap();
    let mut bytes = segment(2, frames);
    renumber_at(&mut bytes, FIRST_ROWS, at);
    let path = Place::of_day(at, 2).unwrap().path();
    let file = tree.create(&path).unwrap();
    file.write_at(0, &bytes).unwrap();
    file.sync_data().unwrap();
}

/// The frames of `bytes`, written again with the ids of each row past `by` and the time of the
/// day of the log, so they follow the rows of segment 1.
pub(super) fn renumber(bytes: &mut Vec<u8>, by: u64) {
    renumber_at(bytes, by, DAY);
}

/// [`renumber`], with the rows, the heads and the gaps at `time` and after it.
pub(super) fn renumber_at(bytes: &mut Vec<u8>, by: u64, time: i64) {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let frame::Read::Valid { header, body } =
            frame::read(bytes, at, frame::Before::default(), &mut unpacked).unwrap()
        else {
            panic!("a frame of the fixture does not read");
        };
        let body = match body {
            Body::Rows(rows) => Body::Rows(
                rows.into_iter()
                    .map(|mut row| {
                        row.id += by;
                        row.at = time + row.id as i64;
                        row
                    })
                    .collect(),
            ),
            Body::Head(mut head) => {
                head.opened_at = time;
                head.bound = frame::HeadBound::Unknown;
                Body::Head(head)
            }
            Body::Gap(mut gap) => {
                gap.from_at = time;
                gap.to_at = time + 1_000;
                Body::Gap(gap)
            }
            Body::Run(mut run) => {
                run.first_id += by;
                Body::Run(run)
            }
            other => other,
        };
        out.extend(frame::write(header.number, &body).unwrap());
        at += header.frame_len();
    }
    *bytes = out;
}

/// The frames of a segment past the bound of an index by its gaps: 2,100 gaps of drops, with a
/// frame of 3 rows after each 100 of them.
pub(super) fn gaps_and_rows() -> Vec<Frame> {
    let mut frames = Vec::new();
    for n in 0..2_100 {
        frames.push(Frame::Gap(GapCause::Dropped));
        if n % 100 == 99 {
            frames.push(Frame::Rows {
                rows: 3,
                name_bytes: 12,
            });
        }
    }
    frames
}

/// The frames of a segment past the bound of an index by `count` frames of one row each.
pub(super) fn single_rows(count: usize) -> Vec<Frame> {
    vec![
        Frame::Rows {
            rows: 1,
            name_bytes: 12,
        };
        count
    ]
}

/// The frames of a segment past the bound of the bytes of its names: three frames of 2,048 rows
/// with names of 1,024 bytes.
pub(super) fn long_names() -> Vec<Frame> {
    vec![
        Frame::Rows {
            rows: 2_048,
            name_bytes: 1_024,
        };
        3
    ]
}

/// A run of `log_of(frames)`, started.
pub(super) fn started(frames: &[Frame]) -> Run {
    let mut run = Run::new();
    log_of(&run, frames);
    run.start(free());
    run.until_started();
    run
}

/// Let the job of `run` finish its step 5.
pub(super) fn open_gate(run: &Run) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
}

/// Whether the job of `run` reserved its parts and still waits to write those of `number`.
pub(super) fn waits(job: &Job, number: u64) -> bool {
    job.split.iter().any(|split| split.segment == number)
}

/// Ask a redaction of `column` on `run`, and step until its reserve is in the job file and the turn
/// that wrote it ended. The writer sets its next look from the clock after that write, so a test
/// that moves the clock before the end of the turn moves the look too.
pub(super) fn reserved(run: &Run, column: Column, purge: bool) -> (super::Ticket, Job) {
    let ticket = run
        .flow()
        .redact(column, purge, "admin", NOW, PATIENCE)
        .unwrap();
    open_gate(run);
    let job = step_until_job(run, "the reserve", |job| !job.split.is_empty());
    // The writer waits at a moment past the write only once the turn of the write ended.
    run.step(Duration::from_millis(1));
    settled(run);
    (ticket, job)
}

/// Step the clock of `run` by hours, with a row at each, until the parts of the segment `number`
/// are written: the floor of the seals passes their numbers after the seal of the hour of a row
/// past them, and two more.
pub(super) fn until_parts(run: &Run, number: u64, from: u64) -> u64 {
    for hour in 0..8u64 {
        if job_file(run).is_none_or(|job| !waits(&job, number)) {
            return hour;
        }
        let now = run.clock.wall_ms();
        send(run, from + hour, 1, now);
        taken(run);
        // The row shows, then its flush, then the end of the hour, each with the writer at its end.
        step_shown(run, Duration::from_secs(61));
        settled(run);
        run.step(Duration::from_secs(3_600 - 61));
        settled(run);
    }
    assert_eq!(
        run.flow().health().redaction_stopped,
        None,
        "{:?}",
        job_file(run)
    );
    step_until_job(run, "the parts", |job| !waits(job, number));
    8
}

/// Wait, for real, until the writer of `run` ended its whole turn at the time of the clock.
pub(super) fn settled(run: &Run) {
    until("the turn of the writer", || {
        run.clock.writer_waits() >= run.clock.mono()
    });
}

/// Step the clock until the wait of `ticket` gives `Done`.
pub(super) fn until_done(run: &Run, ticket: super::Ticket) {
    let began = std::time::Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            crate::flow::Outcome::Done(_) => return,
            crate::flow::Outcome::Unknown => panic!("{ticket:?} is unknown"),
            _ => {}
        }
        assert!(
            began.elapsed() < PATIENCE,
            "the end of {ticket:?}: {:?}",
            run.flow().health()
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// What a raw walk of every segment file of `run` finds: each id with the files that hold it,
/// the ids up to `line` that hold a field of `column`, the numbers of the heads with their files,
/// and the rows that hold a field of `column`.
pub(super) struct Walked {
    pub(super) ids: BTreeMap<u64, usize>,
    pub(super) kept: Vec<u64>,
    pub(super) heads: BTreeMap<u64, usize>,
    pub(super) carrying: u64,
}

pub(super) fn walk(run: &Run, column: Column, line: u64) -> Walked {
    let mut walked = Walked {
        ids: BTreeMap::new(),
        kept: Vec::new(),
        heads: BTreeMap::new(),
        carrying: 0,
    };
    frames_under(&run.telemetry().join("log"), &mut |_, body| match body {
        Body::Head(head) => *walked.heads.entry(head.segment).or_default() += 1,
        Body::Rows(rows) => {
            for row in rows {
                *walked.ids.entry(row.id).or_default() += 1;
                let holds = crate::segment::holds(row, column);
                if holds {
                    walked.carrying += 1;
                    if row.id <= line {
                        walked.kept.push(row.id);
                    }
                }
            }
        }
        _ => {}
    });
    walked
}

/// Each segment file of `run` reads sealed, or is the open one, with at most `MAX_ENTRIES`
/// entries.
pub(super) fn assert_within_bounds(run: &Run) {
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let known = segment::survey(&tree).unwrap();
    let newest = known.iter().filter_map(|known| known.number).max();
    for known in known {
        if known.number == newest {
            continue;
        }
        assert_eq!(known.shape, Shape::Sealed, "{:?}", known.place.path());
    }
}

/// The count of `column` once a turn of the writer gave the catalog its files.
pub(super) fn until_exact(run: &Run, column: Column) -> u64 {
    let found = std::cell::Cell::new(0);
    run.flush_until("an exact count", |flow| match flow.carrying(column) {
        Ok(Carried::Exact(rows)) => {
            found.set(rows);
            true
        }
        _ => false,
    });
    found.get()
}

/// The ids of every row that pages of `run` give from `after`, `limit` rows a page, each once.
pub(super) fn pages_after(run: &Run, limit: usize) -> BTreeSet<i64> {
    let filter = Filter::default();
    let mut seen = BTreeSet::new();
    let mut after = 0;
    for _ in 0..10_000 {
        let ask = crate::reads::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: crate::cursor::Order {
                sort: crate::cursor::Sort::Time,
                direction: crate::cursor::Direction::Descending,
            },
            cursor: crate::cursor::Cursor::After(after),
            limit,
            filter: &filter,
        };
        let mut body = run.flow().page(&ask).unwrap();
        let bytes: Vec<u8> = std::iter::from_fn(|| body.next_chunk())
            .flat_map(|chunk| chunk.bytes().to_vec())
            .collect();
        let page: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        for row in page["rows"].as_array().unwrap() {
            assert!(seen.insert(row["id"].as_i64().unwrap()), "{row} twice");
        }
        after = page["after"].as_str().unwrap()[3..].parse().unwrap();
        if page["caught_up"].as_bool().unwrap() {
            return seen;
        }
    }
    panic!("the pages end")
}

/// The ids of every row of `run` on the disk, each once.
pub(super) fn on_disk(run: &Run) -> BTreeSet<i64> {
    let walked = walk(run, Column::Name, 0);
    assert!(
        walked.ids.values().all(|files| *files == 1),
        "a row twice on the disk"
    );
    walked.ids.keys().map(|id| *id as i64).collect()
}

/// S-1 and S-3. A segment past the bound of an index by its gaps clears in full: its parts and
/// the rest of the log hold no name at or below the line, each row of before is on the disk once,
/// each number is on one file, each file reads sealed, and the count of the names turns exact
/// from `AtLeast`. Break: the clear writes the old single trailer.
#[test]
fn a_segment_past_the_bound_clears_in_full_and_its_count_turns_exact() {
    let run = started(&gaps_and_rows());
    let before = walk(&run, Column::Name, u64::MAX);
    assert!(
        matches!(
            run.flow().carrying(Column::Name),
            Ok(Carried::AtLeast { files: Some(1), .. })
        ),
        "{:?}",
        run.flow().carrying(Column::Name)
    );
    let (ticket, job) = reserved(&run, Column::Name, false);
    let line = job.boundary.unwrap().line;
    let split = job.split.iter().find(|split| split.segment == 2).unwrap();
    assert_eq!(split.count, 1, "{split:?}");
    assert_eq!(job.in_work.map(|work| work.number), Some(2));
    let hours = until_parts(&run, 2, 1_000);
    assert!(
        hours < 6,
        "the parts waited for the deadline: {hours} hours"
    );
    until_done(&run, ticket);
    let after = walk(&run, Column::Name, line);
    assert_eq!(after.kept, Vec::<u64>::new(), "a name at or below the line");
    for id in before.ids.keys() {
        assert_eq!(after.ids.get(id), Some(&1), "row {id}");
    }
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
    assert_within_bounds(&run);
    let exact = until_exact(&run, Column::Name);
    assert_eq!(exact, walk(&run, Column::Name, 0).carrying);
    // The part holds the clients of its rows: the count of the clients reads it too.
    let exact = until_exact(&run, Column::Client);
    assert_eq!(exact, walk(&run, Column::Client, 0).carrying);
}

/// S-2. A segment past the bound by 2,300 frames of one row, with rows of a segment between it and
/// its part: the pages by time and from `after`, 3 rows a page, give each row on the disk once.
/// Breaks: a part leaves out its last frame; the first part keeps a frame that a part also takes.
#[test]
fn the_rows_of_a_split_read_back_once() {
    let run = started(&single_rows(2_300));
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    send(&run, 0, 20, NOW);
    taken(&run);
    run.flush_until("the rows between", |_| run.ids_on_disk().len() > 2_305);
    let (ticket, _) = reserved(&run, Column::Name, false);
    until_parts(&run, 2, 1_000);
    until_done(&run, ticket);
    run.flush_until("each row on the disk", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    let disk = on_disk(&run);
    for id in &before {
        assert!(disk.contains(&(*id as i64)), "row {id} is gone");
    }
    assert!(disk.len() >= 2_325, "{}", disk.len());
    assert_eq!(pages_after(&run, 3), disk);
    assert_eq!(pages_after(&run, 1_000), disk);
}

/// Stop `run`, and start it again on its files, with the gate of step 5 open.
pub(super) fn restart(run: &mut Run, keep_out: Arc<dyn crate::keep_out::KeepBackupsOut>) {
    assert!(run.stop());
    attach_again(run);
    run.start(keep_out);
    run.until_started();
    open_gate(run);
}

/// Step the clock until the job of `run` ended: its file is gone.
pub(super) fn until_no_job(run: &Run) {
    let began = std::time::Instant::now();
    while job_file(run).is_some() || run.telemetry().join(super::JOB_FILE).exists() {
        assert!(
            began.elapsed() < PATIENCE,
            "the end of the job: {:?} {:?}",
            job_file(run),
            run.flow().health().redaction_stopped
        );
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The entries of the catalog of `run` and those that the segments of retention give, which must
/// be the same.
pub(super) fn assert_catalog_is_retention(run: &Run) {
    let (sender, answered) = std::sync::mpsc::channel();
    *run.flow().shared().on_writer.lock().unwrap() =
        Some(Box::new(move |writer: &mut crate::flow::writer::Writer| {
            let (retain, _) = writer.fed();
            let mut entries: Vec<crate::index::SegmentEntry> = retain
                .segments()
                .iter()
                .filter_map(crate::index::SegmentEntry::of_known)
                .collect();
            entries.sort_by_key(|entry| entry.number);
            let _ = sender.send(entries);
        }));
    let retained = answered.recv_timeout(PATIENCE).unwrap();
    let (catalog, _, _) = run.flow().flow_reads().catalog().entries();
    assert_eq!(catalog, retained);
}

/// S-3b. A cut after the rename of the part of a segment past the bound of its names, whose clear
/// of the client keeps each name, then a start with no month file, so no floor and the job waits:
/// the count of the names is at least its rows, at most the rows that carry a name, and past two
/// files, the segment and its staged part. Once the deadline passes, the job ends and the count is
/// exact. Break: the start puts the staged part into the catalog.
#[test]
fn the_count_stays_a_lower_bound_while_a_start_holds_a_staged_part() {
    let mut run = started(&long_names());
    let (_, _) = reserved(&run, Column::Client, false);
    run.flow()
        .shared()
        .redaction_hooks
        .after_part
        .set(|| panic!("a cut after the rename of a part"));
    until_parts_or_stop(&run, 2);
    assert!(run.stop());
    for entry in std::fs::read_dir(run.telemetry().join("rollups")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|extension| extension == "rollup")
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    // The rows that carry a name, each once, though the segment and its part both hold some.
    let mut named = BTreeSet::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            named.extend(
                rows.iter()
                    .filter(|row| row.name.is_some())
                    .map(|row| row.id),
            );
        }
    });
    let named = named.len() as u64;
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    let counted = run.flow().carrying(Column::Name).unwrap();
    let Carried::AtLeast { rows, files } = counted else {
        panic!("{counted:?}");
    };
    assert!(
        rows <= named,
        "{rows} rows past the {named} that carry a name"
    );
    assert!(files.is_some_and(|files| files >= 2), "{files:?}");
    assert!(
        job_file(&run).is_some_and(|job| waits(&job, 2)),
        "the parts did not wait"
    );
    for hour in 0..8u64 {
        if job_file(&run).is_none() {
            break;
        }
        send(&run, 2_100 + hour, 1, run.clock.wall_ms());
        taken(&run);
        step_shown(&run, Duration::from_secs(3_600));
        settled(&run);
    }
    until_no_job(&run);
    assert_eq!(
        until_exact(&run, Column::Name),
        walk(&run, Column::Name, 0).carrying
    );
}

/// Step the clock of `run` by hours with a row at each, until the writes stop, as a cut that a
/// hook made in the write of the parts of the segment `number` stops them.
pub(super) fn until_parts_or_stop(run: &Run, number: u64) {
    for hour in 0..8u64 {
        if run.flow().health().writes_stopped.is_some() {
            return;
        }
        if job_file(run).is_some_and(|job| !waits(&job, number)) {
            panic!("the parts were written with no cut");
        }
        let now = run.clock.wall_ms();
        send(run, 2_000 + hour, 1, now);
        taken(run);
        run.step(Duration::from_secs(61));
        std::thread::sleep(Duration::from_millis(200));
        run.step(Duration::from_secs(3_600 - 61));
        std::thread::sleep(Duration::from_millis(300));
    }
    run.until("the cut", |flow| flow.health().writes_stopped.is_some());
}

/// The ids of the rows of the segments that a test wrote before the start: segment 1 and the
/// segment past the bound.
pub(super) fn written_ids(walked: &Walked) -> BTreeSet<u64> {
    walked.ids.keys().copied().collect()
}

/// The images of the turn that writes three parts and the first part, from the write of the places of
/// the parts on. Images that differ in the bytes of a `.new` alone are one.
fn cuts_in_the_parts() -> Cuts {
    let run = started(&single_rows(2 * MAX_ENTRIES + 10));
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    let (ticket, job) = reserved(&run, Column::Name, false);
    let line = job.boundary.unwrap().line;
    assert_eq!(job.split[0].count, 2, "{:?}", job.split);
    let from = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.before_parts.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    until_parts(&run, 2, 3_000);
    until_done(&run, ticket);
    let from = from.load(Ordering::Acquire);
    assert_ne!(from, usize::MAX);
    let mut images = Vec::new();
    let mut seen = BTreeSet::new();
    run.recorder
        .each_image_while(from, usize::MAX, &mut |image| {
            // The images up to the first one whose job no longer names the split: the write of the
            // cursor ends the turn.
            let job = image
                .file(&format!("telemetry/{}", super::JOB_FILE))
                .map(super::job_of);
            let is_split = matches!(&job, Some(super::Found::Job(job)) if waits(job, 2));
            // A start deletes each `.new`, so the images of a `.new` in part written are one cut.
            let key: Vec<_> = image
                .tree()
                .iter()
                .filter(|(path, _)| {
                    path.starts_with("telemetry/log/") || path.contains("redaction")
                })
                .map(|(path, entry)| {
                    let entry = (!path.ends_with(".new")).then(|| entry.clone());
                    (path.clone(), entry)
                })
                .collect();
            if seen.insert(key) {
                images.push(image.clone());
            }
            is_split
        });
    assert!(images.len() > 3, "{} images", images.len());
    Cuts {
        before,
        line,
        images,
    }
}

/// A start on `image` of [`cuts_in_the_parts`], to the end of its job.
fn goes_on_to_the_end(cuts: &Cuts, image: &Image) {
    let mut cut = Run::new();
    image.write_to(cut.root.path()).unwrap();
    attach_again(&mut cut);
    cut.start(free());
    cut.until_started();
    open_gate(&cut);
    until_no_job(&cut);
    let said = image.describe();
    let after = walk(&cut, Column::Name, cuts.line);
    for id in &cuts.before {
        assert_eq!(after.ids.get(id), Some(&1), "{said}: row {id}");
    }
    assert!(
        after.ids.values().all(|files| *files == 1),
        "{said}: a row twice"
    );
    assert!(after.kept.is_empty(), "{said}: a name at or below the line");
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{said}: {:?}",
        after.heads
    );
    assert_eq!(
        until_exact(&cut, Column::Name),
        walk(&cut, Column::Name, 0).carrying,
        "{said}"
    );
    assert_catalog_is_retention(&cut);
}

crate::shares::shares! {
    /// S-4. Each crash image of the turn that writes three parts and the first part, from the write
    /// of the places of the parts on, then a start on it, which goes on to the end of the job: each
    /// row of before is on the disk once, no id is twice, no name at or below the line is left, each
    /// number of a segment is on one file, the count is exact, and the catalog holds what retention
    /// holds. Breaks: the first part is renamed before the parts; the turn after a cut takes new
    /// places for the parts.
    a_cut_at_each_step_of_the_write_of_the_parts_goes_on_to_the_end: Cuts = cuts_in_the_parts(), goes_on_to_the_end;
    share_1 share_2
}

/// S-4b. A write of the second part fails once, after the rename of the first one, and the turn
/// tries again with no start: each part keeps its place, so each number is on one file and each
/// row once. A redaction of the client after it clears each part too. Break: the turn names new
/// places for the parts at each try.
#[test]
fn a_retry_with_no_start_writes_each_part_at_its_place_once() {
    let run = started(&single_rows(2 * MAX_ENTRIES + 10));
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    let (ticket, _) = reserved(&run, Column::Name, false);
    run.flow().shared().redaction_hooks.before_parts.set({
        let (recorder, root) = (Arc::clone(&run.recorder), run.root.path().to_path_buf());
        move || {
            let job = super::job_of(
                &std::fs::read(root.join("telemetry").join(super::JOB_FILE)).unwrap(),
            );
            let super::Found::Job(job) = job else {
                panic!("no job");
            };
            let split = &job.split[0];
            let second = Place::of_day(split.day, split.slots[1].unwrap()).unwrap();
            recorder.fail(
                crate::durable::Step::Write,
                &format!("telemetry/{}.new", second.path()),
                rustix::io::Errno::IO,
            );
        }
    });
    until_parts(&run, 2, 4_000);
    until_done(&run, ticket);
    assert!(
        run.recorder
            .lines(0)
            .iter()
            .any(|line| line.starts_with("write ") && line.ends_with(".new failed")),
        "the fault of the second part did not fire"
    );
    let first = job_file(&run);
    assert!(first.is_none());
    let ticket = run
        .flow()
        .redact(
            Column::Client,
            false,
            "admin",
            run.clock.wall_ms(),
            PATIENCE,
        )
        .unwrap();
    until_done(&run, ticket);
    let after = walk(&run, Column::Client, before.iter().max().copied().unwrap());
    for id in &before {
        assert_eq!(after.ids.get(id), Some(&1), "row {id}");
    }
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
    assert!(
        after.kept.is_empty(),
        "a client left: {:?}",
        &after.kept[..after.kept.len().min(5)]
    );
}
