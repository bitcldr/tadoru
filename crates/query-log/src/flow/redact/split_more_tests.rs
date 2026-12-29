//! Step 4 of a redaction on segments that one trailer cannot hold: the reserve and its cuts, the
//! stats, a segment that another file takes the place of, the hourly lists, the deadline of the
//! wait, the room, the runs, two such segments in one reserve, and a reserve made again.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fault_tests::{attach_again, frames_under, job_file, later_frame, step_until_job};
use super::split_clear_tests::{Frame, segment};
use super::split_tests::{
    DAY, STORE, assert_within_bounds, gaps_and_rows, long_names, open_gate, reserved, restart,
    settled, single_rows, started, until_done, until_no_job, until_parts, walk, written_ids,
};
use crate::Column;
use crate::durable::Tree;
use crate::durable::images::Image;
use crate::flow::testing::{HOUR, NOW, Run, free, send, step_shown, taken};
use crate::frame::{Body, Split};
use crate::rollup::Runs;
use crate::segment::Place;

/// Step the clock of `run` by `hours` hours, with no new row, each with the writer at its end. The
/// rows that the intake took before show first, so none of them counts after its hour closed.
pub(super) fn idle(run: &Run, hours: u64) {
    for _ in 0..hours {
        step_shown(run, Duration::from_secs(60));
        for _ in 1..60 {
            run.step(Duration::from_secs(60));
        }
        settled(run);
    }
}

/// The split of the segment `number` that the job file of `run` names.
pub(super) fn split_of(run: &Run, number: u64) -> Option<Split> {
    job_file(run)?
        .split
        .into_iter()
        .find(|split| split.segment == number)
}

/// Write `job` as the job file of the stopped `run`.
pub(super) fn put_job(run: &Run, job: &crate::frame::Job) {
    let bytes = super::job_bytes(job).unwrap();
    std::fs::write(run.telemetry().join(super::JOB_FILE), bytes).unwrap();
}

/// A record of a job across a reserve or a write of parts.
pub(super) struct Cuts {
    /// The ids of the rows of before the job.
    pub(super) before: BTreeSet<u64>,
    /// The line of the boundary of the job.
    pub(super) line: u64,
    /// The images, each one once.
    pub(super) images: Vec<Image>,
}

/// The images from the roll of the reserve to its write into the job. An image that a start cannot
/// tell from one before it is not among them.
fn cuts_in_the_reserve() -> Cuts {
    let run = started(&gaps_and_rows());
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    let from = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    run.flow().shared().redaction_hooks.before_roll.set({
        let (recorder, from) = (Arc::clone(&run.recorder), Arc::clone(&from));
        move || from.store(recorder.mark(), Ordering::Release)
    });
    let (ticket, job) = reserved(&run, Column::Name, false);
    until_parts(&run, 2, 5_000);
    until_done(&run, ticket);
    let from = from.load(Ordering::Acquire);
    let mut all = 0;
    let mut images = Vec::new();
    let mut seen = BTreeSet::new();
    run.recorder
        .each_image_while(from, usize::MAX, &mut |image| {
            let mut is_reserved = false;
            let job = image
                .file(&format!("telemetry/{}", super::JOB_FILE))
                .map(super::job_of);
            if let Some(super::Found::Job(job)) = &job
                && !job.split.is_empty()
            {
                is_reserved = true;
            }
            all += 1;
            if seen.insert(image.as_a_start_reads()) {
                images.push(image.clone());
            }
            !is_reserved
        });
    assert!(all > 3, "{all}");
    Cuts {
        before,
        line: job.boundary.unwrap().line,
        images,
    }
}

/// A start on `image` of [`cuts_in_the_reserve`], to the end of its job.
fn no_number_twice(cuts: &Cuts, image: &Image) {
    let job = image
        .file(&format!("telemetry/{}", super::JOB_FILE))
        .map(super::job_of);
    let mut cut = Run::new();
    image.write_to(cut.root.path()).unwrap();
    attach_again(&mut cut);
    cut.start(free());
    cut.until_started();
    open_gate(&cut);
    let said = image.describe();
    let open = cut.flow().snapshot().segment();
    if let Some(super::Found::Job(job)) = &job {
        for split in &job.split {
            assert!(
                open.is_some_and(|open| open > split.last()),
                "{said}: {open:?} {split:?}"
            );
        }
    }
    for hour in 0..8 {
        if job_file(&cut).is_none() {
            break;
        }
        send(&cut, 6_000 + hour, 1, cut.clock.wall_ms());
        taken(&cut);
        idle(&cut, 1);
    }
    until_no_job(&cut);
    let after = walk(&cut, Column::Name, 0);
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{said}: {:?}",
        after.heads
    );
    for id in &cuts.before {
        assert_eq!(after.ids.get(id), Some(&1), "{said}: row {id}");
    }
}

crate::shares::shares! {
    /// R-1. Each crash image from the roll of the reserve to its write into the job, then a start: no
    /// number of a segment is on two files, the open segment of the start is past each reserved
    /// number, and the job ends with each row once. An image that a start cannot tell from one
    /// before it runs no start. Break: the job names the reserve before the roll, and the turn that
    /// writes the parts does not check it.
    a_cut_in_the_reserve_leaves_no_number_twice: Cuts = cuts_in_the_reserve(), no_number_twice;
    share_1 share_2 share_3 share_4 share_5 share_6 share_7 share_8
}

/// S-5. The hourly stats of the hour of the rows of the segment past the bound are the same
/// before the job, and after it and a start: no start counts the rows of a part again. The test
/// pins that outcome alone: the break "the parts do not wait" passes too, as a start of this build
/// counts no row of a sealed hour again here. The wait stays all the same.
#[test]
fn a_start_after_a_split_counts_no_question_twice() {
    let mut run = started(&gaps_and_rows());
    let hour = DAY.div_euclid(HOUR) * HOUR;
    let count = |run: &Run| {
        let stats = run.flow().stats(
            Tree::make(run.root.path(), "telemetry", free()).unwrap(),
            400,
        );
        let found = std::cell::RefCell::new(None);
        crate::flow::testing::until("the stats", || {
            *found.borrow_mut() = stats.hourly(hour, hour, run.clock.wall_ms()).ok();
            found.borrow().is_some()
        });
        found.into_inner().unwrap()
    };
    // Three hours with a row each, so the floor of the seals is past the segment of the rows and
    // a start counts it no more.
    for hour in 0..3 {
        send(&run, 6_900 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    let before = count(&run);
    assert!(before.iter().map(|hour| hour.hourly.queries).sum::<u64>() > 0);
    let (ticket, _) = reserved(&run, Column::Name, false);
    until_parts(&run, 2, 7_000);
    until_done(&run, ticket);
    restart(&mut run, free());
    idle(&run, 1);
    assert_eq!(count(&run), before);
}

/// S-6. Another file takes the path of the segment after its parts are written, before the rename
/// of its first part: the parts go, the other file stays, and the segment counts as gone. Break:
/// the parts stay.
#[test]
fn another_file_at_the_path_of_a_segment_takes_its_parts_away() {
    let run = started(&gaps_and_rows());
    let (ticket, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    let path = run.telemetry().join(Place::of_day(DAY, 2).unwrap().path());
    let other = segment(99, &[]);
    run.flow().shared().redaction_hooks.before_check.set({
        let path = path.clone();
        move || {
            let aside = path.with_extension("other");
            std::fs::write(&aside, &other).unwrap();
            std::fs::rename(&aside, &path).unwrap();
        }
    });
    until_parts(&run, 2, 8_000);
    until_done(&run, ticket);
    let after = walk(&run, Column::Name, 0);
    for number in split.first..=split.last() {
        assert!(!after.heads.contains_key(&number), "part {number} stays");
    }
    assert_eq!(after.heads.get(&99), Some(&1));
}

/// S-7. Hourly lists among the frames, one past the fill point of the first part: after a purge,
/// each stays in the segment at its number, as a seal names it there, with no key of the names.
/// Break: the hourly lists move with the frames.
#[test]
fn the_hourly_lists_stay_in_the_first_part_at_their_numbers() {
    let mut frames = single_rows(1_000);
    frames.push(Frame::Lists);
    frames.extend(single_rows(1_200));
    frames.push(Frame::Lists);
    frames.extend(single_rows(10));
    let run = started(&frames);
    let lists: Vec<u32> = frames
        .iter()
        .enumerate()
        .filter(|(_, frame)| matches!(frame, Frame::Lists))
        .map(|(n, _)| u32::try_from(n + 1).unwrap())
        .collect();
    let (ticket, _) = reserved(&run, Column::Name, true);
    until_parts(&run, 2, 9_000);
    until_done(&run, ticket);
    let path = Place::of_day(DAY, 2).unwrap().path();
    let bytes = std::fs::read(run.telemetry().join(&path)).unwrap();
    let mut found = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        let Ok(crate::frame::Read::Valid { header, body }) =
            crate::frame::read(&bytes, at, crate::frame::Before::default(), &mut unpacked)
        else {
            break;
        };
        if let Body::HourlyLists(hourly) = &body {
            assert!(hourly.lists.names.entries.is_empty(), "a key of the names");
            found.push(header.number);
        }
        at += header.frame_len();
    }
    assert_eq!(found, lists);
    assert_eq!(found.iter().filter(|number| **number > 2_048).count(), 1);
}

/// S-8a. A start 5 hours after the roll of the reserve, with no traffic, so the floor never
/// passes the parts: they are written once 6 hours of the clock passed since the roll, not 6
/// hours after the start. Break: each start waits 6 hours of its own.
#[test]
fn the_deadline_of_the_parts_holds_across_a_start() {
    let mut run = started(&gaps_and_rows());
    let (_, job) = reserved(&run, Column::Name, false);
    let rolled_at = job.split[0].rolled_at;
    idle(&run, 5);
    assert!(split_of(&run, 2).is_some());
    restart(&mut run, free());
    idle(&run, 2);
    let written = run.clock.wall_ms();
    until_no_job(&run);
    assert!(split_of(&run, 2).is_none());
    assert!(
        written - rolled_at <= 7 * HOUR + 60_000,
        "{}",
        written - rolled_at
    );
}

/// S-8b. A step of the clock back before a start, then two starts: the first writes the time of
/// the roll again as the clock, so no start holds the parts past 6 hours of the clock after it,
/// and the parts are written 6 hours later. Break: the start keeps the time of the roll ahead of
/// the clock.
#[test]
fn a_step_of_the_clock_back_holds_no_wait_past_6_hours() {
    let mut run = started(&gaps_and_rows());
    let (_, job) = reserved(&run, Column::Name, false);
    let rolled_at = job.split[0].rolled_at;
    run.clock.step_wall(-3 * HOUR);
    restart(&mut run, free());
    idle(&run, 1);
    let again = split_of(&run, 2).unwrap().rolled_at;
    assert!(again < rolled_at, "{again} {rolled_at}");
    restart(&mut run, free());
    idle(&run, 7);
    until_no_job(&run);
}

/// S-8c. With the rollups off for the run, as a month file of a later version keeps them, the
/// parts are written at once, with no wait for a floor that cannot move. Break: the wait does not
/// look at the rollups.
#[test]
fn with_the_rollups_off_the_parts_are_written_at_once() {
    let mut run = Run::new();
    super::split_tests::log_of(&run, &gaps_and_rows());
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    tree.make_folders("rollups").unwrap();
    drop(tree);
    std::fs::write(
        run.telemetry().join("rollups/2026-10.rollup"),
        later_frame(0, NOW),
    )
    .unwrap();
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let (ticket, _) = reserved(&run, Column::Name, false);
    step_until_job(&run, "the parts", |job| job.split.is_empty());
    until_done(&run, ticket);
    assert_within_bounds(&run);
}

/// S-10a. The bound of the log leaves no room for the parts, and no prune frees any, as the log is
/// at its target: the turn writes no part and stages none, and once the log has room, the job
/// ends. Break: the turn writes the parts before the check of their room.
#[test]
fn the_parts_wait_for_room_and_stage_nothing_before() {
    let run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (ticket, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    assert_eq!(split.count, 2);
    let account = Arc::clone(run.account.as_ref().unwrap());
    let policy = account.policy();
    let used = account.usage().bytes;
    account.set_policy(crate::retention::Policy {
        limit: used,
        target: used,
        ..policy
    });
    let wrote = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_parts.every({
        let wrote = Arc::clone(&wrote);
        move || wrote.store(true, Ordering::Release)
    });
    let room = "the wait for room of segment 2";
    let tries = || {
        run.flow()
            .shared()
            .redaction_hooks
            .tries
            .lock()
            .unwrap()
            .iter()
            .filter(|of| of.as_str() == room)
            .count()
    };
    for hour in 0..8u64 {
        if tries() > 0 {
            break;
        }
        send(&run, 10_000 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    assert!(tries() > 0, "no try of the room");
    let waits = run.flow().health().redaction_waits;
    assert!(
        waits
            .as_deref()
            .is_some_and(|why| why.contains("wait for room")),
        "{waits:?}"
    );
    assert_eq!(run.flow().health().redaction_stopped, None);
    assert!(
        !wrote.load(Ordering::Acquire),
        "a part was written before the check"
    );
    let after = walk(&run, Column::Name, 0);
    for number in split.first..=split.last() {
        assert!(!after.heads.contains_key(&number), "part {number} staged");
    }
    run.flow().shared().redaction_hooks.before_parts.clear();
    account.set_policy(policy);
    until_done(&run, ticket);
    assert_eq!(run.flow().health().redaction_waits, None);
}

/// S-10b. The segment is in the folder of today. The make of the `.new` of the second part fails for
/// room once, after the rename of the first, and segments roll between the tries: no new segment takes a
/// place that the job named for a part, so each part stands at the place that the first try named.
/// Break: a new segment takes no notice of the places of the job.
#[test]
fn a_roll_between_tries_takes_no_place_of_a_part() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    super::split_tests::log_of(&run, &single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    run.start(free());
    run.until_started();
    let (ticket, _) = reserved(&run, Column::Name, false);
    let named = Arc::new(std::sync::Mutex::new(Vec::new()));
    run.flow().shared().redaction_hooks.before_parts.set({
        let (recorder, root, named) = (
            Arc::clone(&run.recorder),
            run.root.path().to_path_buf(),
            Arc::clone(&named),
        );
        move || {
            let bytes = std::fs::read(root.join("telemetry").join(super::JOB_FILE)).unwrap();
            let super::Found::Job(job) = super::job_of(&bytes) else {
                panic!("no job");
            };
            let split = &job.split[0];
            let places: Vec<(String, u64)> = split
                .slots
                .iter()
                .enumerate()
                .map(|(n, slot)| {
                    let place = Place::of_day(split.day, slot.unwrap()).unwrap();
                    (place.path(), split.first + n as u64)
                })
                .collect();
            // The `.new` of part 2 is not made at 5 tries, so its place holds no name while
            // segments roll between the tries.
            for _ in 0..5 {
                recorder.fail(
                    crate::durable::Step::Create,
                    &format!("telemetry/{}.new", places[1].0),
                    rustix::io::Errno::NOSPC,
                );
            }
            *named.lock().unwrap() = places;
        }
    });
    for hour in 0..8u64 {
        if job_file(&run).is_none_or(|job| job.split.is_empty()) {
            break;
        }
        for n in 0..5 {
            send(&run, 20_000 + hour * 10 + n, 30, run.clock.wall_ms());
            taken(&run);
            run.step(Duration::from_secs(61));
            settled(&run);
        }
        idle(&run, 1);
    }
    until_done(&run, ticket);
    let places = named.lock().unwrap().clone();
    assert_eq!(places.len(), 2);
    let new = format!("telemetry/{}.new", places[1].0);
    assert!(
        super::fault_tests::fired(&run, crate::durable::Step::Create, &new),
        "the fault of {new} did not fire"
    );
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    for (path, number) in &places {
        let reading = crate::segment::Reading::open(&tree, path).unwrap().unwrap();
        let crate::segment::First::Head(head, _) = crate::segment::first(&reading).unwrap() else {
            panic!("{path} holds no head");
        };
        assert_eq!(
            (head.store, head.segment),
            (STORE, *number),
            "the part at {path}"
        );
    }
}

/// S-11. A sampled run of one in 10 covers the rows that move: with the rollups off, the parts are
/// written at once, and each row of each part weighs 10 by the runs of its own file. Break: a part
/// gets no run frame.
#[test]
fn the_rows_of_a_part_keep_the_weight_of_their_run() {
    let mut frames = vec![Frame::Run(10)];
    frames.extend(single_rows(2 * crate::frame::MAX_ENTRIES));
    let mut run = Run::new();
    super::split_tests::log_of(&run, &frames);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    tree.make_folders("rollups").unwrap();
    drop(tree);
    std::fs::write(
        run.telemetry().join("rollups/2026-10.rollup"),
        later_frame(0, NOW),
    )
    .unwrap();
    run.start(free());
    run.until_started();
    let (ticket, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    until_done(&run, ticket);
    let mut weighed = 0;
    let mut runs: std::collections::BTreeMap<std::path::PathBuf, Runs> = Default::default();
    frames_under(&run.telemetry().join("log"), &mut |path, body| {
        let runs = runs.entry(path.to_path_buf()).or_default();
        match body {
            Body::Run(run) => runs.apply(run),
            Body::Rows(rows) => {
                for row in rows {
                    if (6..=6 + 2 * crate::frame::MAX_ENTRIES as u64).contains(&row.id) {
                        assert_eq!(runs.weight(row), 10, "row {} of {}", row.id, path.display());
                        weighed += 1;
                    }
                }
            }
            _ => {}
        }
    });
    assert!(weighed >= 2 * crate::frame::MAX_ENTRIES);
    assert!(split.count >= 1);
}

/// S-12. Two segments past the bound up to the boundary take their reserve in one roll, so one
/// wait covers both, and a segment past the bound of its names whose clear of the names fits one
/// trailer takes no reserve. Break: each segment takes a roll of its own.
#[test]
fn two_segments_past_the_bound_take_one_reserve() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut next = 1;
    for (number, frames) in [
        (2, gaps_and_rows()),
        (3, gaps_and_rows()),
        (4, long_names()),
    ] {
        let mut bytes = segment(number, &frames);
        super::split_tests::renumber(&mut bytes, next - 1);
        next += frames
            .iter()
            .map(|frame| match frame {
                Frame::Rows { rows, .. } => *rows,
                _ => 0,
            })
            .sum::<u64>();
        let path = Place::of_day(DAY, u32::try_from(number).unwrap())
            .unwrap()
            .path();
        tree.make_folders(&Place::of_day(DAY, 1).unwrap().folder())
            .unwrap();
        let file = tree.create(&path).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync_data().unwrap();
    }
    drop(tree);
    run.start(free());
    run.until_started();
    let (ticket, job) = reserved(&run, Column::Name, false);
    let segments: BTreeSet<u64> = job.split.iter().map(|split| split.segment).collect();
    assert_eq!(segments, BTreeSet::from([2, 3]), "{:?}", job.split);
    assert_eq!(job.split[0].last() + 1, job.split[1].first);
    assert_eq!(job.split[0].rolled_at, job.split[1].rolled_at);
    until_parts(&run, 3, 11_000);
    until_done(&run, ticket);
    assert_within_bounds(&run);
}

/// C-3. A reserve that holds fewer numbers than the parts need, as a job file of another build
/// can name, is made again with as many, and keeps the time of its first roll. One that holds more
/// uses its first numbers and leaves the rest as holes. A fixture past the bound of the bytes of its
/// names, which a clear of the client keeps. Break: the reserve made again takes the count of the
/// old one.
#[test]
fn a_reserve_of_another_count_is_made_again_with_as_many_parts() {
    let frames = vec![
        Frame::Rows {
            rows: 2_048,
            name_bytes: 1_024,
        };
        5
    ];
    let mut run = started(&frames);
    let (_, job) = reserved(&run, Column::Client, false);
    let split = job.split[0].clone();
    assert_eq!(split.count, 2);
    assert!(run.stop());
    let mut short = job.clone();
    short.split[0].count = 1;
    short.split[0].slots = vec![None];
    put_job(&run, &short);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    open_gate(&run);
    for hour in 0..8u64 {
        if split_of(&run, 2).is_some_and(|again| again.count == 2) || job_file(&run).is_none() {
            break;
        }
        send(&run, 30_000 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    if let Some(again) = split_of(&run, 2) {
        assert_eq!(again.count, 2, "{again:?}");
        assert_eq!(again.rolled_at, split.rolled_at);
        assert!(again.first > split.last());
    }
    for hour in 0..8u64 {
        if job_file(&run).is_none() {
            break;
        }
        send(&run, 31_000 + hour, 1, run.clock.wall_ms());
        taken(&run);
        idle(&run, 1);
    }
    until_no_job(&run);
    let after = walk(&run, Column::Client, 0);
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
}

/// S-5b. The rows of the segment past the bound are of the open hour, which the close of step 3
/// seals early and keeps open. The clock goes in steps of 10 seconds, and the start comes at once
/// once the job ends. Three hours later, the stats of the hour count each question that the disk
/// holds of it once. The parts wait, so the job ends hours later, when the floor is past them.
/// Break: the parts do not wait. The job then ends in the hour of the rows, the start comes a
/// minute into it, and the stats count the rows of the part twice.
#[test]
fn a_start_in_the_hour_of_a_split_counts_no_question_twice() {
    let mut run = Run::new();
    super::split_tests::log_of_at(&run, &gaps_and_rows(), NOW + 1_000);
    run.start(free());
    run.until_started();
    let (ticket, _) = reserved(&run, Column::Name, false);
    let mut n = 0;
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            crate::flow::Outcome::Done(_) => break,
            crate::flow::Outcome::Unknown => panic!("{ticket:?} is unknown"),
            _ => {}
        }
        // A row each 6 minutes, so the floor can pass the parts while they wait.
        if n % 36 == 0 {
            send(&run, 7_600 + n, 1, run.clock.wall_ms());
            taken(&run);
        }
        n += 1;
        assert!(n < 6 * 400, "the job did not end within 7 hours");
        run.step(Duration::from_secs(10));
        settled(&run);
    }
    let restarted = run.clock.wall_ms();
    restart(&mut run, free());
    eprintln!(
        "S-5b: the start came {} s after the hour of the rows began",
        (restarted - NOW.div_euclid(HOUR) * HOUR) / 1_000
    );
    idle(&run, 3);
    let hour = NOW.div_euclid(HOUR) * HOUR;
    let mut ids = BTreeSet::new();
    frames_under(&run.telemetry().join("log"), &mut |_, body| {
        if let Body::Rows(rows) = body {
            ids.extend(
                rows.iter()
                    .filter(|row| (hour..hour + HOUR).contains(&row.at))
                    .map(|row| row.id),
            );
        }
    });
    let stats = run.flow().stats(
        Tree::make(run.root.path(), "telemetry", free()).unwrap(),
        400,
    );
    let found = std::cell::RefCell::new(None);
    crate::flow::testing::until("the stats", || {
        *found.borrow_mut() = stats.hourly(hour, hour, run.clock.wall_ms()).ok();
        found.borrow().is_some()
    });
    let queries: u64 = found
        .into_inner()
        .unwrap()
        .iter()
        .map(|hour| hour.hourly.queries)
        .sum();
    assert_eq!(queries, ids.len() as u64);
}

/// The refusals of the room of `fallocate` at `path` that fired in `run`.
fn refusals(run: &Run, path: &str) -> usize {
    let failed = format!("fallocate {path} failed");
    run.recorder
        .lines(0)
        .iter()
        .filter(|line| **line == failed)
        .count()
}

/// The roll of the reserve whose head past the reserve waits for room for more than the 60 tries,
/// a second apart, that stall a job: the reserve waits with no try, so the job does not stall, and
/// once the room comes back the job names the parts, each under a number below the open segment,
/// and no number is on two files. Break: count a wait for room of the reserve as a try, and the
/// job stalls.
#[test]
fn a_reserve_whose_head_waits_past_60_tries_ends_with_its_parts_below_the_open_segment() {
    const REFUSALS: usize = 300;
    let run = started(&gaps_and_rows());
    let before = written_ids(&walk(&run, Column::Name, u64::MAX));
    let path = Arc::new(std::sync::Mutex::new(String::new()));
    run.flow().shared().redaction_hooks.before_roll.set({
        let (run_root, recorder, path) = (
            run.root.path().to_path_buf(),
            Arc::clone(&run.recorder),
            Arc::clone(&path),
        );
        let clock = Arc::clone(&run.clock);
        move || {
            let mut path = path.lock().unwrap();
            if !path.is_empty() {
                return;
            }
            *path = next_place_at(&run_root, clock.wall_ms());
            for _ in 0..REFUSALS {
                recorder.fail(
                    crate::durable::Step::Allocate,
                    &path,
                    rustix::io::Errno::NOSPC,
                );
            }
        }
    });
    let ticket = run
        .flow()
        .redact(
            Column::Name,
            false,
            "admin",
            NOW,
            crate::flow::testing::PATIENCE,
        )
        .unwrap();
    open_gate(&run);
    crate::flow::testing::until("the head past the reserve waits", || {
        run.step(Duration::from_millis(100));
        run.flow().health().full
    });
    // More than the 60 tries, a second apart, that stall a job.
    for second in 0..120 {
        send(&run, 7_000 + second, 1, run.clock.wall_ms());
        run.step(Duration::from_secs(1));
        settled(&run);
        assert_eq!(run.flow().health().redaction_stopped, None);
    }
    let path = path.lock().unwrap().clone();
    let mut row = 8_000;
    while refusals(&run, &path) < REFUSALS {
        send(&run, row, 1, run.clock.wall_ms());
        row += 1;
        run.step(Duration::from_secs(1));
        settled(&run);
        assert_eq!(run.flow().health().redaction_stopped, None);
    }
    let job = step_until_job(&run, "the reserve", |job| !job.split.is_empty());
    let open = run.flow().snapshot().segment().unwrap();
    for split in &job.split {
        assert!(split.last() < open, "{split:?} is not below {open}");
    }
    until_parts(&run, job.split[0].segment, 9_000);
    until_done(&run, ticket);
    let after = walk(&run, Column::Name, 0);
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
    for id in &before {
        assert_eq!(after.ids.get(id), Some(&1), "row {id}");
    }
}

/// The roll of the reserve whose head past the reserve waits for room, which the writer opens, as
/// its flush opens a segment, while the job waits for its next look: that look takes the reserve of
/// that roll, with no second roll, and names its parts just below that head. Break: roll again
/// where a segment is open, as a record that holds only while no segment is open does.
#[test]
fn a_flush_that_opens_the_head_past_a_reserve_leaves_the_reserve_to_the_job() {
    let run = started(&gaps_and_rows());
    let rolls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let path = Arc::new(std::sync::Mutex::new(String::new()));
    run.flow().shared().redaction_hooks.before_roll.set({
        let (run_root, recorder, rolls, path) = (
            run.root.path().to_path_buf(),
            Arc::clone(&run.recorder),
            Arc::clone(&rolls),
            Arc::clone(&path),
        );
        let clock = Arc::clone(&run.clock);
        move || {
            if rolls.fetch_add(1, Ordering::AcqRel) == 0 {
                // The two refusals of the open of the head, its write and its try again.
                let path = {
                    let mut path = path.lock().unwrap();
                    *path = next_place_at(&run_root, clock.wall_ms());
                    path.clone()
                };
                for _ in 0..2 {
                    recorder.fail(
                        crate::durable::Step::Allocate,
                        &path,
                        rustix::io::Errno::NOSPC,
                    );
                }
            }
        }
    });
    let ticket = run
        .flow()
        .redact(
            Column::Name,
            false,
            "admin",
            NOW,
            crate::flow::testing::PATIENCE,
        )
        .unwrap();
    open_gate(&run);
    // The two refusals fired: the head past the reserve waits, and the job looks again a minute
    // later.
    crate::flow::testing::until("the head past the reserve waits", || {
        run.step(Duration::from_millis(100));
        let path = path.lock().unwrap().clone();
        !path.is_empty() && refusals(&run, &path) == 2
    });
    // The open of a flush, on the writer, before the next look of the job, a minute later.
    let (answer, answered) = std::sync::mpsc::channel();
    *run.flow().shared().on_writer.lock().unwrap() =
        Some(Box::new(move |writer: &mut crate::flow::writer::Writer| {
            let _ = answer.send(writer.open_next_as_a_flush());
        }));
    assert!(
        answered
            .recv_timeout(crate::flow::testing::PATIENCE)
            .unwrap(),
        "the head did not open"
    );
    let head = run.flow().snapshot().segment().unwrap();
    assert!(job_file(&run).is_some_and(|job| job.split.is_empty()));
    let job = step_until_job(&run, "the reserve", |job| !job.split.is_empty());
    assert_eq!(rolls.load(Ordering::Acquire), 1, "the job rolled again");
    let last = job.split.iter().map(Split::last).max().unwrap();
    assert_eq!(last + 1, head, "{:?}", job.split);
    until_parts(&run, job.split[0].segment, 9_000);
    until_done(&run, ticket);
    let after = walk(&run, Column::Name, 0);
    assert!(
        after.heads.values().all(|files| *files == 1),
        "{:?}",
        after.heads
    );
}

/// [`next_place`] for the log under `root` at the wall time `now`.
fn next_place_at(root: &std::path::Path, now: i64) -> String {
    let day = Place::of_day(now, 1).unwrap();
    let folder = root.join("telemetry").join(day.folder());
    let most = std::fs::read_dir(&folder)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .and_then(|name| name.strip_suffix(".seg"))
                        .and_then(|digits| digits.parse::<u32>().ok())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    let place = Place::of_day(now, most + 1).unwrap();
    format!("telemetry/{}", place.path())
}
