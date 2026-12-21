//! The record of the gone segments of a job of a redaction: each step that deletes a segment with
//! a number writes the hours of its questions into the job file before the delete, and the
//! change-over to a next job carries the record.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{
    attach_again, fired, hour_of, job_file, later_frame, step_until_job, synced,
};
use super::finish_tests::{ask, open_gate, until_done};
use super::rewrite_tests::{cleared, sealed};
use super::step_one_tests::redact;
use crate::Column;
use crate::durable::{Step, Tree};
use crate::flow::testing::{NOW, PATIENCE, Run, free, send, step_shown, taken};
use crate::frame::{self, Before, Gone};

/// The folder of the segments of the day of [`NOW`], below the root of the tree.
const DAY_FOLDER: &str = "log/2026/12/03";

/// Seal the newest segment of the stopped `run` and start it again, so a later segment takes the
/// frame of a later version and segment 1 stays.
pub(super) fn keep_segment_1(run: &mut Run) {
    use crate::segment::{self, Rule, Start};
    assert!(run.stop());
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let begin = Start {
        store: [7; 16],
        now: NOW,
        covered: None,
        size_bound: run.size_bound,
        bound: crate::frame::HeadBound::Unknown,
    };
    segment::start(&tree, &begin)
        .unwrap()
        .open
        .seal(Rule::Size)
        .unwrap();
    run.start(free());
    run.until_started();
}

/// Put `rows` rows of [`NOW`] into the open segment of `run`, stop it, and add a frame of a later
/// version to the newest segment of the day. The path of that segment below the root of the run.
pub(super) fn later_with(run: &mut Run, rows: u64) -> String {
    later_at(run, rows, NOW)
}

/// [`later_with`], with the rows at `at`.
pub(super) fn later_at(run: &mut Run, rows: u64, at: i64) -> String {
    if rows > 0 {
        send(run, 0, rows, at);
        taken(run);
        synced(run);
    }
    assert!(run.stop());
    let log = run.telemetry().join(DAY_FOLDER);
    let mut files: Vec<_> = std::fs::read_dir(&log)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "seg"))
        .collect();
    files.sort();
    // The newest file whose frames hold a question, where the rows went there: a stop can seal
    // the segment of the rows and open the next one.
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let holds = |file: &Path| {
        let leaf = file.file_name().unwrap().to_string_lossy();
        crate::rollup::question_hours(&tree, &format!("{DAY_FOLDER}/{leaf}"))
            .hours
            .is_some()
    };
    let newest = match rows {
        0 => files.pop().unwrap(),
        _ => files.into_iter().rev().find(|file| holds(file)).unwrap(),
    };
    drop(tree);
    let mut bytes = std::fs::read(&newest).unwrap();
    bytes.extend_from_slice(&later_frame(9, at));
    std::fs::write(&newest, &bytes).unwrap();
    attach_again(run);
    let leaf = newest.file_name().unwrap().to_string_lossy().into_owned();
    format!("telemetry/{DAY_FOLDER}/{leaf}")
}

/// The record of the job file of `run` as it is now.
pub(super) fn gone_now(run: &Run) -> Vec<Gone> {
    job_file(run).map(|job| job.gone).unwrap_or_default()
}

/// The number of the head of the segment at `path` below the root of `run`.
fn number_of(run: &Run, path: &str) -> u64 {
    let bytes = std::fs::read(run.root.path().join(path)).unwrap();
    let mut unpacked = Vec::new();
    let Ok(frame::Read::Valid {
        body: frame::Body::Head(head),
        ..
    }) = frame::read(&bytes, 0, Before::default(), &mut unpacked)
    else {
        panic!("no head in {path}");
    };
    head.segment
}

/// Step until the file at `path` below the root of `run` is gone.
pub(super) fn until_deleted(run: &Run, path: &str) {
    let file = run.root.path().join(path);
    run.step_until("the delete", Duration::from_secs(30), |_| !file.exists());
}

/// Step 1 deletes a segment of a later version past segment 1, with 5 rows of the hour of NOW.
/// Its delete fails once: the job file holds the entry of the segment and its hours before the
/// delete, and still after it. Break: write the record after the deletes.
#[test]
fn step_1_writes_the_hours_of_a_later_segment_before_its_delete() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    let number = number_of(&run, &path);
    run.recorder.fail(Step::Unlink, &path, Errno::IO);
    run.start(free());
    run.until_started();
    redact(&run);
    run.step_until("the failed delete", Duration::from_secs(10), |_| {
        fired(&run, Step::Unlink, &path)
    });
    assert!(run.root.path().join(&path).exists());
    let hour = hour_of(NOW);
    let want = vec![Gone::of(number, Some((hour, hour)), false)];
    assert_eq!(gone_now(&run), want);
    until_deleted(&run, &path);
    step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(gone_now(&run), want);
}

/// A segment of a later version whose frames hold no question that this build reads gives no
/// entry: step 1 deletes it, and the job file holds none. Break: a segment with no question gives
/// an entry with `unknown`.
#[test]
fn a_later_segment_with_no_question_gives_no_entry() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 0);
    run.start(free());
    run.until_started();
    redact(&run);
    until_deleted(&run, &path);
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.deleted.iter().any(|name| path.ends_with(name.as_str())));
    assert_eq!(job.gone, Vec::new());
}

/// The read of the hours of the segment fails: its entry has `unknown` and no hours, and step 1
/// deletes it all the same. Break: the failed read fails the try of step 1.
#[test]
fn a_failed_read_of_the_hours_gives_an_entry_with_unknown() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    let number = number_of(&run, &path);
    crate::rollup::gone_hooks::fail_once(&run.root.path().join(&path));
    run.start(free());
    run.until_started();
    redact(&run);
    until_deleted(&run, &path);
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(job.gone, vec![Gone::of(number, None, true)]);
}

/// Two segments of a later version. The first goes, then the delete of the second fails once. The
/// next try finds the second alone, and the record holds both entries. Break: the record of a try
/// takes the place of the record of the file.
#[test]
fn a_try_of_step_1_again_keeps_the_entries_of_the_try_before() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let second = later_with(&mut run, 5);
    run.start(free());
    run.until_started();
    let third = later_with(&mut run, 3);
    assert_ne!(second, third);
    let (one, two) = (number_of(&run, &second), number_of(&run, &third));
    run.recorder.fail(Step::Unlink, &third, Errno::IO);
    run.start(free());
    run.until_started();
    redact(&run);
    run.step_until("the failed delete", Duration::from_secs(10), |_| {
        fired(&run, Step::Unlink, &third)
    });
    assert!(!run.root.path().join(&second).exists());
    until_deleted(&run, &third);
    let job = step_until_job(&run, "the end of step 4", cleared);
    let hour = hour_of(NOW);
    let want = vec![
        Gone::of(one, Some((hour, hour)), false),
        Gone::of(two, Some((hour, hour)), false),
    ];
    assert_eq!(job.gone, want);
}

/// Make the last rows frame of the segment at `path` a frame of a later version, with its CRC
/// written again: the head, the trailer and the footer stay, so a start reads it as sealed.
fn later_last_rows(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let mut at = 0;
    let mut last = None;
    loop {
        let mut unpacked = Vec::new();
        let Ok(frame::Read::Valid { header, .. }) =
            frame::read(&bytes, at, Before::default(), &mut unpacked)
        else {
            break;
        };
        if header.kind == frame::Kind::Rows {
            last = Some((at, header.frame_len()));
        }
        at += header.frame_len();
    }
    let (at, len) = last.unwrap();
    bytes[at + 6] = 2;
    let crc = frame::crc_for(&bytes[at..at + len]).unwrap();
    bytes[at + frame::CRC_AT..at + frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
}

/// A sealed segment with rows up to the boundary whose last rows frame is of a later version:
/// step 4 deletes it, and the job file names it in the record with the hours of the rows before
/// that frame. Break: no record in the delete of step 4.
#[test]
fn step_4_writes_the_record_of_a_segment_that_it_deletes() {
    let mut run = Run::new();
    run.size_bound = 64 << 10;
    run.start(free());
    run.until_started();
    super::rewrite_tests::flushes(&run, 4, NOW);
    keep_segment_1(&mut run);
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let (number, (path, _, _)) = sealed(&run)
        .into_iter()
        .find(|(_, known)| known.1 > 0)
        .unwrap();
    assert!(run.stop());
    let file = run.telemetry().join(&path);
    later_last_rows(&file);
    let tree = crate::durable::Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let hours = crate::rollup::question_hours(&tree, &path).hours;
    assert!(hours.is_some());
    drop(tree);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(
        sealed(&run).contains_key(&number),
        "the start reads it as sealed"
    );
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(!file.exists());
    assert_eq!(job.gone, vec![Gone::of(number, hours, false)]);
}

/// A segment of a later version past the boundary, which a start after step 4 finds: the job
/// resumes, and step 5 deletes it with its record, which the job file holds at step 6. Break: no
/// record in the delete of step 5.
#[test]
fn step_5_writes_the_record_of_a_segment_that_it_deletes() {
    let mut run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    let ticket = ask(&run, "admin");
    let job = step_until_job(&run, "the end of step 4", cleared);
    let boundary = job.boundary.unwrap().segment;
    let path = later_with(&mut run, 4);
    run.start(free());
    run.until_started();
    let seen = Arc::new(Mutex::new(None));
    run.flow().shared().redaction_hooks.before_finish.set({
        let (seen, file) = (Arc::clone(&seen), run.telemetry().join(super::JOB_FILE));
        move || {
            if let Ok(bytes) = std::fs::read(&file)
                && let super::Found::Job(job) = super::job_of(&bytes)
            {
                *seen.lock().unwrap() = Some(job.gone.clone());
            }
        }
    });
    open_gate(&run);
    // Step 6 waits for a seal past the hour of the rows of the deleted segment.
    run.step(Duration::from_secs(3 * 3_600));
    until_done(&run, ticket);
    assert!(!run.root.path().join(&path).exists());
    let gone = seen.lock().unwrap().clone().unwrap();
    let number = gone.iter().find(|entry| entry.first > boundary);
    let hour = hour_of(NOW);
    assert_eq!(
        number.map(|entry| entry.hours),
        Some(Some((hour, hour))),
        "{gone:?} past {boundary}"
    );
}

/// A job with a record and a next job: the change-over writes the next job with the record.
/// Break: the next job takes no record.
#[test]
fn the_change_over_carries_the_record_into_the_next_job() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    run.start(free());
    run.until_started();
    let first = ask(&run, "admin");
    until_deleted(&run, &path);
    step_until_job(&run, "the end of step 4", cleared);
    let want = gone_now(&run);
    assert!(!want.is_empty());
    let next = run
        .flow()
        .redact(Column::Client, false, "admin", NOW, PATIENCE)
        .unwrap();
    assert_ne!(next.job, first.job);
    let seen = Arc::new(Mutex::new(None));
    run.flow().shared().redaction_hooks.after_publish.set({
        let (seen, file) = (Arc::clone(&seen), run.telemetry().join(super::JOB_FILE));
        move || {
            if let Ok(bytes) = std::fs::read(&file)
                && let super::Found::Job(job) = super::job_of(&bytes)
            {
                seen.lock()
                    .unwrap()
                    .get_or_insert((job.id, job.gone.clone()));
            }
        }
    });
    open_gate(&run);
    until_done(&run, first);
    // The writer publishes the end of the job before it runs the hook.
    crate::flow::testing::until("the hook after the publish", || {
        seen.lock().unwrap().is_some()
    });
    let (id, gone) = seen.lock().unwrap().clone().unwrap();
    assert_eq!(id, next.job);
    assert_eq!(gone, want);
}

/// A job file with gone files reads as its job. The same bytes with a tag 4 in place of tag 3, and
/// the CRC written again, read as a file that does not read: the path of a build that does not
/// know the tag. Break: pass an unknown tag over.
#[test]
fn a_job_file_with_gone_files_reads_and_an_unknown_tag_does_not() {
    use super::{Found, job_bytes, job_of};
    let job = crate::frame::Job {
        id: 7,
        started_at: NOW,
        requests: vec![crate::frame::Request {
            who: "admin".to_owned(),
            at: NOW,
            number: 1,
            column: Column::Name,
            purge: false,
        }],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    let before = crate::frame::job_body(&job);
    let hour = hour_of(NOW);
    let mut with = job.clone();
    with.gone = vec![Gone::of(2, Some((hour, hour)), false)];
    let tail = crate::frame::job_body(&with)[before.len()..].to_vec();
    assert_eq!(tail[0], 3);
    let file = crate::frame::job_frame_with_tail(&job, &tail);
    assert_eq!(file, job_bytes(&with).unwrap());
    assert!(matches!(job_of(&file), Found::Job(read) if *read == with));
    let mut unknown = tail;
    unknown[0] = 4;
    let later = crate::frame::job_frame_with_tail(&job, &unknown);
    assert!(matches!(job_of(&later), Found::Unreadable));
}

/// A split of two parts, a cut after the rename of the first part, and the run stopped: the run,
/// each part that stands with its number and its path, and the entry of each.
fn split_cut() -> (Run, Vec<(u64, String)>, Vec<Gone>) {
    use super::split_tests::{reserved, single_rows, started, until_parts_or_stop};
    use crate::segment::Place;
    let run = started(&single_rows(2 * crate::frame::MAX_ENTRIES + 10));
    let (_, job) = reserved(&run, Column::Name, false);
    let split = job.split[0].clone();
    assert_eq!(split.count, 2);
    run.flow()
        .shared()
        .redaction_hooks
        .after_first
        .set(|| panic!("a cut after the rename of the first part"));
    until_parts_or_stop(&run, split.segment);
    let mut run = run;
    assert!(run.stop());
    let job = job_file(&run).unwrap();
    let split = job
        .split
        .iter()
        .find(|one| one.segment == split.segment)
        .unwrap()
        .clone();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let parts: Vec<(u64, String)> = (0..u64::from(split.count))
        .filter_map(|i| {
            let slot = split.slots[usize::try_from(i).unwrap()]?;
            Some((split.first + i, Place::of_day(split.day, slot)?.path()))
        })
        .filter(|(_, path)| run.telemetry().join(path).exists())
        .collect();
    assert!(!parts.is_empty(), "no part stands");
    let want: Vec<Gone> = parts
        .iter()
        .filter_map(|(number, path)| crate::rollup::question_hours(&tree, path).entry(*number))
        .collect();
    assert_eq!(want.len(), parts.len());
    drop(tree);
    (run, parts, want)
}

/// A split of two parts, a cut after the rename of the first part, then the head of the first
/// part overwritten. Step 4 finds no segment 2, and deletes the parts that stand: each has its
/// own entry, with the hours of its rows, before its delete. Break: no record in `drop_parts`.
#[test]
fn the_parts_of_a_split_whose_segment_is_damaged_go_with_their_entries() {
    let (mut run, parts, want) = split_cut();
    // The head of the first part, overwritten: the segment has no number now, so step 4 finds
    // no segment 2 and the parts go as those of a segment that is gone.
    let source = run.telemetry().join(
        crate::segment::Place::of_day(super::split_tests::DAY, 2)
            .unwrap()
            .path(),
    );
    let mut bytes = std::fs::read(&source).unwrap();
    bytes[..frame::HEADER_BYTES].fill(0);
    std::fs::write(&source, &bytes).unwrap();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    for _ in 0..600 {
        if job_file(&run).is_some_and(|job| cleared(&job)) {
            break;
        }
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
    let job = job_file(&run).unwrap();
    assert!(
        cleared(&job),
        "{job:?} {:?} {:?}",
        run.flow().health().redaction_stopped,
        run.flow().health().redaction_waits
    );
    for (_, path) in &parts {
        assert!(!run.telemetry().join(path).exists(), "{path} stands");
    }
    for entry in &want {
        assert!(job.gone.contains(entry), "{entry:?} in {:?}", job.gone);
    }
}

/// Step 1 deletes a later segment with 5 rows of the hour of NOW, and the owed
/// start of the rollups takes the record. The hours through the hour of NOW are dark, with
/// `Deleted`, no seal holds the hour of NOW, and the hour after it takes its seal once the clock
/// passes it. Break: `start_rollups` takes no record.
#[test]
fn the_owed_start_darkens_the_hours_of_a_deleted_segment() {
    use super::fault_tests::seal_of;
    use crate::flow::testing::HOUR;
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    run.start(free());
    run.until_started();
    redact(&run);
    until_deleted(&run, &path);
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(
        (dark.through, dark.bound),
        (hour_of(NOW), crate::segment::DarkBound::Deleted)
    );
    run.step(Duration::from_secs(3_600));
    send(&run, 10, 3, NOW + HOUR + 1_000);
    taken(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("a seal of the hour", Duration::from_secs(600), |_| {
        seal_of(&run.telemetry(), hour_of(NOW) + HOUR)
    });
    assert!(!seal_of(&run.telemetry(), hour_of(NOW)));
}

/// The owed start fails, and the run stops after the delete. The next start reads the
/// record from the job file, and gives the same dark range. Break: the first start of a run takes
/// no record.
#[test]
fn a_start_after_the_delete_darkens_from_the_job_file() {
    use super::damaged_tests::FAILED_STARTS;
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    FAILED_STARTS.lock().unwrap().push(run.telemetry());
    run.start(free());
    run.until_started();
    redact(&run);
    until_deleted(&run, &path);
    assert_eq!(run.flow().health().uncounted, None);
    FAILED_STARTS
        .lock()
        .unwrap()
        .retain(|root| *root != run.telemetry());
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(
        (dark.through, dark.bound),
        (hour_of(NOW), crate::segment::DarkBound::Deleted)
    );
}

/// A stopped run whose last segment holds rows three hours past the clock, then a frame of a
/// later version: a start whose closes wait replays the rows before it and waits before that
/// segment. The path of the segment below the root of the run, and the time of its rows.
fn ahead_of_the_replay() -> (Run, String, i64) {
    use crate::flow::testing::HOUR;
    let mut run = Run::started();
    send(&run, 0, 3, NOW);
    taken(&run);
    synced(&run);
    assert!(run.stop());
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    // Rows three hours ahead of the clock, which no close of this run passes.
    let later = NOW + 3 * HOUR;
    send(&run, 10, 3, later);
    taken(&run);
    synced(&run);
    assert!(run.stop());
    run.clock.step(Duration::from_secs(3 * 3_600 + 600));
    // The segment that holds the rows of the later hour takes a frame of a later version.
    let log = run.telemetry().join(DAY_FOLDER);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let mut files: Vec<_> = std::fs::read_dir(&log)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".seg"))
        .collect();
    files.sort();
    let leaf = files
        .into_iter()
        .rev()
        .find(|leaf| {
            crate::rollup::question_hours(&tree, &format!("{DAY_FOLDER}/{leaf}"))
                .hours
                .is_some_and(|(_, latest)| latest == hour_of(later))
        })
        .unwrap();
    drop(tree);
    let path = format!("telemetry/{DAY_FOLDER}/{leaf}");
    let mut bytes = std::fs::read(run.root.path().join(&path)).unwrap();
    bytes.extend_from_slice(&later_frame(9, later));
    std::fs::write(run.root.path().join(&path), &bytes).unwrap();
    (run, path, later)
}

/// The rollups run and still replay: a close of the replay waits for the lock of the
/// month files, before a frame of rows three hours later in a segment of a later version. Step 1
/// writes the entry of that segment, and its delete fails once. The next try deletes it with the
/// record as it was, ahead of the replay. The rollups start again from the disk, and that start
/// darkens the hours through the hour of the rows. Breaks: the delete only forgets the segment, and
/// the rollups act only where the record grows.
#[test]
fn a_delete_ahead_of_the_replay_starts_the_rollups_again_with_the_record() {
    let (mut run, path, later) = ahead_of_the_replay();
    attach_again(&mut run);
    let held = crate::backup::testing::hold_months(run.root.path());
    run.recorder.fail(Step::Unlink, &path, Errno::IO);
    run.start(free());
    run.until_started();
    assert!(
        run.flow().health().rollups_stopped.is_none(),
        "the rollups run"
    );
    assert_eq!(run.flow().health().uncounted, None);
    redact(&run);
    run.step_until("the failed delete", Duration::from_secs(10), |_| {
        fired(&run, Step::Unlink, &path)
    });
    until_deleted(&run, &path);
    run.step_until("the dark range", Duration::from_secs(30), |flow| {
        flow.health().uncounted.is_some()
    });
    // The dark range ends at the hour of the rows of the deleted segment. The owed start also
    // meets a hole, so the word can be that of its head or of the clock.
    let dark = run.flow().health().uncounted.unwrap();
    assert_eq!(dark.through, hour_of(later), "{dark:?}");
    drop(held);
}

/// Each crash image from the write of the job file of step 1 to the end of its deletes: where
/// the file of the later segment is gone, the job file holds its entry. Break: write the record
/// after the deletes.
#[test]
fn each_crash_image_of_step_1_that_lacks_the_segment_holds_its_entry() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    let number = number_of(&run, &path);
    run.start(free());
    run.until_started();
    let from = run.recorder.mark();
    redact(&run);
    until_deleted(&run, &path);
    let job = format!("telemetry/{}", super::JOB_FILE);
    let mut lacking = 0;
    run.recorder.each_image(from, &mut |image| {
        if image.file(&path).is_some() {
            return;
        }
        lacking += 1;
        let entry = image
            .file(&job)
            .and_then(|bytes| match super::job_of(bytes) {
                super::Found::Job(job) => job
                    .gone
                    .iter()
                    .find(|entry| entry.first <= number && number <= entry.last)
                    .copied(),
                _ => None,
            });
        assert!(
            entry.is_some(),
            "{}: no entry of {number}",
            image.describe()
        );
    });
    assert!(lacking > 0);
}

/// The unlink of a later segment goes, and the sync of its folder fails, which stops
/// the tree. The job file holds the entry, and the next start darkens the hours of the rows of the
/// segment. Break: no handling of a delete whose file is gone after an error.
#[test]
fn a_failed_sync_after_the_unlink_keeps_the_loss_for_the_next_start() {
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let path = later_with(&mut run, 5);
    let folder = format!("telemetry/{DAY_FOLDER}");
    run.start(free());
    run.until_started();
    run.recorder.fail(Step::Sync, &folder, Errno::IO);
    redact(&run);
    until_deleted(&run, &path);
    run.step_until("the failed sync", Duration::from_secs(10), |_| {
        fired(&run, Step::Sync, &folder)
    });
    assert!(gone_now(&run).iter().any(|entry| entry.hours.is_some()));
    run.stop();
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let dark = run.flow().health().uncounted.expect("a dark range");
    assert_eq!(dark.through, hour_of(NOW));
}

/// The first head of a start after the delete takes the record into its bound. The deleted segment
/// held rows three hours past the clock, which no seal and no frame left holds. A cut after the
/// delete, then the newest segment sealed by a start of the segment layer, so the next start opens
/// a head of its own: that head bounds the hour before the hour of those rows. Break: the bound of
/// the start takes no record.
#[test]
fn the_first_head_of_a_start_takes_the_record_into_its_bound() {
    use super::damaged_tests::FAILED_STARTS;
    use crate::flow::testing::HOUR;
    use crate::frame::HeadBound;
    let mut run = Run::started();
    keep_segment_1(&mut run);
    let later = NOW + 3 * HOUR;
    let path = later_at(&mut run, 5, later);
    FAILED_STARTS.lock().unwrap().push(run.telemetry());
    run.start(free());
    run.until_started();
    redact(&run);
    until_deleted(&run, &path);
    FAILED_STARTS
        .lock()
        .unwrap()
        .retain(|root| *root != run.telemetry());
    assert!(!gone_now(&run).is_empty());
    keep_segment_1(&mut run);
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let newest = crate::segment::survey(&tree)
        .unwrap()
        .into_iter()
        .filter_map(|known| known.number.zip(known.bound))
        .max_by_key(|(number, _)| *number)
        .unwrap();
    match newest.1 {
        HeadBound::Open { hour, .. } => assert!(
            hour >= hour_of(later) - HOUR,
            "{newest:?} below the hour before {}",
            hour_of(later)
        ),
        bound => panic!("the head of the start holds {bound:?}"),
    }
}

/// Plant into the stopped `run` a job of one request with the gone files `gone`, before its step
/// 1, as a job that a cut left after it deleted them.
fn plant_job(run: &Run, gone: Vec<Gone>) {
    let job = crate::frame::Job {
        id: 11,
        started_at: NOW,
        requests: vec![crate::frame::Request {
            who: "admin".to_owned(),
            at: NOW,
            number: 0,
            column: Column::Name,
            purge: false,
        }],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone,
    };
    super::finish_tests::plant(run, super::JOB_FILE, &super::job_bytes(&job).unwrap());
}

/// A job of 64 entries whose first is a range around the number of the later segment, with the
/// hours of NOW alone. The start takes the range live, and the replay waits before the segment.
/// Step 1 deletes the segment, whose rows are three hours later: its entry grows the range, which
/// the rollups did not account for, so they start again from the disk with the record. Breaks: an
/// entry that the rollups took live covers each delete of its numbers, and a cover by the numbers
/// alone.
#[test]
fn a_delete_that_grows_a_range_starts_the_rollups_again() {
    let (mut run, path, later) = ahead_of_the_replay();
    let number = number_of(&run, &path);
    let hour = hour_of(NOW);
    let mut gone = vec![Gone {
        first: number,
        last: number + 40,
        hours: Some((hour, hour)),
        unknown: false,
    }];
    gone.extend((1_000..1_063).map(|n| Gone::of(n, Some((hour, hour)), false)));
    assert_eq!(gone.len(), crate::frame::GONE_KEPT);
    plant_job(&run, gone);
    attach_again(&mut run);
    let held = crate::backup::testing::hold_months(run.root.path());
    run.start(free());
    run.until_started();
    until_deleted(&run, &path);
    run.step_until(
        "the dark range of the rows",
        Duration::from_secs(30),
        |flow| {
            flow.health()
                .uncounted
                .is_some_and(|dark| dark.through == hour_of(later))
        },
    );
    let job = job_file(&run).unwrap();
    assert_eq!(job.gone.len(), crate::frame::GONE_KEPT);
    assert_eq!(job.gone[0].hours, Some((hour, hour_of(later))));
    drop(held);
}

/// A job of 64 entries past the number of the later segment. Step 1 deletes the segment, so the
/// 65th entry merges the two of the largest numbers into a range. The rollups start again, take
/// each entry live, and step 6 ends once a seal passes the dark hours. A pin of the merge with the
/// rollups that run: their replay waits, so each delete starts them again.
#[test]
fn a_merge_past_64_entries_settles_with_the_rollups_that_start_again() {
    let (mut run, path, later) = ahead_of_the_replay();
    let hour = hour_of(NOW) - 30 * crate::flow::testing::HOUR;
    let gone: Vec<Gone> = (1_000..1_064)
        .map(|n| Gone::of(n, Some((hour, hour)), false))
        .collect();
    plant_job(&run, gone);
    attach_again(&mut run);
    let held = crate::backup::testing::hold_months(run.root.path());
    run.start(free());
    run.until_started();
    until_deleted(&run, &path);
    let job = step_until_job(&run, "the merge", |job| {
        job.gone
            .last()
            .is_some_and(|entry| entry.first == 1_062 && entry.last == 1_063)
    });
    assert_eq!(job.gone.len(), crate::frame::GONE_KEPT);
    run.step_until(
        "the dark range of the rows",
        Duration::from_secs(30),
        |flow| {
            flow.health()
                .uncounted
                .is_some_and(|dark| dark.through == hour_of(later))
        },
    );
    drop(held);
    super::finish_tests::open_gate(&run);
    run.step(Duration::from_secs(3 * 3_600));
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
}

/// The first part of a split takes a frame of a later version after a cut, so step 4 deletes the
/// parts, each with its entry, and then the segment. A cut comes between those deletes. The job
/// file of the next start holds the entry of each part, and the job then deletes the segment and
/// ends its step 4. Break: no record in `drop_parts`.
#[test]
fn a_cut_between_the_deletes_of_the_parts_and_of_the_segment_keeps_their_entries() {
    let (mut run, parts, want) = split_cut();
    let place = crate::segment::Place::of_day(super::split_tests::DAY, 2)
        .unwrap()
        .path();
    let source = run.telemetry().join(&place);
    later_last_rows(&source);
    attach_again(&mut run);
    // The delete of the segment never runs, as where a cut came before it. The fault stands
    // before the start, so the writer cannot pass it.
    let unlink = format!("telemetry/{place}");
    run.recorder.stop(Step::Unlink, &unlink);
    run.start(free());
    run.until_started();
    let not_run = format!("{} {unlink} not run", Step::Unlink);
    run.step_until("the cut", Duration::from_secs(60), |_| {
        run.recorder.lines(0).contains(&not_run)
    });
    run.stop();
    for (_, path) in &parts {
        assert!(!run.telemetry().join(path).exists(), "{path} stands");
    }
    assert!(source.exists(), "the segment stands at the cut");
    let job = job_file(&run).unwrap();
    for entry in &want {
        assert!(job.gone.contains(entry), "{entry:?} in {:?}", job.gone);
    }
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(!source.exists());
    for entry in &want {
        assert!(job.gone.contains(entry), "{entry:?} in {:?}", job.gone);
    }
}

/// A job file that this build does not read, as one with a tag of a later build: the start runs
/// a job that clears the names and the clients from every file with purge, from step 1. This is
/// the path of a build before the gone files that meets a job file with tag 3. Break: pass an
/// unknown tag over.
#[test]
fn a_job_file_with_an_unknown_tag_purges_both_columns_from_step_1() {
    let mut run = Run::started();
    send(&run, 0, 3, NOW);
    taken(&run);
    synced(&run);
    assert!(run.stop());
    let job = crate::frame::Job {
        id: 7,
        started_at: NOW,
        requests: vec![crate::frame::Request {
            who: "admin".to_owned(),
            at: NOW,
            number: 1,
            column: Column::Name,
            purge: false,
        }],
        deleted: Vec::new(),
        boundary: None,
        cursor: None,
        in_work: None,
        starts: 0,
        next: None,
        room: None,
        split: Vec::new(),
        gone: Vec::new(),
    };
    let hour = hour_of(NOW);
    let mut with = job.clone();
    with.gone = vec![Gone::of(2, Some((hour, hour)), false)];
    let mut tail = crate::frame::job_body(&with)[crate::frame::job_body(&job).len()..].to_vec();
    tail[0] = 4;
    super::finish_tests::plant(
        &run,
        super::JOB_FILE,
        &crate::frame::job_frame_with_tail(&job, &tail),
    );
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the job of the start", |job| job.id != 7);
    let mut columns: Vec<(Column, bool)> = job
        .requests
        .iter()
        .map(|request| (request.column, request.purge))
        .collect();
    columns.sort_by_key(|(column, _)| *column as u8);
    assert_eq!(columns, [(Column::Name, true), (Column::Client, true)]);
    assert!(job.gone.is_empty());
}

/// A run of small segments whose log starts at the number 100, with an empty sealed segment
/// there: a job file can name 63 files below it.
fn numbered_from_100() -> Run {
    use crate::segment::{OpenSegment, Place, Rule, segment_bytes};
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    let place = Place::of_day(NOW, 1).unwrap();
    tree.make_folders(&place.folder()).unwrap();
    OpenSegment::open(
        &tree,
        place,
        100,
        super::split_tests::STORE,
        NOW,
        segment_bytes(1024),
    )
    .unwrap()
    .seal(Rule::Size)
    .unwrap();
    drop(tree);
    run.start(free());
    run.until_started();
    run
}

/// Two sealed segments with questions of NOW past a job of 63 entries below them, then a sealed
/// segment past both, and three hours of the clock. After the boundary, each of the two takes a
/// frame of a later version, under the running rollups, which counted them in full. Step 4
/// deletes the first, whose read of the hours fails: the rollups hold it with the hour after their
/// open hour. The delete of the second makes the 65th entry, so the two merge, and the rollups
/// start again from the disk. That start bounds the merged entry by the head past it, three hours
/// earlier, but it takes the hour that the rollups before it held: the seal of the open hour does
/// not end step 6, and the seal of the hour after it does. Break: the start again takes no hour of
/// the rollups before it.
#[test]
fn a_merge_of_a_held_entry_keeps_its_hour_through_the_start_again() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut run = numbered_from_100();
    super::rewrite_tests::flushes(&run, 4, NOW);
    let sealed = super::rewrite_tests::sealed(&run);
    let with_questions: Vec<(u64, String)> = sealed
        .iter()
        .filter(|(_, (_, rows, _))| *rows > 0)
        .map(|(number, (path, _, _))| (*number, path.clone()))
        .collect();
    let [.., (one, first), (two, second)] = with_questions.as_slice() else {
        panic!("{sealed:?}");
    };
    let (one, two) = (*one, *two);
    assert!(100 < one && one < two, "{one} {two}");
    // The segment past both opened at NOW, and the clock moves on 3 hours.
    assert!(run.stop());
    run.clock.step(Duration::from_secs(3 * 3_600));
    let old = hour_of(NOW) - 500 * 24 * crate::flow::testing::HOUR;
    plant_job(
        &run,
        (0..63)
            .map(|n| Gone::of(n, Some((old, old)), false))
            .collect(),
    );
    let (first, second) = (run.telemetry().join(first), run.telemetry().join(second));
    crate::rollup::gone_hooks::fail_once(&first);
    attach_again(&mut run);
    run.start(free());
    let damaged = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.after_boundary.set({
        let damaged = Arc::clone(&damaged);
        move || {
            if !damaged.swap(true, Ordering::AcqRel) {
                for path in [&first, &second] {
                    let mut bytes = std::fs::read(path).unwrap();
                    bytes.extend_from_slice(&later_frame(9, NOW));
                    std::fs::write(path, &bytes).unwrap();
                }
            }
        }
    });
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_none());
    let job = step_until_job(&run, "the merge", |job| {
        job.gone
            .last()
            .is_some_and(|entry| (entry.first, entry.last) == (one, two))
    });
    assert!(damaged.load(Ordering::Acquire));
    assert_eq!(job.gone.len(), crate::frame::GONE_KEPT);
    assert!(job.gone.last().is_some_and(|entry| entry.unknown));
    super::finish_tests::open_gate(&run);
    let waits = |flow: &crate::flow::Flow| {
        flow.health()
            .redaction_waits
            .is_some_and(|why| why.starts_with("step 6 waits"))
    };
    run.step_until("the wait of step 6", Duration::from_secs(60), |flow| {
        flow.health().rollups_stopped.is_none() && waits(flow)
    });
    let open = hour_of(run.clock.wall_ms());
    // The clock moves a minute at a time, and the threads see each step.
    let until_clock = |at: i64| {
        while run.clock.wall_ms() < at {
            run.step(Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    // Past the seal of the open hour: the job still waits for the seal of the hour after it.
    until_clock(open + crate::flow::testing::HOUR + 10 * 60_000);
    assert!(
        job_file(&run).is_some() && waits(run.flow()),
        "{:?}",
        run.flow().health()
    );
    until_clock(open + 2 * crate::flow::testing::HOUR + 10 * 60_000);
    run.step_until("the end of the job", Duration::from_secs(600), |_| {
        job_file(&run).is_none()
    });
}
