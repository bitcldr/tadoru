//! Step 4 meets a file that no build can read in full: a segment or a month file past the budget
//! of its scan, or a segment whose first valid frame is no head. It lists the file in the job,
//! deletes it by form 5 where the path still names it, and the rollups start again from the disk.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{attach_again, failures, frames_under, hour_of, step_until_job, synced};
use super::lists_tests::paid;
use super::months_tests::{DAY1, daily_name_keys, months_done, number_of, purge_names, with_daily};
use super::rewrite_tests::{
    cleared, named_rows, sealed, stalled, tick_until, tries_of, with_flushes,
};
use super::step_one_tests::as_root;
use crate::Column;
use crate::durable::Step;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free, send, step_shown, taken};
use crate::frame::{self, Body, Mark};
use crate::rollup::{month_of, month_path};

/// The folder of a store, and the months whose settled frame its rollups held.
type Settled = (PathBuf, Vec<(i32, u8)>);

/// For each delete of a damaged month file by step 4, the folder of its store and the months
/// whose settled frame the rollups held just before it. The tests of the crate run in one
/// process, so each test reads only the deletes of its own store.
pub(in crate::flow) static SETTLED_AT_REMOVE: Mutex<Vec<Settled>> = Mutex::new(Vec::new());

/// The folders of the stores where each start of the rollups that a job owes fails, before it
/// reads a file.
pub(in crate::flow) static FAILED_STARTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Append to the file at `path` a tail of 40,000 headers of frames that do not read, each with
/// a length that reaches the end of the file: a scan of it runs out of its budget.
fn past_budget(path: &Path) {
    let template = frame::write(900, &Body::Mark(Mark::Day(DAY1))).unwrap();
    let candidates: usize = 40_000;
    let mut tail = Vec::new();
    for n in 0..candidates {
        let mut header = template[..32].to_vec();
        let left = ((candidates - n) * 32).saturating_sub(frame::HEADER_BYTES) as u32;
        header[8..12].copy_from_slice(&(frame::HEADER_BYTES as u32).to_le_bytes());
        header[12..16].copy_from_slice(&left.min(frame::MAX_BODY as u32).to_le_bytes());
        header[16..20].copy_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&header);
    }
    let mut bytes = std::fs::read(path).unwrap();
    bytes.extend_from_slice(&tail);
    std::fs::write(path, bytes).unwrap();
}

/// The starts of the rollups that the job of `run` owed so far.
pub(super) fn owed_starts(run: &Run) -> usize {
    run.flow()
        .shared()
        .redaction_hooks
        .owed_starts
        .lock()
        .unwrap()
        .len()
}

/// The path of the month file of [`NOW`] below the store.
fn month_file() -> String {
    let (year, month) = month_of(NOW);
    month_path(year, month)
}

/// A cut after the boundary, then a segment up to the boundary is made past the budget of its
/// scan, which holds the rollups off at the start. The start goes on with step 4: the segment is
/// listed in the job and deleted, and the rollups start again. Break: no owed start of the
/// rollups after the delete of a damaged segment.
#[test]
fn a_segment_past_its_budget_is_listed_and_deleted() {
    let mut run = with_flushes(free(), 8);
    let before = sealed(&run);
    run.flow()
        .shared()
        .redaction_hooks
        .after_boundary
        .set(|| panic!("a cut after the boundary write"));
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    run.until("the writes stop", |flow| {
        flow.health().writes_stopped.is_some()
    });
    assert!(run.stop());
    let boundary = job.boundary.unwrap();
    let (number, (path, _, _)) = before
        .iter()
        .find(|(number, _)| **number <= boundary.segment)
        .map(|(number, known)| (*number, known.clone()))
        .unwrap();
    past_budget(&run.telemetry().join(&path));
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.deleted.contains(&path), "{:?}", job.deleted);
    assert!(!run.telemetry().join(&path).exists());
    assert!(!sealed(&run).contains_key(&number));
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    assert!(owed_starts(&run) > 0);
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// In the run, the head of a segment that step 4 has not reached yet is overwritten, so its
/// first valid frame is no head. That segment is listed and deleted, the job goes on, and each
/// later segment up to the boundary holds no name. Break: a segment with no head stalls the
/// job, as a frame that cannot be written again does.
#[test]
fn a_segment_with_no_head_in_step_4_is_listed_and_deleted() {
    let run = with_flushes(free(), 8);
    let before = sealed(&run);
    assert!(before.len() >= 3, "{before:?}");
    let (second, (path, _, _)) = before
        .iter()
        .nth(1)
        .map(|(number, known)| (*number, known.clone()))
        .unwrap();
    let full = run.telemetry().join(&path);
    run.flow().shared().redaction_hooks.before_check.set({
        let full = full.clone();
        move || {
            let mut bytes = std::fs::read(&full).unwrap();
            bytes[..frame::HEADER_BYTES].fill(0);
            std::fs::write(&full, bytes).unwrap();
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.deleted.contains(&path), "{:?}", job.deleted);
    assert!(!full.exists());
    assert!(!sealed(&run).contains_key(&second));
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// A month file past the budget of its scan holds the rollups off at the start. Step 4 lists it
/// in the job and deletes it, the rollups start again with the purge, and the job pays its
/// lists once. Break: no start of the rollups after the delete of a damaged month file.
#[test]
fn a_month_file_past_its_budget_is_listed_and_deleted() {
    let mut run = with_daily(free());
    assert!(run.stop());
    let path = month_file();
    let full = run.telemetry().join(&path);
    past_budget(&full);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    assert!(run.flow().health().rollups_stopped.is_some());
    let job = purge_names(&run);
    assert!(job.deleted.contains(&path), "{:?}", job.deleted);
    assert_eq!(job.cursor.unwrap().number, number_of(month_of(NOW)));
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    assert!(owed_starts(&run) > 0);
    run.step_until("a pass of the lists", Duration::from_secs(30), |_| {
        !paid(&run).is_empty()
    });
    run.step(Duration::from_secs(5));
    assert_eq!(paid(&run), [true]);
    // The rollups write the month file again from the next seal on, with no tail of the old one.
    send(&run, 50, 3, run.flow().shared().clock.wall_ms());
    taken(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("a new month file", Duration::from_secs(300), |_| {
        full.exists()
    });
    assert!(std::fs::metadata(&full).unwrap().len() < 40_000 * 32);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The last month file of step 4 is past the budget of its scan, and the start of the rollups
/// that its delete owes fails until step 4 has ended: a month file that does not read takes the
/// place of a month before it. Step 4 ends with the rollups off, so the debt of the daily lists
/// goes with no pass. Once the file reads, the owed start comes in a turn past step 4, and the
/// job owes the lists again and pays them in one pass. Break: the debt is set only where step 4
/// ends, so the purge of the rollups that the start set holds the daily lists for the run.
#[test]
fn an_owed_start_past_step_4_pays_the_lists_once() {
    use std::os::unix::fs::PermissionsExt;
    if as_root() {
        return;
    }
    let mut run = with_daily(free());
    assert!(run.stop());
    let full = run.telemetry().join(month_file());
    past_budget(&full);
    attach_again(&mut run);
    run.start(free());
    run.until_started();
    let before = run.telemetry().join(month_path(2026, 11));
    run.flow().shared().redaction_hooks.before_remove.set({
        let before = before.clone();
        move || {
            std::fs::write(&before, b"").unwrap();
            std::fs::set_permissions(&before, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
    });
    let job = purge_names(&run);
    assert!(job.deleted.contains(&month_file()), "{:?}", job.deleted);
    run.step(Duration::from_secs(3));
    assert!(run.flow().health().rollups_stopped.is_some());
    assert!(paid(&run).is_empty(), "{:?}", paid(&run));
    std::fs::remove_file(&before).unwrap();
    run.step_until("the rollups run again", Duration::from_secs(10), |flow| {
        flow.health().rollups_stopped.is_none()
    });
    run.step_until("a pass of the lists", Duration::from_secs(30), |_| {
        !paid(&run).is_empty()
    });
    run.step(Duration::from_secs(5));
    assert_eq!(paid(&run), [true]);
    let keys = daily_name_keys(&run.telemetry());
    assert!(keys.is_empty(), "{keys:?}");
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The questions of the hour `hour` that the seals of the month file at `path` count: the seals of
/// the hour, and the corrections of it in later seals.
fn questions_of_hour(path: &Path, hour: i64) -> u64 {
    let mut questions = 0;
    frames_under(path.parent().unwrap(), &mut |of, body| {
        if let Body::Seal(seal) = body
            && of == path
        {
            if seal.hour == hour {
                questions += seal.counters.queries;
            }
            questions += seal
                .corrections
                .iter()
                .filter(|correction| correction.hour == hour)
                .map(|correction| correction.counters.queries)
                .sum::<u64>();
        }
    });
    questions
}

/// The rollups hold a settled mark of [`DAY1`] for the month file of [`NOW`]: the sync of the
/// mark failed, and the next open wrote it again. Step 4 then finds the file past the budget of
/// its scan, and deletes it while that mark is still settled. The rollups start again from the
/// disk with the purge, so they know no seal and no mark of the deleted file: the new file seals
/// the hour of [`NOW`] again, and counts each of its questions once, a late one after the delete
/// too. Break: the rollups stay on after the delete, with only the close of the file: they take
/// the hour as sealed, and the new file counts only the late question, as a correction whose mark
/// the stale settled mark takes in place of a write.
#[test]
fn the_rollups_start_again_after_the_delete_of_a_month_file_with_a_settled_mark() {
    let run = Run::started();
    send(&run, 0, 10, NOW);
    taken(&run);
    synced(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(120), |_| {
        super::fault_tests::seal_of(&run.telemetry(), NOW)
    });
    // A late question of the hour that closed: the next close writes a mark of the day, whose
    // sync fails twice, so the mark is in doubt. The next try writes it again.
    let month = format!("telemetry/{}", month_file());
    run.recorder.fail(Step::SyncData, &month, Errno::IO);
    run.recorder.fail(Step::SyncData, &month, Errno::IO);
    send(&run, 20, 2, NOW + 5_000);
    taken(&run);
    // The intake shows the late rows before the clock passes the end of the next hour: else the
    // close of that hour can come first, with no correction, and the failed syncs fall on its
    // seal, which its next try takes, so no mark stays settled.
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("the failed syncs", Duration::from_secs(120), |_| {
        failures(&run, Step::SyncData, &month) == 2
    });
    run.step_until(
        "the seal of the next hour",
        Duration::from_secs(300),
        |_| super::fault_tests::seal_of(&run.telemetry(), NOW + HOUR),
    );
    let full = run.telemetry().join(month_file());
    run.flow().shared().redaction_hooks.before_month.set({
        let full = full.clone();
        move || past_budget(&full)
    });
    let job = purge_names(&run);
    assert!(job.deleted.contains(&month_file()), "{:?}", job.deleted);
    let settled: Vec<_> = SETTLED_AT_REMOVE
        .lock()
        .unwrap()
        .iter()
        .filter(|(root, _)| *root == run.telemetry())
        .map(|(_, months)| months.clone())
        .collect();
    assert_eq!(settled, [vec![month_of(NOW)]]);
    run.until("the rollups run again", |flow| {
        flow.health().rollups_stopped.is_none()
    });
    send(&run, 30, 2, NOW + 6_000);
    taken(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until(
        "each question of the hour in the new file",
        Duration::from_secs(600),
        |_| questions_of_hour(&full, NOW) >= 14,
    );
    // An hour later, each question still counts once.
    run.step(Duration::from_secs(3_600));
    run.step_until("the next seal", Duration::from_secs(300), |_| {
        super::fault_tests::seal_of(&run.telemetry(), hour_of(NOW + 3 * HOUR))
    });
    assert_eq!(questions_of_hour(&full, NOW), 14);
    // The late question after the delete wrote its mark of the day into the new file, before the
    // seal that holds its correction: the stale settled mark took no write.
    let (mut mark, mut correction, mut at) = (None, None, 0_usize);
    frames_under(full.parent().unwrap(), &mut |of, body| {
        if of != full {
            return;
        }
        match body {
            Body::Mark(Mark::Day(day)) if *day == DAY1 => {
                mark.get_or_insert(at);
            }
            Body::Seal(seal) if seal.corrections.iter().any(|fix| fix.hour == NOW) => {
                correction.get_or_insert(at);
            }
            _ => {}
        }
        at += 1;
    });
    let (mark, correction) = (mark.unwrap(), correction.unwrap());
    assert!(mark < correction, "{mark} {correction}");
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// A file of another inode takes the path of a damaged month file before its delete: that file
/// keeps every byte, and the month counts as done. Break: the delete with no check of the path.
#[test]
fn a_month_file_that_took_the_path_of_a_damaged_one_stays() {
    let run = with_daily(free());
    let full = run.telemetry().join(month_file());
    let whole = std::fs::read(&full).unwrap();
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.before_month.set({
        let full = full.clone();
        move || past_budget(&full)
    });
    hooks.before_remove.set({
        let (full, whole) = (full.clone(), whole.clone());
        move || {
            std::fs::remove_file(&full).unwrap();
            std::fs::write(&full, &whole).unwrap();
        }
    });
    let job = purge_names(&run);
    assert!(job.deleted.contains(&month_file()), "{:?}", job.deleted);
    assert_eq!(std::fs::read(&full).unwrap(), whole);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}

/// The open of the check of the path of a damaged month file fails once, as the file has no
/// right to read it then: one try of the check counts, and the next turn deletes the file. Break:
/// a failed check deletes the file in the same turn.
#[test]
fn a_failed_check_of_a_damaged_month_file_counts_one_try() {
    use std::os::unix::fs::PermissionsExt;
    if as_root() {
        return;
    }
    let run = with_daily(free());
    let full = run.telemetry().join(month_file());
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.before_month.set({
        let full = full.clone();
        move || past_budget(&full)
    });
    hooks.before_remove.set({
        let full = full.clone();
        move || {
            std::fs::set_permissions(&full, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
    });
    let at = run.flow().shared().clock.wall_ms();
    run.flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    let (year, month) = month_of(NOW);
    let check = format!("the check of the path of month file {year}-{month:02}");
    tick_until(&run, "the failed check", || tries_of(&run, &check) == 1);
    // The next try comes a second later: the file reads again before it.
    std::fs::set_permissions(&full, std::fs::Permissions::from_mode(0o600)).unwrap();
    let job = step_until_job(&run, "the end of step 4", |job| months_done(&run, job));
    assert_eq!(tries_of(&run, &check), 1);
    assert!(job.deleted.contains(&month_file()), "{:?}", job.deleted);
    let gone_or_new = std::fs::metadata(&full).map_or(true, |meta| meta.len() < 40_000 * 32);
    assert!(gone_or_new);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
}
