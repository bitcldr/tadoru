//! A redaction in memory mode: the admission of a purge at its limit, also where a purge joins a
//! job that waits, the room that a try of the window of a purge spent across a restart, and the
//! end of a purge after a cut at the limit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::fault_tests::{attach_again, job_file, step_until_job};
use super::finish_tests::{open_gate, plant, until_done};
use super::rewrite_tests::stalled;
use super::{JOB_FILE, RedactError, Ticket, job_bytes};
use crate::Column;
use crate::durable::Tree;
use crate::flow::testing::{
    HOUR, NOW, PATIENCE, Run, STATS_DAYS, free, lists_month, send, step_shown, taken,
};
use crate::frame::{Boundary, JobDue, JobRoom};
use crate::rollup::{MonthRoom, admission_need, month_path, months};

const GIB: u64 = 1 << 30;

/// The tree of `run`, for a measure of its month files.
fn tree_of(run: &Run) -> Tree {
    Tree::make(run.root.path(), "telemetry", free()).unwrap()
}

/// The account of the month files of `run`, with a half that takes any purge.
fn room_of(tree: &Tree) -> MonthRoom {
    MonthRoom::new(GIB, tree.block_size().unwrap())
}

/// The least half at which `holds` purges are admitted in `run` now, with K and Kr each.
fn need(run: &Run, holds: u64) -> u64 {
    let tree = tree_of(run);
    let room = room_of(&tree);
    let per = room.hold(64, STATS_DAYS) + room.recovery(STATS_DAYS);
    let newest = months(&tree).unwrap().last().copied();
    admission_need(&room, &tree, run.clock.wall_ms(), newest, holds, per)
}

/// U of `run` now.
fn used(run: &Run) -> u64 {
    let tree = tree_of(run);
    room_of(&tree).measure(&tree).unwrap().used
}

/// A run in memory with the half `half`, with ten rows of names at [`NOW`] that a seal holds.
fn sealed(half: u64) -> Run {
    sealed_in(Some(half))
}

/// [`sealed`], on the disk where `half` is none.
fn sealed_in(half: Option<u64>) -> Run {
    let mut run = Run::on_scratch();
    run.rollups_bytes = half;
    run.start(free());
    run.until_started();
    send(&run, 0, 10, NOW);
    taken(&run);
    super::fault_tests::synced(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("a month file", Duration::from_secs(120), |_| {
        months(&tree_of(&run)).is_ok_and(|months| !months.is_empty())
    });
    run
}

/// `run`, which stopped, starts again with the half `half`.
fn start_at(run: &mut Run, half: u64) {
    start_in(run, Some(half), free());
}

/// `run`, which stopped, starts again with the half `half`, on the disk where it is none, with
/// the hold of the backups `out`.
fn start_in(run: &mut Run, half: Option<u64>, out: Arc<dyn crate::keep_out::KeepBackupsOut>) {
    attach_again(run);
    run.rollups_bytes = half;
    run.start(out);
    run.until_started();
}

/// Whether the job of `ticket` ended in `flow`.
fn done(flow: &crate::flow::Flow, ticket: Ticket) -> bool {
    matches!(
        flow.wait_redaction(ticket, Duration::ZERO),
        super::Outcome::Done(_)
    )
}

/// `run` starts again, with the half `half`.
fn again(run: &mut Run, half: u64) {
    assert!(run.stop());
    start_at(run, half);
}

/// Ask a purge of the names for `who`.
fn purge(run: &Run, who: &str) -> Result<Ticket, RedactError> {
    let at = run.flow().shared().clock.wall_ms();
    run.flow().redact(Column::Name, true, who, at, PATIENCE)
}

/// A purge is admitted where the half is `P + K + Kr + R*` exactly, and refused with no room one
/// page under it, with no job file. P is what the file of the step-3 seal takes, and R* its
/// reserve as it grows by K and Kr. Break: an admission with no Kr, or one with `k` of 0.
#[test]
fn a_new_purge_is_admitted_at_its_limit_and_refused_one_page_under() {
    let mut run = sealed(GIB);
    assert!(run.stop());
    let exact = need(&run, 1);
    let page = tree_of(&run).block_size().unwrap();
    start_at(&mut run, exact - page);
    assert_eq!(need(&run, 1), exact, "the start wrote nothing");
    assert_eq!(purge(&run, "admin"), Err(RedactError::NoRoom));
    assert!(job_file(&run).is_none());
    again(&mut run, exact);
    assert_eq!(need(&run, 1), exact);
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    assert!(stalled(&run).is_none());
}

/// A clear with no purge takes no room, and joins the next job. A purge of the same asker then
/// turns that request into a purge, with no new request: the admission checks it, and refuses it
/// one page under its limit. At the limit it is admitted. Break: the admission of a new request
/// alone.
#[test]
fn the_admission_of_a_joined_purge_checks_the_room() {
    let mut run = sealed(GIB);
    assert!(run.stop());
    let exact = need(&run, 1);
    let page = tree_of(&run).block_size().unwrap();
    for (half, admitted) in [(exact - page, false), (exact, true)] {
        let _ = std::fs::remove_file(run.telemetry().join(JOB_FILE));
        start_at(&mut run, half);
        let at = run.flow().shared().clock.wall_ms();
        let first = run
            .flow()
            .redact(Column::Name, false, "admin", at, PATIENCE)
            .unwrap();
        step_until_job(&run, "after step 2", |job| job.boundary.is_some());
        let clear = run
            .flow()
            .redact(Column::Name, false, "other", at, PATIENCE)
            .unwrap();
        assert_ne!(clear.job, first.job);
        let joined = purge(&run, "other");
        match admitted {
            true => assert_eq!(joined.unwrap(), clear),
            false => assert_eq!(joined, Err(RedactError::NoRoom)),
        }
        let next = job_file(&run).unwrap().next.unwrap();
        assert_eq!(next.requests.len(), 1);
        assert_eq!(next.requests[0].purge, admitted);
        assert!(run.stop());
    }
}

/// A try of the window of a purge was cut with U at the start of the try in the job file, as on a
/// store with no month file then. The restart adds the growth to `spent`, keeps what the tries spent before,
/// and the next write of the job file holds it. The job then ends. Break: no growth added at a
/// restart, or a job file that reads with no room.
#[test]
fn a_restart_counts_the_growth_of_a_cut_try_as_spent() {
    let mut run = sealed(GIB);
    let ticket = purge(&run, "admin").unwrap();
    step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert!(run.stop());
    let mut job = job_file(&run).unwrap();
    let now = used(&run);
    assert!(now > 0);
    job.room = Some(JobRoom {
        before: Some(0),
        spent: 5,
        files: [None; 2],
    });
    // Step 4 goes again from its first segment, so the restart writes the job file before step 5
    // waits at the gate, however far the job went before the stop.
    job.cursor = None;
    job.in_work = None;
    plant(&run, JOB_FILE, &job_bytes(&job).unwrap());
    assert_eq!(job_file(&run).unwrap().room, job.room);
    start_at(&mut run, GIB);
    let expected = JobRoom {
        before: None,
        spent: 5 + now,
        files: [None; 2],
    };
    step_until_job(&run, "the spent room in the job file", |job| {
        job.room == Some(expected)
    });
    open_gate(&run);
    until_done(&run, ticket);
}

/// A purge admitted at its limit, then a cut after step 3 that grew the file of the
/// step-3 seal, and a restart at the same half. The job ends, no seal waits for room in the run,
/// and the month files never pass the half. Break: drop what the tries spent, or Kr.
#[test]
fn a_cut_after_step_three_at_the_exact_admission_ends_the_job() {
    let mut run = sealed(GIB);
    send(&run, 10, 10, NOW + HOUR);
    taken(&run);
    super::fault_tests::synced(&run);
    assert!(run.stop());
    let exact = need(&run, 1);
    start_at(&mut run, exact);
    let ticket = purge(&run, "admin").unwrap();
    let job = step_until_job(&run, "the boundary", |job| job.boundary.is_some());
    assert!(job.room.is_some_and(|room| room.before.is_some()));
    assert!(run.stop());
    start_at(&mut run, exact);
    open_gate(&run);
    until_done(&run, ticket);
    let health = run.flow().health();
    assert_eq!(health.rollups_waits, None);
    assert!(!health.full);
    assert!(stalled(&run).is_none());
    assert!(used(&run) <= exact);
}

/// `count` rows of `at` of names of their own, of random letters, so that the seal of their hour
/// packs to many octets.
fn send_random(run: &Run, count: u64, at: i64) {
    let feed = run.flow().feed();
    for _ in 0..count {
        feed.record_stamped(crate::flow::testing::row_named(
            at,
            &format!("{}.example.", crate::flow::testing::letters()),
        ));
    }
}

/// Plant a month file of `month` with `frames` frames of daily lists, about 19 KB each.
fn plant_old(run: &Run, month: (i32, u8), frames: u32) {
    let path = crate::rollup::month_path(month.0, month.1);
    std::fs::write(run.telemetry().join(path), lists_month(month, frames)).unwrap();
}

/// The blocks of the month file of `month` of `run`, in octets.
fn blocks_of(run: &Run, month: (i32, u8)) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let path = run
        .telemetry()
        .join(crate::rollup::month_path(month.0, month.1));
    std::fs::metadata(path).map_or(0, |meta| meta.blocks() * 512)
}

/// The end of the last hour that a seal of the month file of `month` of `run`.
fn sealed_to(run: &Run, month: (i32, u8)) -> i64 {
    crate::rollup::read_month(&tree_of(run), month.0, month.1)
        .unwrap()
        .and_then(|read| {
            read.seals
                .iter()
                .map(|(_, seal)| seal.hour + i64::from(seal.hours) * HOUR)
                .max()
        })
        .unwrap_or(i64::MIN)
}

/// Step the clock of `run` to `at`, six hours at a time, until the seals of December reach the
/// hour before it.
fn run_to(run: &Run, at: i64) {
    while run.clock.wall_ms() < at {
        let left = u64::try_from(at - run.clock.wall_ms()).unwrap();
        run.step(Duration::from_millis(left.min(6 * 3_600_000)));
        std::thread::sleep(Duration::from_millis(5));
    }
    run.step_until("the seals of December", Duration::from_secs(10), |_| {
        sealed_to(run, (2026, 12)) >= at - at.rem_euclid(HOUR)
    });
}

/// A purge admitted at its limit, cut after its step 3.3 wrote a large seal into the file of the
/// step-3 seal and before the write of its boundary, then a restart two hours on, where the start
/// counts frames of a later hour. With an old month file of about 24 MiB, the first try deletes it
/// for room, so U does not grow. The restart counts the growth of the protected files as spent,
/// and the job answers and ends within the half. Break: spent from the net change of U, no
/// growth added at a restart, or no Kr.
#[test]
fn a_cut_before_the_boundary_at_the_exact_admission_ends_the_job() {
    for old in [true, false] {
        let mut run = sealed(GIB);
        let january = crate::rollup::month_days(2027, 1).0;
        run_to(&run, january - 50 * 60_000);
        send_random(&run, 1_500, run.clock.wall_ms());
        send(&run, 3_000, 10, january + 70 * 60_000);
        taken(&run);
        super::fault_tests::synced(&run);
        assert!(run.stop());
        if old {
            plant_old(&run, (2026, 2), 1_300);
        }
        let exact = need(&run, 1);
        start_at(&mut run, exact);
        assert_eq!(run.flow().health().rollups_stopped, None, "old {old}");
        let protected = |run: &Run| blocks_of(run, (2026, 12)) + blocks_of(run, (2027, 1));
        assert_eq!(blocks_of(&run, (2027, 1)), 0, "old {old}");
        let before = protected(&run);
        let hooks = &run.flow().shared().redaction_hooks;
        let stepped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        hooks.in_step_three.set({
            let (clock, stepped) = (std::sync::Arc::clone(&run.clock), stepped.clone());
            move || {
                if !stepped.swap(true, std::sync::atomic::Ordering::AcqRel) {
                    clock.step(Duration::from_secs(3_600));
                }
            }
        });
        hooks
            .after_seal
            .set(|| panic!("a cut after the seal of step 3"));
        let ticket = purge(&run, "admin").unwrap();
        run.until("the cut", |flow| flow.health().writes_stopped.is_some());
        assert!(run.stop());
        let job = job_file(&run).unwrap();
        assert!(job.boundary.is_none(), "old {old}: {job:?}");
        let before_try = job.room.and_then(|room| room.before);
        assert!(before_try.is_some(), "old {old}: {job:?}");
        let grew = protected(&run).saturating_sub(before);
        assert!(grew >= 4096, "old {old}: the try grew the files by {grew}");
        assert_eq!(blocks_of(&run, (2026, 2)), 0, "old {old}");
        // The start counts the rows of 01:00 on 1 January after the close of the hour before
        // them, whose seal makes the file of February: that close takes Kr.
        run.clock.step(Duration::from_secs(32 * 86_400));
        start_at(&mut run, exact);
        let job = step_until_job(&run, "the spent room", |job| {
            job.room
                .is_some_and(|room| room.before.is_none() || room.spent > 0)
        });
        let spent = job.room.unwrap().spent;
        assert!(spent >= grew, "old {old}: spent {spent}, grew {grew}");
        open_gate(&run);
        until_done(&run, ticket);
        let health = run.flow().health();
        assert!(!health.full, "old {old}");
        assert!(stalled(&run).is_none(), "old {old}");
        assert!(used(&run) <= exact, "old {old}");
        assert!(run.stop());
    }
}

/// The failed tries of the job of `run` of the close of the hour of its boundary.
fn close_tries(run: &Run) -> usize {
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .iter()
        .filter(|operation| operation.as_str() == "the close of the hour of the boundary")
        .count()
}

/// A purge past its boundary, with frames of the hour of the clock and of two hours on, stopped.
/// Its job file goes back to step 1, or to its 3.8 for the hour of those frames where `at_close`,
/// and the clock goes on by `later`. The ticket of the purge.
fn cut_with_frames(run: &mut Run, at_close: bool, later: Duration) -> Ticket {
    let ticket = purge(run, "admin").unwrap();
    step_until_job(run, "the boundary", |job| job.boundary.is_some());
    let wall = run.clock.wall_ms();
    send(run, 20, 10, wall);
    send(run, 30, 10, wall + 2 * HOUR);
    taken(run);
    super::fault_tests::synced(run);
    assert!(run.stop());
    let mut job = job_file(run).unwrap();
    let boundary = job.boundary.unwrap();
    job.boundary = match at_close {
        false => None,
        true => Some(Boundary {
            due: Some(JobDue {
                hour: wall - wall.rem_euclid(HOUR),
                covers: None,
            }),
            ..boundary
        }),
    };
    job.cursor = None;
    job.in_work = None;
    job.room = None;
    plant(run, JOB_FILE, &job_bytes(&job).unwrap());
    run.clock.step(later);
    ticket
}

/// A restart cuts a purge at its step 1 or at its 3.8, and the start has frames of a later hour
/// to count. The clock is in January, so the closes of the start make the file of January and
/// grow P. The half is the admission of the purge, or one where the closes of the start fit only
/// while the current job keeps neither its K nor its Kr: 64 KiB past what the protected files
/// and their reserve take, less than Kr. The closes of the start run as tries of the job: the job
/// file gets P first, and their growth is spent. So the window that follows keeps no Kr either,
/// and the job answers and ends within the half. Breaks: step 3.1 and 3.8 wait for the start with
/// no try, and the closes of the start keep Kr.
#[test]
fn the_closes_of_a_start_run_as_a_try_of_the_job_and_the_job_ends() {
    for (at_close, tight) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut run = sealed(GIB);
        let ticket = cut_with_frames(&mut run, at_close, Duration::from_secs(31 * 86_400));
        let half = match tight {
            false => need(&run, 1),
            true => need(&run, 0) + 16 * 4096,
        };
        start_at(&mut run, half);
        open_gate(&run);
        let case = format!("at close {at_close}, tight {tight}");
        for _ in 0..600 {
            if done(run.flow(), ticket) || stalled(&run).is_some() {
                break;
            }
            run.step(Duration::from_secs(1));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            stalled(&run).is_none(),
            "{case}: {:?} waits {:?} used {} half {half}",
            stalled(&run),
            run.flow().health().rollups_waits,
            used(&run)
        );
        assert!(
            done(run.flow(), ticket),
            "{case}: {:?} waits {:?} tries {:?} used {} half {half}",
            job_file(&run),
            run.flow().health().rollups_waits,
            run.flow().shared().redaction_hooks.tries.lock().unwrap(),
            used(&run)
        );
        assert!(used(&run) <= half, "{case}");
        assert!(run.stop());
    }
}

/// On the disk, a restart at step 1 of a purge whose start has frames left to count, as a close
/// of the start waits on writes of its month file that fail: the job goes on to its step 3 while
/// the start still counts, as before. Break: the wait for the start on the disk too.
#[test]
fn on_the_disk_a_purge_goes_on_while_the_start_counts() {
    let mut run = sealed_in(None);
    let _ticket = cut_with_frames(&mut run, false, Duration::from_secs(2 * 3_600));
    let month = format!("telemetry/{}", month_path(2026, 12));
    attach_again(&mut run);
    for _ in 0..200 {
        run.recorder.fail(
            crate::durable::Step::Write,
            &month,
            rustix::io::Errno::NOSPC,
        );
    }
    run.rollups_bytes = None;
    run.start(free());
    run.until_started();
    let three = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.in_step_three.every({
        let three = Arc::clone(&three);
        move || three.store(true, Ordering::Release)
    });
    open_gate(&run);
    let mut waited = false;
    for _ in 0..120 {
        waited |= run.flow().health().rollups_waits.is_some();
        if three.load(Ordering::Acquire) {
            break;
        }
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(waited, "the start counts");
    assert!(
        three.load(Ordering::Acquire),
        "step 3 ran while the start counts"
    );
    assert!(run.flow().health().rollups_waits.is_some());
}

/// A purge, then a second purge that goes to the next job after step 2 of the first, a
/// restart at `P + 2 (K + Kr) + R*` exactly, and a day that ends between. A stray `.new` of the
/// month files with client keys stands too. The first job pays its daily lists while the second
/// holds its room, and answers. The second job then ends, and no `.new` is left. Break: hold the
/// daily lists while any hold stands.
#[test]
fn a_queued_purge_lets_the_job_before_it_pay_its_daily_lists() {
    let mut run = sealed(GIB);
    let first = purge(&run, "admin").unwrap();
    step_until_job(&run, "after step 2", |job| job.boundary.is_some());
    let second = purge(&run, "other").unwrap();
    assert_ne!(second.job, first.job);
    let next = job_file(&run).unwrap().next.unwrap();
    assert!(next.requests.iter().all(|request| request.purge));
    assert!(run.stop());
    let exact = need(&run, 2);
    start_at(&mut run, exact);
    let stray = format!("{}.new", crate::rollup::month_path(2026, 11));
    plant(&run, &stray, b"client-c56-1 group-c56-1");
    run.step(Duration::from_secs(24 * 3_600));
    open_gate(&run);
    until_done(&run, first);
    until_done(&run, second);
    assert!(!run.telemetry().join(&stray).exists());
    assert!(stalled(&run).is_none());
    assert!(used(&run) <= exact);
}

/// Each file under the store of `run` whose bytes hold `needle`.
fn holding(run: &Run, needle: &[u8]) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut walk = vec![run.telemetry()];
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

/// In memory mode, a month file X of a later version holds the rollups off, and a stray
/// `X.new` holds keys. Step 5 deletes both, each retired first. At the answer of the purge, no
/// file of the store holds those keys. Break: step 5 lists the files of the log alone.
#[test]
fn a_stray_new_of_a_later_month_file_goes_in_step_five() {
    let mut run = sealed(GIB);
    assert!(run.stop());
    let later = crate::rollup::month_path(2026, 10);
    std::fs::write(
        run.telemetry().join(&later),
        super::fault_tests::later_frame(0, NOW),
    )
    .unwrap();
    start_at(&mut run, GIB);
    assert!(run.flow().health().rollups_stopped.is_some());
    let stray = format!("{later}.new");
    plant(&run, &stray, b"key-of-a-later-file.example");
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!run.telemetry().join(&later).exists());
    assert!(!run.telemetry().join(&stray).exists());
    assert_eq!(
        holding(&run, b"key-of-a-later-file"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// In memory mode with the rollups on, a stray `.new` with keys of a month that has no file. The
/// purge deletes it with the strays of the log, so no prune by room or start is needed for it. At
/// the answer of the purge, no file of the store holds those keys. Break: the list of the strays
/// holds the files of the log alone.
#[test]
fn a_stray_new_of_a_month_with_no_file_goes_with_the_strays() {
    let run = sealed(GIB);
    assert!(run.flow().health().rollups_stopped.is_none());
    let stray = format!("{}.new", crate::rollup::month_path(2026, 5));
    plant(&run, &stray, b"key-of-a-stray.example");
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    assert!(!run.telemetry().join(&stray).exists());
    assert_eq!(
        holding(&run, b"key-of-a-stray"),
        Vec::<std::path::PathBuf>::new()
    );
}

/// A purge at its limit, whose step 3.8 seals the hour of its boundary while a backup holds the
/// lock of the backups: a month file of about 24 MiB that no check protects comes after the
/// boundary, so that seal needs the prune by room. For 120 seconds the close waits for the
/// backup, with no failed try and no stall. Once the backup ends, the prune deletes that file, and
/// the job ends within the half. Break: a prune that a backup holds out refuses with no room.
#[test]
fn the_close_of_the_boundary_waits_for_a_backup_with_no_try() {
    let mut run = sealed(GIB);
    send(&run, 10, 10, run.clock.wall_ms());
    taken(&run);
    super::fault_tests::synced(&run);
    assert!(run.stop());
    let exact = need(&run, 1);
    let held = Arc::new(AtomicBool::new(false));
    start_in(
        &mut run,
        Some(exact),
        crate::flow::testing::switch(Arc::clone(&held)),
    );
    let (path, bytes) = (
        run.telemetry().join(month_path(2026, 3)),
        lists_month((2026, 3), 1_300),
    );
    run.flow().shared().redaction_hooks.after_boundary.set({
        let held = Arc::clone(&held);
        move || {
            std::fs::write(&path, &bytes).unwrap();
            held.store(true, Ordering::Release);
        }
    });
    let ticket = purge(&run, "admin").unwrap();
    run.until("the backup", |_| held.load(Ordering::Acquire));
    for _ in 0..120 {
        run.step(Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(close_tries(&run), 0);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(blocks_of(&run, (2026, 3)) > 0);
    assert!(!done(run.flow(), ticket));
    held.store(false, Ordering::Release);
    open_gate(&run);
    run.step_until("the end of the job", Duration::from_secs(600), |flow| {
        done(flow, ticket)
    });
    assert_eq!(blocks_of(&run, (2026, 3)), 0);
    assert_eq!(close_tries(&run), 0);
    assert!(used(&run) <= exact);
}

/// A purge whose step 3.3 finds three days of hours to close, as after a long stop. In memory
/// mode at the limit, each try closes up to the end of the day after the day where it began, then
/// goes back, so the marks of a try stay within the days that its room counts, and the job ends
/// within the half. On the disk the first try closes the whole backlog, as before. Breaks: no pin
/// of the closes in memory mode, and a pin on the disk too.
#[test]
fn a_backlog_at_the_admission_drains_by_tries_in_memory_and_at_once_on_the_disk() {
    for memory in [true, false] {
        let mut run = sealed_in(memory.then_some(GIB));
        send(&run, 10, 10, run.clock.wall_ms());
        taken(&run);
        super::fault_tests::synced(&run);
        assert!(run.stop());
        let half = match memory {
            true => Some(need(&run, 1)),
            false => None,
        };
        start_in(&mut run, half, free());
        let tries = Arc::new(AtomicUsize::new(0));
        run.flow().shared().redaction_hooks.in_step_three.every({
            let (clock, tries) = (Arc::clone(&run.clock), Arc::clone(&tries));
            move || {
                if tries.fetch_add(1, Ordering::AcqRel) == 0 {
                    clock.step(Duration::from_secs(3 * 86_400));
                }
            }
        });
        let ticket = purge(&run, "admin").unwrap();
        open_gate(&run);
        run.step_until("the end of the job", Duration::from_secs(600), |flow| {
            done(flow, ticket)
        });
        let tries = tries.load(Ordering::Acquire);
        match memory {
            true => assert!(tries >= 2, "memory: {tries} tries"),
            false => assert_eq!(tries, 1, "disk"),
        }
        assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
        if let Some(half) = half {
            assert!(used(&run) <= half);
        }
    }
}

/// A seal waits at the admission of a purge at its limit: three writes of its month file fail
/// with no space. The purge is admitted, and its step 3 goes back while that seal waits, with no
/// failed try. Once the writes go, the seal lands in December, and the job ends within the half.
/// Break: a flush of step 3 that a seal that waits holds counts a failed try.
#[test]
fn a_seal_that_waits_at_the_admission_lands_and_the_job_ends() {
    let mut run = sealed(GIB);
    assert!(run.stop());
    let exact = need(&run, 1);
    start_at(&mut run, exact);
    let wall = run.clock.wall_ms();
    let month = format!("telemetry/{}", month_path(2026, 12));
    for _ in 0..3 {
        run.recorder.fail(
            crate::durable::Step::Write,
            &month,
            rustix::io::Errno::NOSPC,
        );
    }
    send(&run, 10, 10, wall);
    taken(&run);
    step_shown(&run, Duration::from_secs(3_600));
    run.step_until("a seal that waits", Duration::from_secs(60), |flow| {
        flow.health().rollups_waits.is_some()
    });
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    for _ in 0..240 {
        if done(run.flow(), ticket) {
            break;
        }
        run.step(Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(done(run.flow(), ticket), "{:?}", job_file(&run));
    let tries = run
        .flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .clone();
    assert_eq!(tries, Vec::<String>::new());
    assert!(sealed_to(&run, (2026, 12)) > wall);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(used(&run) <= exact);
}

/// With the rollups off, the newest seal and the daily lists of a day with names are in December,
/// the clock is in March 2027, and February holds a frame of a later version, which holds the
/// rollups off. A purge is admitted at its limit. Before its rewrite of December, January comes
/// with about 57 MB of daily lists, as from a run before a step of the clock back. That rewrite
/// needs the prune by room: January goes, and December, the file of the newest seal, stays. The
/// health gives December as the oldest month kept, and after a restart the newest seal is still
/// in December. Break: the newest seal by the last name of the month files.
#[test]
fn a_purge_with_the_rollups_off_keeps_the_file_of_the_newest_seal() {
    let mut run = sealed(GIB);
    let telemetry = run.telemetry();
    let day = NOW - NOW.rem_euclid(crate::rollup::DAY_MS);
    run.step(Duration::from_secs(86_400));
    run.step_until(
        "the daily lists of December",
        Duration::from_secs(60),
        |_| super::months_tests::daily_days(&telemetry).contains(&day),
    );
    // The seal of the last hour comes after the daily lists. A stop before it leaves the hour to
    // the rollups that start again after step 5, and December then ends with a later seal.
    run.step_until("the seal of the last hour", Duration::from_secs(60), |_| {
        let now = run.clock.wall_ms();
        sealed_to(&run, (2026, 12)) >= now - now.rem_euclid(HOUR)
    });
    let newest = sealed_to(&run, (2026, 12));
    assert!(newest > NOW);
    assert!(run.stop());
    std::fs::write(
        telemetry.join(month_path(2027, 2)),
        super::fault_tests::later_frame(0, NOW),
    )
    .unwrap();
    run.clock.step(Duration::from_secs(100 * 86_400));
    let tree = tree_of(&run);
    let room = room_of(&tree);
    let per = room.hold(64, STATS_DAYS) + room.recovery(STATS_DAYS);
    let exact = admission_need(&room, &tree, run.clock.wall_ms(), Some((2026, 12)), 1, per);
    start_at(&mut run, exact);
    assert!(run.flow().health().rollups_stopped.is_some());
    // January comes after the admission, before the rewrite of December.
    let (path, bytes) = (
        telemetry.join(month_path(2027, 1)),
        lists_month((2027, 1), 3_000),
    );
    run.flow()
        .shared()
        .redaction_hooks
        .before_month
        .set(move || std::fs::write(&path, &bytes).unwrap());
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    // The rollups start again once step 5 deleted February, and their closes can make a small
    // January again: the 57 MB went.
    assert!(blocks_of(&run, (2027, 1)) < 1 << 20);
    assert_eq!(sealed_to(&run, (2026, 12)), newest);
    assert_eq!(run.flow().health().rollups_from, Some((2026, 12)));
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    again(&mut run, GIB);
    assert_eq!(sealed_to(&run, (2026, 12)), newest);
}

/// The octets of a month file of daily lists of `month` of about `octets`, by [`lists_month`].
fn lists_of(month: (i32, u8), octets: u64) -> Vec<u8> {
    let unit = lists_month(month, 1).len() as u64;
    let frames = u32::try_from((octets / unit).max(1)).unwrap();
    lists_month(month, frames)
}

/// A run in memory with the rollups on, stopped and started again at the exact admission of
/// one purge, with its December, the file of the newest seal and of the daily lists of names of
/// [`NOW`], and what that half leaves past the protected files: K, Kr and their reserve.
fn at_the_admission() -> (Run, u64, u64) {
    let mut run = sealed(GIB);
    let telemetry = run.telemetry();
    let day = NOW - NOW.rem_euclid(crate::rollup::DAY_MS);
    run.step(Duration::from_secs(86_400));
    run.step_until(
        "the daily lists of December",
        Duration::from_secs(60),
        |_| super::months_tests::daily_days(&telemetry).contains(&day),
    );
    // The seal of the last hour comes after the daily lists. After a stop before it, the next start
    // writes that seal, and the purge then has less room than the need that is read here.
    run.step_until("the seal of the last hour", Duration::from_secs(60), |_| {
        let now = run.clock.wall_ms();
        sealed_to(&run, (2026, 12)) >= now - now.rem_euclid(HOUR)
    });
    assert!(!super::months_tests::daily_name_keys(&telemetry).is_empty());
    assert!(run.stop());
    let exact = need(&run, 1);
    let left = exact - used(&run);
    start_at(&mut run, exact);
    assert_eq!(run.flow().health().rollups_stopped, None);
    (run, exact, left)
}

/// The rewrites of step 4 of a purge at its exact admission, with the rollups on, meet month
/// files of daily lists that come after December, as from a run before a step of the clock
/// back: they fill the half, and only the prune by room makes the room of each `.new`. A rewrite
/// needs the room of its file and of its `.new` at once.
///
/// First, January of one and a half times what the half leaves past the protected files, and
/// February of a quarter of it, both before the rewrite of December. The prune takes January,
/// the oldest by name, whole, and stops: December and February take their `.new`, and February
/// stays. No daily lists of any file hold a name after the job, so the rewrite of December, a
/// protected target, ran. Then an old target that goes for its own room: January of 35 hundredths
/// before the rewrite of December, which fits, and February of 42 hundredths before the rewrite
/// of January, which then does not fit. The prune takes January, its own target, as the oldest
/// file, and February takes its `.new`. In both, the job ends within the half with no failed
/// try, and the health gives December as the oldest month kept. Breaks: the prune takes the
/// newest file by name first, or every file that it can take in one step; the check of a rewrite
/// refuses with no prune; an old target is protected for its own prune; a target that its own
/// prune took counts as a failed rewrite; a prune that freed room says that the target went.
///
/// `first` and `second` are the sizes of January and of February, as shares of what the half leaves.
fn a_full_half_lets_the_rewrites_take_their_new(first: (u64, u64), second: (u64, u64)) {
    let (january, february) = ((2027, 1), (2027, 2));
    let (run, exact, left) = at_the_admission();
    let telemetry = run.telemetry();
    let calls = Arc::new(AtomicUsize::new(0));
    let (jan, feb) = (
        lists_of(january, left * first.0 / first.1),
        lists_of(february, left * second.0 / second.1),
    );
    let old_target = first.0 < first.1;
    run.flow().shared().redaction_hooks.before_month.every({
        let (calls, telemetry) = (Arc::clone(&calls), telemetry.clone());
        move || match calls.fetch_add(1, Ordering::AcqRel) {
            0 => {
                std::fs::write(telemetry.join(month_path(2027, 1)), &jan).unwrap();
                if !old_target {
                    std::fs::write(telemetry.join(month_path(2027, 2)), &feb).unwrap();
                }
            }
            1 if old_target => {
                std::fs::write(telemetry.join(month_path(2027, 2)), &feb).unwrap();
            }
            _ => {}
        }
    });
    let ticket = purge(&run, "admin").unwrap();
    open_gate(&run);
    until_done(&run, ticket);
    let keys = super::months_tests::daily_name_keys(&telemetry);
    assert!(
        keys.is_empty(),
        "old target {old_target}: {} names",
        keys.len()
    );
    let tree = tree_of(&run);
    assert_eq!(
        months(&tree).unwrap(),
        [(2026, 12), february],
        "old target {old_target}"
    );
    assert!(
        blocks_of(&run, february) < 1 << 20,
        "old target {old_target}"
    );
    assert_eq!(run.flow().health().rollups_from, Some((2026, 12)));
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    let tries = run
        .flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .clone();
    assert!(tries.is_empty(), "old target {old_target}: {tries:?}");
    assert!(used(&run) <= exact, "old target {old_target}");
    let read = crate::rollup::read_month(&tree, 2027, 2).unwrap().unwrap();
    assert!(!read.later && !read.unknown);
}

/// [`a_full_half_lets_the_rewrites_take_their_new`], the first case: January goes whole.
#[test]
fn a_full_half_lets_the_rewrites_of_a_purge_take_their_new_with_the_rollups_on() {
    a_full_half_lets_the_rewrites_take_their_new((15, 10), (25, 100));
}

/// [`a_full_half_lets_the_rewrites_take_their_new`], the second case: an old target goes for its own
/// room.
#[test]
fn an_old_target_goes_for_its_own_room_in_a_full_half_with_the_rollups_on() {
    a_full_half_lets_the_rewrites_take_their_new((35, 100), (42, 100));
}

/// Seals of names in December, the file of the newest seal, then a stop and a step of the wall
/// clock back by 30 days, to November, where a small month file of daily lists stands. A purge
/// at its exact admission seals the open hour in its step 3 into the file of the clock, November,
/// which then holds the newest seal. A cut comes before the first rewrite of step 4, with
/// January, of one and a half times what the half leaves past the protected files, planted after
/// December. After the start, step 4 goes on: the rewrite of November needs the prune by room,
/// which takes December and January, the old files, and never November. The rewrite of November
/// runs: no daily lists hold a name after the job. The seal of the purge is still in November
/// after the job, and after one more start, with the ten questions of its hour counted once, and
/// the files stay within the half. Breaks: the start takes the file of the newest seal by the last
/// name of the month files; a prune that freed room says that the target went.
#[test]
fn a_step_back_by_a_month_and_a_full_half_keep_the_seal_of_the_purge_after_a_start() {
    let november = (2026, 11);
    let mut run = sealed(GIB);
    // The seal of the hour of NOW is in December, so the seal of step 3 is of the next hour.
    run.step_until(
        "the seal of the hour of NOW",
        Duration::from_secs(60),
        |_| sealed_to(&run, (2026, 12)) >= NOW + HOUR,
    );
    assert!(run.stop());
    let telemetry = run.telemetry();
    std::fs::write(
        telemetry.join(month_path(2026, 11)),
        lists_month(november, 4),
    )
    .unwrap();
    run.clock.step_wall(-30 * crate::rollup::DAY_MS);
    let exact = need(&run, 1);
    let left = exact - used(&run);
    start_at(&mut run, exact);
    assert_eq!(sealed_to(&run, november), i64::MIN);
    // Rows of the open hour, which the seal of step 3 covers.
    send(&run, 100, 10, NOW + HOUR + 5 * 60_000);
    taken(&run);
    super::fault_tests::synced(&run);
    let jan = lists_of((2027, 1), left * 3 / 2);
    run.flow().shared().redaction_hooks.before_month.set({
        let telemetry = telemetry.clone();
        move || {
            std::fs::write(telemetry.join(month_path(2027, 1)), &jan).unwrap();
            panic!("a cut before the first rewrite of step 4");
        }
    });
    let ticket = purge(&run, "admin").unwrap();
    run.until("the cut", |flow| flow.health().writes_stopped.is_some());
    assert!(run.stop());
    let sealed = sealed_to(&run, november);
    assert!(sealed > NOW, "the seal of the purge: {sealed}");
    assert_eq!(
        months(&tree_of(&run)).unwrap(),
        [november, (2026, 12), (2027, 1)]
    );
    let counted = |run: &Run| {
        crate::rollup::bench::in_the_seals(run.root.path())
            .get(&(NOW + HOUR))
            .map_or(0, |counters| counters.queries)
    };
    assert_eq!(counted(&run), 10);
    start_at(&mut run, exact);
    open_gate(&run);
    until_done(&run, ticket);
    assert_eq!(months(&tree_of(&run)).unwrap(), [november]);
    let keys = super::months_tests::daily_name_keys(&telemetry);
    assert!(keys.is_empty(), "{} names", keys.len());
    assert_eq!(sealed_to(&run, november), sealed);
    assert_eq!(counted(&run), 10);
    assert!(stalled(&run).is_none(), "{:?}", stalled(&run));
    assert!(used(&run) <= exact);
    again(&mut run, exact);
    assert_eq!(sealed_to(&run, november), sealed);
    assert_eq!(counted(&run), 10);
}
