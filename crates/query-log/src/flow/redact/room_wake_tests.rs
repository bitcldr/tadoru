//! How a wait for room of step 4 ends: a close moves the floor of the seals, the prune after the
//! sync of that flush frees room and wakes the job in the same turn, a target that retention took
//! counts as gone with no check of its bytes, a restart goes on with the segment in work and
//! waits again, and a split whose first part stands joins its parts with no `.new`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::fault_tests::{job_file, step_until_job};
use super::rewrite_tests::{cleared, flushes, named_rows, news, stalled, tick_until};
use super::split_tests::{
    on_disk, pages_after, reserved, settled, single_rows, started, until_no_job,
};
use crate::Column;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free};
use crate::frame::MAX_ENTRIES;
use crate::retention::{Account, Policy};

/// A day, in milliseconds.
const DAY: i64 = 24 * HOUR;

/// The account of `run`.
fn account(run: &Run) -> Arc<Account> {
    Arc::clone(run.account.as_ref().unwrap())
}

/// Step the clock of `run` by a minute, and wait until its writer ended each turn of it.
fn one_minute(run: &Run) {
    crate::testing::step_store(&run.clock, Duration::from_secs(60));
}

/// Step the clock of `run` by a second, and wait until its writer ended each turn of it.
fn one_second(run: &Run) {
    crate::testing::step_store(&run.clock, Duration::from_secs(1));
}

/// Whether the health of `run` says that segment `number` waits for room.
fn waits(run: &Run, number: u64) -> bool {
    run.flow().health().redaction_waits.is_some_and(|why| {
        why.contains(&format!("segment {number} of the query log waits for room"))
    })
}

/// The numbers of the segments in the catalog of `run` whose newest row is before `at`.
fn older_than(run: &Run, at: i64) -> Vec<u64> {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    entries
        .iter()
        .filter(|entry| entry.max_at < at)
        .map(|entry| entry.number)
        .collect()
}

/// The least number of a segment in the catalog of `run` whose newest row is at or after `at`.
fn first_at(run: &Run, at: i64) -> u64 {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    entries
        .iter()
        .filter(|entry| entry.max_at >= at)
        .map(|entry| entry.number)
        .min()
        .unwrap()
}

/// The charge of the segments `numbers` of `run` in its account.
fn charge(run: &Run, numbers: &[u64]) -> u64 {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    let account = account(run);
    entries
        .iter()
        .filter(|entry| numbers.contains(&entry.number))
        .map(|entry| account.charge_of(&entry.place.path()).unwrap())
        .sum()
}

/// Send `flushes` flushes of 16 rows at `at` to `run`, each row with a path of 4,000 random letters,
/// so that each flush seals about one segment of 64 KiB. Each flush is synced before the next.
fn path_flushes(run: &Run, flushes: u64, at: i64) {
    let feed = run.flow().feed();
    for flush in 0..flushes {
        for n in 0..16 {
            let path: String = (0..4_000)
                .map(|_| char::from(b'a' + rand::random::<u8>() % 26))
                .collect();
            let mut facts = crate::testing::facts(at, 1, 0, crate::Source::Forwarded);
            facts.name = Some(crate::testing::name(&format!("p{flush}-{n}.example.")));
            facts.path = Some(path);
            feed.record_stamped(crate::QueryRow::new(facts, crate::Privacy::STORE_ALL));
        }
        crate::flow::testing::taken(run);
        super::fault_tests::synced(run);
    }
}

/// The bytes of the file of the segment `number` of `run`.
fn segment_len(run: &Run, number: u64) -> u64 {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    let entry = entries.iter().find(|entry| entry.number == number).unwrap();
    std::fs::metadata(run.telemetry().join(entry.place.path()))
        .unwrap()
        .len()
}

/// Whether the catalog of the reads of `run` holds the segment `number`.
fn in_catalog(run: &Run, number: u64) -> bool {
    let (entries, _, _) = run.flow().flow_reads().catalog().entries();
    entries.iter().any(|entry| entry.number == number)
}

/// The number of the cursor of the job of `run`, where it has one.
fn cursor(run: &Run) -> Option<u64> {
    job_file(run)
        .and_then(|job| job.cursor)
        .map(|cursor| cursor.number)
}

/// Once the job of `run` wrote its boundary, the bound of the log is what it holds then, so no
/// `.new` fits, and its target is `below` under that.
fn shut_at_boundary(run: &Run, below: u64) {
    let account = account(run);
    run.flow()
        .shared()
        .redaction_hooks
        .after_boundary
        .set(move || {
            let used = account.usage().bytes;
            account.set_policy(Policy {
                limit: used,
                target: used.saturating_sub(below),
                ..account.policy()
            });
        });
}

/// Rows of the hour of [`NOW`] in the first segments, then of the next hour in the later ones.
/// The job waits for room at segment 1, and the prune by size is due, but the floor of the seals
/// covers no segment of those hours. The clock goes on a minute at a time. The seal two closes
/// later covers the first hour, and the prune after the sync of that flush takes its segments,
/// segment 1 among them. Then the job goes on: segment 1 counts as gone, and within a few seconds a
/// later segment, which stays, is written again, where the next look of the wait would come up to
/// a minute later. Then step 4 ends. Breaks: no wake after the prune, or the wake only after a
/// prune for a slot of the count.
#[test]
fn the_wait_ends_by_a_close_in_step_4() {
    let mut run = Run::new();
    run.size_bound = 64 << 10;
    run.start(free());
    run.until_started();
    path_flushes(&run, 3, NOW);
    run.step(Duration::from_secs(3_600));
    path_flushes(&run, 6, run.clock.wall_ms());
    let old = older_than(&run, NOW + HOUR);
    let next = first_at(&run, NOW + HOUR);
    assert_eq!(old.first(), Some(&1), "{old:?}");
    // The prune takes the segments of the first hour and more, until the room that it frees holds a
    // `.new` of a segment by the charge of its blocks.
    let len = segment_len(&run, next);
    let below = charge(&run, &old) + account(&run).write_charge(0, 0, len) + charge(&run, &[next]);
    shut_at_boundary(&run, below);
    run.flow()
        .redact(Column::Name, false, "admin", run.clock.wall_ms(), PATIENCE)
        .unwrap();
    tick_until(&run, "the wait for room", || waits(&run, 1));
    let mut seconds = 0;
    while in_catalog(&run, 1) {
        assert!(
            seconds < 3 * 3_600,
            "no prune took segment 1: {:?}",
            run.flow().health()
        );
        assert!(waits(&run, 1), "{:?}", run.flow().health());
        one_second(&run);
        seconds += 1;
    }
    assert!(
        seconds > 1_800,
        "the prune took segment 1 after {seconds} s"
    );
    // The turns of the job after the prune come within a few seconds, where the next look of the
    // wait would come up to a minute later.
    let written =
        |run: &Run| cursor(run).is_some_and(|number| number > 1 && in_catalog(run, number));
    for _ in 0..5 {
        if written(&run) {
            break;
        }
        one_second(&run);
    }
    let at = cursor(&run);
    assert!(
        written(&run),
        "no segment that stays was written in the seconds after the prune: {at:?} {:?} {:?} {:?}",
        job_file(&run),
        run.flow().health(),
        account(&run).usage()
    );
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.cursor.is_some(), "{job:?}");
    assert_eq!(stalled(&run), None);
    assert_eq!(run.flow().health().redaction_waits, None);
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
}

/// Segment 1 holds the rows of the hour of [`NOW`], and the later segments rows two hours later.
/// A day after, the job waits for room at segment 1 with no room for its saved need. The prune
/// by age takes segment 1 and the others of its hour, and the log still has no room for that
/// need. The job goes on all the same: segment 1 counts as gone, and the job waits at the first
/// segment that stays. Break: a look checks the saved need of a segment that retention took.
#[test]
fn a_target_that_retention_took_counts_as_gone() {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.retention_days = 1;
    run.start(free());
    run.until_started();
    flushes(&run, 2, NOW);
    run.step(Duration::from_secs(2 * 3_600));
    flushes(&run, 4, run.clock.wall_ms());
    let old = older_than(&run, NOW + HOUR);
    assert_eq!(old.first(), Some(&1), "{old:?}");
    let old_charge = charge(&run, &old);
    // The wall clock to 09:30 of the next day, where the rows of segment 1 are not a day old.
    run.clock
        .step_wall(NOW + DAY - HOUR / 2 - run.clock.wall_ms());
    for _ in 0..3 {
        one_minute(&run);
    }
    assert!(in_catalog(&run, 1));
    shut_at_boundary(&run, 0);
    run.flow()
        .redact(Column::Name, false, "admin", run.clock.wall_ms(), PATIENCE)
        .unwrap();
    tick_until(&run, "the wait for room", || waits(&run, 1));
    let need = charge(&run, &[1]);
    let account = account(&run);
    let used = account.usage().bytes;
    account.set_policy(Policy {
        limit: used - old_charge - 1,
        target: used - old_charge - 1,
        ..account.policy()
    });
    // 10:30 of the next day: the rows of the first hour are past their day.
    run.clock
        .step_wall(NOW + DAY + HOUR / 2 - run.clock.wall_ms());
    let waits_past = |run: &Run| {
        job_file(run)
            .and_then(|job| job.in_work)
            .is_some_and(|work| !old.contains(&work.number) && waits(run, work.number))
    };
    let mut minutes = 0;
    while !waits_past(&run) {
        assert!(
            minutes < 10,
            "the job did not go on: {:?} {:?}",
            job_file(&run),
            run.flow().health()
        );
        one_minute(&run);
        minutes += 1;
    }
    for number in &old {
        assert!(!in_catalog(&run, *number), "segment {number} stays");
    }
    assert!(
        account.fits(need).is_err(),
        "the log has room for the saved need"
    );
    assert_eq!(stalled(&run), None);
}

/// The job waits for room at segment 1, which the job file names as its file in work, with no
/// `.new`. The run stops, and starts again with the bound of its log at what it holds and room for
/// the head of the start alone. The job goes on with segment 1 and waits again, with the reads at
/// `Clearing` and no `.new`. Once the log has room, step 4 ends, and no row up to the line keeps a
/// name. Break: a lack of room at the check is a try, so the job stalls rather than waits.
#[test]
fn a_restart_in_the_wait_goes_on_and_waits_again() {
    let mut run = Run::new();
    run.size_bound = 16 << 10;
    run.start(free());
    run.until_started();
    flushes(&run, 12, NOW);
    let roomy = account(&run).policy();
    shut_at_boundary(&run, 0);
    run.flow()
        .redact(Column::Name, false, "admin", run.clock.wall_ms(), PATIENCE)
        .unwrap();
    tick_until(&run, "the wait for room", || waits(&run, 1));
    let job = job_file(&run).unwrap();
    assert_eq!(job.in_work.map(|work| work.number), Some(1), "{job:?}");
    assert_eq!(news(&run), Vec::<String>::new());
    restart_with_no_room(&mut run, false);
    tick_until(&run, "the wait for room after the start", || waits(&run, 1));
    assert!(super::ninth_tests::clearing(&run), "the reads do not wait");
    assert_eq!(news(&run), Vec::<String>::new());
    assert_eq!(
        job_file(&run).unwrap().in_work.map(|work| work.number),
        Some(1)
    );
    account(&run).set_policy(roomy);
    let job = step_until_job(&run, "the end of step 4", cleared);
    let boundary = job.boundary.unwrap();
    assert_eq!(named_rows(&run, boundary.segment, boundary.line), 0);
    assert_eq!(news(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
}

/// A split of segment 2 whose first part is renamed, and whose cursor write then fails. The run
/// stops before the next try, and starts again with no room for a `.new` of the first part. The
/// retry reads the first part, whose clear changes no byte: it writes no `.new`, joins the staged
/// parts, and moves the cursor. The job ends with no wait for room, and each row on the disk reads
/// in the pages, the rows of the later parts among them. Break: the retry leaves out the join of
/// the parts.
#[test]
fn a_retry_of_a_split_after_its_first_part_joins_its_parts() {
    let mut run = started(&single_rows(2 * MAX_ENTRIES + 10));
    let (_, job) = reserved(&run, Column::Name, false);
    let segment = job.split[0].segment;
    let renamed = Arc::new(AtomicBool::new(false));
    run.flow().shared().redaction_hooks.after_first.set({
        let (recorder, renamed) = (Arc::clone(&run.recorder), Arc::clone(&renamed));
        move || {
            recorder.fail(
                crate::durable::Step::Write,
                &format!("telemetry/{}.new", super::JOB_FILE),
                rustix::io::Errno::IO,
            );
            renamed.store(true, Ordering::Release);
        }
    });
    let cursor_try = format!("the write of the cursor of segment {segment}");
    let tried = |run: &Run| super::rewrite_tests::tries_of(run, &cursor_try) > 0;
    // A second at a time, so the run stops before the try a second after the failed write.
    'hours: for hour in 0..8u64 {
        let now = run.clock.wall_ms();
        crate::flow::testing::send(&run, 5_000 + hour, 1, now);
        crate::flow::testing::taken(&run);
        for _ in 0..3_600 {
            one_second(&run);
            if renamed.load(Ordering::Acquire) {
                break 'hours;
            }
        }
    }
    settled(&run);
    assert!(
        renamed.load(Ordering::Acquire) && tried(&run),
        "no failed cursor write"
    );
    let job = job_file(&run).unwrap();
    assert!(
        job.split.iter().any(|split| split.segment == segment),
        "{job:?}"
    );
    let roomy = restart_with_no_room(&mut run, true);
    step_until_job(&run, "the cursor past the split", |job| {
        !job.split.iter().any(|split| split.segment == segment)
    });
    let waited = run
        .flow()
        .shared()
        .redaction_hooks
        .room_warnings
        .lock()
        .unwrap()
        .clone();
    assert!(
        !waited.contains(&segment),
        "the retry waited for room: {waited:?}"
    );
    assert_eq!(news(&run), Vec::<String>::new());
    // The rest of the job has room.
    account(&run).set_policy(roomy);
    until_no_job(&run);
    assert_eq!(stalled(&run), None);
    let disk = on_disk(&run);
    assert_eq!(pages_after(&run, 1_000), disk);
}

/// `run` stops and starts again. A gate holds each take of the hold after the start until the
/// bound of the log is what it holds, so no `.new` of a segment fits. Where `finish`, the job may
/// go past its step 5. The policy of before.
fn restart_with_no_room(run: &mut Run, finish: bool) -> Policy {
    let gate = Arc::new(super::rewrite_tests::Gate::default());
    assert!(run.stop());
    super::fault_tests::attach_again(run);
    run.start({
        let gate = Arc::clone(&gate);
        Arc::new(move || {
            gate.pass();
            Ok(Some(Box::new(()) as crate::keep_out::Hold))
        })
    });
    gate.know(run.flow().shared());
    run.until_started();
    if finish {
        super::split_tests::open_gate(run);
    }
    let account = account(run);
    let (used, roomy) = (account.usage().bytes, account.policy());
    account.set_policy(Policy {
        limit: used,
        target: used,
        ..roomy
    });
    gate.open();
    roomy
}
