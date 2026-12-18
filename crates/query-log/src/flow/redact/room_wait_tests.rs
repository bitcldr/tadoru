//! Step 4 of a redaction waits for room for the `.new` of a segment, and counts no try: by the
//! account at the check, with no hold and no read at each look, and by a whole try a minute after
//! a refusal at a write. A partial `.new` goes before the wait. A measure that failed, or an error
//! of the disk that is no lack of space, is a try, and stalls the job at 60.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rustix::io::Errno;

use super::fault_tests::{failures, step_until_job};
use super::rewrite_tests::{NEW_1, cleared, first_new, news, stalled, tick_until, with_segments};
use crate::Column;
use crate::durable::Step;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, free};
use crate::retention::{Account, Policy};

/// The tries of an operation at which the job stalls.
const TRIES: usize = 60;

/// The words of the health of a wait for room of segment 1.
const WAITS_1: &str = "segment 1 of the query log waits for room";

/// The account of `run`.
fn account(run: &Run) -> Arc<Account> {
    Arc::clone(run.account.as_ref().unwrap())
}

/// Once the job of `run` wrote its boundary, past the roll of its seal, the bound of the log is
/// what it holds then: no `.new` fits.
fn shut_at_boundary(run: &Run) {
    let account = account(run);
    run.flow()
        .shared()
        .redaction_hooks
        .after_boundary
        .set(move || {
            let used = account.usage().bytes;
            account.set_policy(Policy {
                limit: used,
                target: used,
                ..account.policy()
            });
        });
}

/// Whether the health of `run` says that segment 1 waits for room.
fn waits_1(run: &Run) -> bool {
    run.flow()
        .health()
        .redaction_waits
        .is_some_and(|why| why.contains(WAITS_1))
}

/// The failed tries of `run` that name segment 1, a wait for room left out.
fn tries_of_1(run: &Run) -> Vec<String> {
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .iter()
        .filter(|of| of.ends_with("of segment 1") && !of.starts_with("the wait for room"))
        .cloned()
        .collect()
}

/// The waits for room of segment `number` that the job of `run` entered so far, each after a
/// whole try: a look that finds no room enters none.
fn waits_of(run: &Run, number: u64) -> usize {
    let wait = format!("the wait for room of segment {number}");
    run.flow()
        .shared()
        .redaction_hooks
        .tries
        .lock()
        .unwrap()
        .iter()
        .filter(|of| **of == wait)
        .count()
}

/// The segment reads that step 4 began in `run`.
fn reads(run: &Run) -> usize {
    run.flow()
        .shared()
        .redaction_hooks
        .segment_reads
        .load(Ordering::Acquire)
}

/// Step the clock of `run` by a minute, and wait until its writer ended each turn of it.
fn one_minute(run: &Run) {
    crate::testing::step_store(&run.clock, Duration::from_secs(60));
}

/// The account leaves no room for the `.new` of segment 1 at the check: the job waits, with its
/// reason in the health. Over 20 minutes of looks, within the hour of the rows so that no close
/// moves the floor, no try counts, no stall comes, and no look reads the segment again. Then the
/// account has room, and two writes of the `.new` fail for lack of space. Each is a wait with no
/// saved need: the partial `.new` goes, no try counts, and the next look a minute later is a
/// whole try. Then the job writes the segments and ends step 4. Breaks: a lack of room at the
/// check is a try, a refusal at a write counts a try, and the partial `.new`
/// stays.
#[test]
fn a_segment_with_no_room_waits_and_counts_no_try() {
    let run = with_segments(free());
    let roomy = account(&run).policy();
    shut_at_boundary(&run);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait for room", || waits_1(&run));
    let read = reads(&run);
    for _ in 0..20 {
        one_minute(&run);
        assert!(waits_1(&run), "{:?}", run.flow().health());
    }
    assert!(run.clock.wall_ms() < NOW + HOUR, "no close came");
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
    assert_eq!(reads(&run), read, "a look read the segment");
    let new = first_new(&run);
    for _ in 0..2 {
        run.recorder.fail(Step::Write, &new, Errno::NOSPC);
    }
    let before = waits_of(&run, 1);
    account(&run).set_policy(roomy);
    for fired in 1..=2 {
        tick_until(&run, "a wait after a write of the .new that fails", || {
            failures(&run, Step::Write, &new) == fired && waits_of(&run, 1) == before + fired
        });
        assert!(waits_1(&run), "{:?}", run.flow().health());
        assert_eq!(news(&run), Vec::<String>::new(), "a partial .new stays");
        assert_eq!(tries_of_1(&run), Vec::<String>::new());
    }
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.cursor.is_some(), "{job:?}");
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
    assert_eq!(run.flow().health().redaction_waits, None);
}

/// A file of the log whose measure failed before the check of segment 1: the account refuses
/// every growth as unmeasured, no prune ends that, and each check is a try of the write of the
/// `.new`. The job stalls at 60 tries with the reason of the measure. Break: the check waits on
/// a measure that failed.
#[test]
fn an_unmeasured_file_at_the_check_is_a_try() {
    let run = with_segments(free());
    let account = account(&run);
    let (_, (second, _, _)) = super::rewrite_tests::sealed(&run)
        .into_iter()
        .nth(1)
        .unwrap();
    run.flow()
        .shared()
        .redaction_hooks
        .after_boundary
        .set(move || {
            let generation = account.generation(&second).unwrap();
            account.settle(
                generation,
                Err(std::io::Error::other("a measure that fails")),
            );
        });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    run.step_until("the stall", Duration::from_secs(300), |_| {
        stalled(&run).is_some()
    });
    let why = stalled(&run).unwrap();
    assert!(why.contains(NEW_1) && why.contains("60 tries"), "{why}");
    assert!(why.contains("measure"), "{why}");
    assert_eq!(super::rewrite_tests::tries_of(&run, NEW_1), TRIES);
}

/// A full quota at the write of the `.new`, then a full disk at its sync, then a full quota at its
/// sync: each is a wait for room, the `.new` goes, and no try counts. Then the job ends step 4. An I/O error at the sync stays a
/// try (`a_failed_sync_of_a_new_counts_one_try`). Break: a refusal at the sync of the `.new` is a
/// try of the rename.
#[test]
fn a_full_disk_at_the_write_or_the_sync_of_the_new_waits() {
    let run = with_segments(free());
    let new = first_new(&run);
    run.recorder.fail(Step::Write, &new, Errno::DQUOT);
    run.recorder.fail(Step::Sync, &new, Errno::NOSPC);
    run.recorder.fail(Step::Sync, &new, Errno::DQUOT);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait after the full quota", || {
        failures(&run, Step::Write, &new) == 1 && waits_of(&run, 1) == 1
    });
    assert!(waits_1(&run), "{:?}", run.flow().health());
    assert_eq!(news(&run), Vec::<String>::new());
    tick_until(&run, "the wait after the full disk", || {
        failures(&run, Step::Sync, &new) == 1 && waits_of(&run, 1) == 2
    });
    assert!(waits_1(&run), "{:?}", run.flow().health());
    assert_eq!(news(&run), Vec::<String>::new());
    tick_until(&run, "the wait after the full quota at the sync", || {
        failures(&run, Step::Sync, &new) == 2 && waits_of(&run, 1) == 3
    });
    assert!(waits_1(&run), "{:?}", run.flow().health());
    assert_eq!(news(&run), Vec::<String>::new());
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.cursor.is_some(), "{job:?}");
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
}

/// Two waits of segment 1, at the check and at a write, then one of segment 2: the log warns
/// once for each segment, and the health names the segment that waits. Break: warn at each wait
///.
#[test]
fn a_wait_for_room_warns_once_for_each_segment() {
    let run = with_segments(free());
    let roomy = account(&run).policy();
    shut_at_boundary(&run);
    let new_1 = first_new(&run);
    let (_, (second, _, _)) = super::rewrite_tests::sealed(&run)
        .into_iter()
        .nth(1)
        .unwrap();
    let new_2 = format!("telemetry/{second}.new");
    run.recorder.fail(Step::Write, &new_1, Errno::NOSPC);
    run.recorder.fail(Step::Write, &new_2, Errno::NOSPC);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait at the check", || {
        waits_1(&run) && waits_of(&run, 1) >= 1
    });
    let before = waits_of(&run, 1);
    account(&run).set_policy(roomy);
    tick_until(&run, "the wait at the write of segment 1", || {
        failures(&run, Step::Write, &new_1) == 1 && waits_of(&run, 1) == before + 1
    });
    assert!(waits_1(&run));
    tick_until(&run, "the wait of segment 2", || {
        failures(&run, Step::Write, &new_2) == 1 && waits_of(&run, 2) == 1
    });
    let waits = run.flow().health().redaction_waits.unwrap_or_default();
    assert!(
        waits.contains("segment 2 of the query log waits for room"),
        "{waits}"
    );
    step_until_job(&run, "the end of step 4", cleared);
    let warned = run
        .flow()
        .shared()
        .redaction_hooks
        .room_warnings
        .lock()
        .unwrap()
        .clone();
    assert_eq!(warned, [1, 2]);
}

/// Once the check of room of segment 1 passed, the account refuses the first write of its `.new`.
/// That is a wait with no saved need: no try counts, and no `.new` stays. The next look a minute
/// later is a whole try, which reads the segment again while the log still has no room. Once the
/// log has room, the job ends step 4. Break: a refusal of the account at a write is a try
///.
#[test]
fn a_refusal_of_the_account_at_the_write_waits() {
    let run = with_segments(free());
    let account = account(&run);
    let roomy = account.policy();
    run.flow().shared().redaction_hooks.before_new.set({
        let account = Arc::clone(&account);
        move || {
            let used = account.usage().bytes;
            account.set_policy(Policy {
                limit: used,
                target: used,
                ..account.policy()
            });
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait after the refusal", || {
        waits_of(&run, 1) == 1
    });
    let waits = run.flow().health().redaction_waits.unwrap_or_default();
    assert!(
        waits.contains(WAITS_1) && waits.contains("passes the bound"),
        "{waits}"
    );
    assert_eq!(news(&run), Vec::<String>::new());
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    let read = reads(&run);
    tick_until(&run, "a whole try after the refusal", || reads(&run) > read);
    assert!(waits_1(&run), "{:?}", run.flow().health());
    account.set_policy(roomy);
    step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
}

/// Once the check of room of segment 1 passed with room for the first charge of its `.new` alone,
/// the first write of the `.new` is short. The charge of the rest of the write passes the bound.
/// That refusal keeps the kind of a full disk, so it is a wait, with no try and no `.new`. Then the
/// log has room, and the job ends step 4. Break: the refusal of a short write is an error of
/// another kind.
#[test]
fn a_short_write_that_the_account_refuses_waits() {
    let run = with_segments(free());
    let account = account(&run);
    let roomy = account.policy();
    let new = first_new(&run);
    run.flow().shared().redaction_hooks.before_new.set({
        let (account, recorder, shared) = (
            Arc::clone(&account),
            Arc::clone(&run.recorder),
            Arc::clone(run.flow().shared()),
        );
        let new = new.clone();
        move || {
            let need = shared.redaction_hooks.last_need.load(Ordering::Acquire);
            let used = account.usage().bytes;
            account.set_policy(Policy {
                limit: used + need,
                target: used + need,
                ..account.policy()
            });
            recorder.short(&new, 512);
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait after the short write", || {
        waits_of(&run, 1) == 1
    });
    let waits = run.flow().health().redaction_waits.unwrap_or_default();
    assert!(
        waits.contains(WAITS_1) && waits.contains("passes the bound"),
        "{waits}"
    );
    assert_eq!(news(&run), Vec::<String>::new());
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    account.set_policy(roomy);
    step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(tries_of_1(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
}

/// A full disk at the write of the `.new` of segment 1, and the delete of the partial `.new` then
/// fails. The failure of the delete is the failure of the try, not a wait: the health names no
/// wait, and the try counts. Before the next try, segment 1 goes by another hand, so no turn of
/// segment 1 deletes its `.new` again. The next turn deletes it under the hold all the same, from
/// the list that the job keeps, and the job ends step 4 with no `.new`. Breaks: a delete that
/// fails still enters the wait, and the job keeps no list of the `.new` to delete.
#[test]
fn a_delete_that_fails_after_a_full_disk_is_a_try() {
    let run = with_segments(free());
    let new = first_new(&run);
    run.recorder.fail(Step::Write, &new, Errno::NOSPC);
    run.recorder.fail(Step::Unlink, &new, Errno::IO);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    let delete = "the delete of the .new of segment 1";
    tick_until(&run, "the failed delete", || {
        super::rewrite_tests::tries_of(&run, delete) == 1
    });
    assert_eq!(waits_of(&run, 1), 0);
    assert!(!waits_1(&run), "{:?}", run.flow().health());
    assert_eq!(news(&run).len(), 1, "the .new is not there");
    // The try after it comes a second later: segment 1 goes before.
    let segment = new
        .strip_suffix(".new")
        .unwrap()
        .strip_prefix("telemetry/")
        .unwrap();
    std::fs::remove_file(run.telemetry().join(segment)).unwrap();
    let job = step_until_job(&run, "the end of step 4", cleared);
    assert!(job.cursor.is_some(), "{job:?}");
    assert_eq!(news(&run), Vec::<String>::new());
    assert_eq!(stalled(&run), None);
}

/// The sync of the `.new` of segment 1 finds a full disk, and the sync of its folder then fails in
/// the delete of that `.new`. The root stops, so the delete is a lasting failure: the job stalls at
/// once, at the delete, with no wait. Break: a delete that fails still enters the wait.
#[test]
fn a_folder_sync_that_fails_in_the_delete_of_a_new_stalls_the_job() {
    let run = with_segments(free());
    let new = first_new(&run);
    let folder = new.rsplit_once('/').unwrap().0.to_owned();
    run.flow().shared().redaction_hooks.before_check.set({
        let (recorder, new) = (Arc::clone(&run.recorder), new.clone());
        move || {
            recorder.fail(Step::Sync, &new, Errno::NOSPC);
            recorder.fail(Step::Sync, &folder, Errno::IO);
        }
    });
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the stall", || stalled(&run).is_some());
    let why = stalled(&run).unwrap();
    assert!(why.contains("the delete of the .new of segment 1"), "{why}");
    assert_eq!(waits_of(&run, 1), 0);
    assert_eq!(run.flow().health().redaction_waits, None);
}

/// A full disk at the write of the `.new` of segment 1 is a wait. The whole try after it fails at
/// the take of the hold, before any check of room: that try counts, and the health no longer says
/// that the segment waits for room. Then the takes work, and the job ends step 4. Break: a failed
/// try keeps the wait.
#[test]
fn a_try_that_fails_after_a_wait_ends_the_wait() {
    let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
    let run = with_segments(super::tries_tests::moded(Arc::clone(&mode)));
    let new = first_new(&run);
    run.recorder.fail(Step::Write, &new, Errno::NOSPC);
    run.flow()
        .redact(Column::Name, false, "admin", NOW, PATIENCE)
        .unwrap();
    tick_until(&run, "the wait", || waits_of(&run, 1) == 1);
    mode.store(2, Ordering::Release);
    let hold = "the hold of segment 1";
    tick_until(&run, "the failed take", || {
        super::rewrite_tests::tries_of(&run, hold) >= 1
    });
    assert_eq!(run.flow().health().redaction_waits, None);
    mode.store(0, Ordering::Release);
    step_until_job(&run, "the end of step 4", cleared);
    assert_eq!(stalled(&run), None);
}

/// A split of segment 2 needs two slots of the count for its parts, the count leaves one, and a
/// row comes each minute. The job waits for the two slots, and the health names them. The prune
/// after each sync frees the slots that the split needs, and the job takes them in its next turn,
/// before the open of a segment takes one. No part comes before both slots are free, and the job
/// ends. Breaks: the prune after a sync frees no slot for a split that waits, and the check counts
/// one slot for the parts.
#[test]
fn a_split_that_needs_two_slots_gets_them_under_appends() {
    let run = super::split_tests::started(&super::split_tests::single_rows(
        2 * crate::frame::MAX_ENTRIES + 10,
    ));
    let (ticket, job) = super::split_tests::reserved(&run, Column::Name, false);
    assert_eq!(job.split[0].count, 2, "{:?}", job.split);
    let account = account(&run);
    account.set_policy(Policy {
        max_segments: account.usage().segments + 1,
        ..account.policy()
    });
    // At the write of the parts, both slots are free: no part comes before the prune freed them.
    let early = Arc::new(std::sync::atomic::AtomicBool::new(false));
    run.flow().shared().redaction_hooks.before_parts.every({
        let (account, early) = (Arc::clone(&account), Arc::clone(&early));
        move || {
            let (usage, policy) = (account.usage(), account.policy());
            if usage.segments + 2 > policy.max_segments {
                early.store(true, Ordering::Release);
            }
        }
    });
    let done = |run: &Run| {
        matches!(
            run.flow().wait_redaction(ticket, Duration::ZERO),
            super::Outcome::Done(_)
        )
    };
    let mut minutes = 0;
    while !done(&run) {
        assert!(
            minutes < 8 * 60,
            "the job did not end: {:?} {:?}",
            super::fault_tests::job_file(&run),
            run.flow().health()
        );
        crate::flow::testing::send(&run, 20_000 + minutes, 1, run.clock.wall_ms());
        crate::flow::testing::taken(&run);
        one_minute(&run);
        minutes += 1;
    }
    assert!(waits_of(&run, 2) >= 1, "no wait for the two slots");
    let reasons = run
        .flow()
        .shared()
        .redaction_hooks
        .room_reasons
        .lock()
        .unwrap()
        .clone();
    assert!(
        reasons
            .iter()
            .any(|why| why.contains("2 more segment files")),
        "the health never named the two slots: {reasons:?}"
    );
    assert!(
        !early.load(Ordering::Acquire),
        "a part came before both slots were free"
    );
    assert_eq!(stalled(&run), None);
    assert!(
        account.usage().segments <= account.policy().max_segments,
        "{:?}",
        account.usage()
    );
}
