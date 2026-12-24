//! A backup at each step of a redaction, with and without a purge, for the names and for the
//! clients. Each archive holds either the files before the job and no job, or the job and the
//! files that it still owes. Its restore goes on with the job, and once the job ends no value
//! that a request asked before the copy to clear stands in the restored store, in its files or in
//! the answers of its reads.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::answers::{answers_with, read_back};
use super::fixture::{
    AFTER, DAY1, FIRST, Freeze, LATE, Look, SECOND, at_of, copy_with, freeze_at_hold, freeze_held,
    gate, job_in, key_of, list_keys, log_rows, marks_of, plant_strays, raw_values, records_of,
    restored_whole, rows_with, send, source, step_4_ended, take, tick_until, ticks, try_shared,
    until_done, waits_on_prune,
};
use crate::Column;
use crate::backup::Point;
use crate::durable::hooks::Recorder;
use crate::flow::testing::{PATIENCE, Run, free, until};
use crate::flow::{Manual, Ticket};
use crate::part::Redaction;

/// A request of the source, with what the checks need of it.
#[derive(Debug, Clone)]
struct Asked {
    ticket: Ticket,
    column: Column,
    purge: bool,
    /// The times of the rows sent before it: no row of them may hold a field of its column.
    before: Vec<i64>,
    /// The keys of its column in the lists of the source before it.
    keys: Vec<(i64, String)>,
}

/// An archive of the source: where it was taken, its staging folder with the tree and the part,
/// the time of the source at its copy, and the requests asked before its copy, with those
/// answered before it.
struct Archive {
    at: &'static str,
    staging: tempfile::TempDir,
    now: i64,
    asked: Vec<Asked>,
    answered: usize,
    /// The rows after the line of the first request that were sent before the copy.
    late: Vec<u64>,
    /// The records of the restore once its job ended.
    theirs: Vec<Redaction>,
}

impl Archive {
    /// The archive in `staging` of the source `run`, restored at once and checked by
    /// [`restore`].
    fn of(
        (at, run): (&'static str, &Run),
        staging: tempfile::TempDir,
        asked: &[Asked],
        answered: usize,
        late: &[u64],
    ) -> Self {
        let mut archive = Self {
            at,
            staging,
            now: run.flow().shared().clock.wall_ms(),
            asked: asked.to_vec(),
            answered,
            late: late.to_vec(),
            theirs: Vec::new(),
        };
        archive.theirs = restore(&archive);
        archive
    }
}

/// The ask of a request of `column` in `run` now, with what the checks need of it.
fn ask(run: &Run, column: Column, purge: bool, sent: &[u64]) -> Asked {
    let keys = list_keys(run.root.path(), column);
    assert!(
        !keys.is_empty(),
        "no key of {column:?} in the lists before the request"
    );
    let before: Vec<i64> = sent.iter().map(|n| at_of(*n)).collect();
    let named = rows_with(run.root.path(), column, &before);
    assert!(
        !named.is_empty(),
        "no row holds {column:?} before the request"
    );
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(column, purge, "admin", at, PATIENCE)
        .unwrap();
    Asked {
        ticket,
        column,
        purge,
        before,
        keys,
    }
}

/// A step of a hook that holds the writer until the test sends on the sender that this gives,
/// with the flag that says once it waits there.
fn stopper() -> (Arc<AtomicBool>, Sender<()>, impl FnOnce() + Send + 'static) {
    let (go, wait): (Sender<()>, Receiver<()>) = channel();
    let at = Arc::new(AtomicBool::new(false));
    let step = {
        let at = Arc::clone(&at);
        move || {
            at.store(true, Ordering::Release);
            let _ = wait.recv_timeout(PATIENCE);
        }
    };
    (at, go, step)
}

/// Take an archive of `run` by [`take`], and keep it with what its checks need.
fn push(
    archives: &mut Vec<Archive>,
    (at, run): (&'static str, &Run),
    freeze: &Freeze,
    asked: &[Asked],
    answered: usize,
    late: &[u64],
) {
    let staging = take(run.root.path(), &run.clock, freeze);
    archives.push(Archive::of((at, run), staging, asked, answered, late));
}

/// Run the job of the first request of `column` in a source with the real lock, and take an
/// archive at each step: before the boundary, after the boundary, inside step 4, then in step 5
/// before its deletes, in step 6 before its record, at the change-over to the next request of
/// the other column, with the next job held at its step 1, after the answer of the first, and
/// after the answer of the second. Restore each at once, run its job to its end, and check what
/// the restore holds and what its reads answer. Once both jobs end, check the records of each
/// restore and the marks of a restore onto the source.
///
/// Breaks, each of which fails all four tests: the copy lets `prune.lock` go after the cut of the
/// month files, so the job runs during the copy (a purge leaves its keys inside step 4, and a file
/// of a later version stands after step 5); the copy leaves out the job file (the values stand
/// from the first archive on); the copy takes `prune.lock` only after the cut (as the first
/// break); the hold of the copy does not wait where a job holds the lock (the change-over); no
/// record carries a mark (the change-over); the record of a request takes its time from the clock
/// (the records of the first restore); the change-over drops the next job (the second request
/// never ends); the copy writes a segment twice (an id twice in the first archive).
fn each_step(column: Column, purge: bool) {
    let other = match column {
        Column::Name => Column::Client,
        Column::Client => Column::Name,
    };
    let look: Look = Arc::new(Mutex::new(None));
    let mut run = source(&look);
    let root = run.root.path().to_path_buf();
    let mut sent: Vec<u64> = (0..FIRST + SECOND).collect();
    let mut archives = Vec::new();
    let freeze: Freeze = Arc::new(Mutex::new(None));

    // Steps 1 to 3, before the boundary: the try of the hold of step 1 or of step 3.1 finds the
    // hold of the test.
    freeze_at_hold(&look, &root, &freeze, |_, job| job.boundary.is_none());
    let first = ask(&run, column, purge, &sent);
    tick_until(&run, "a hold before the boundary", || {
        freeze.lock().unwrap().is_some()
    });
    look.lock().unwrap().take();
    assert!(job_in(&root).unwrap().boundary.is_none());
    run.flow().shared().redaction_hooks.after_boundary.set({
        let (root, freeze) = (root.clone(), Arc::clone(&freeze));
        // The hold after the boundary.
        move || freeze_held(&root, &freeze)
    });
    let one = std::slice::from_ref(&first);
    push(
        &mut archives,
        ("before the boundary", &run),
        &freeze,
        one,
        0,
        &[],
    );

    // After the boundary, before step 4, with a row after the line. Then the try of the hold of
    // a segment of step 4 past the first finds the hold of the test.
    tick_until(&run, "the boundary", || freeze.lock().unwrap().is_some());
    assert!(job_in(&root).unwrap().boundary.is_some());
    send(&run, AFTER..AFTER + 1);
    sent.push(AFTER);
    freeze_at_hold(&look, &root, &freeze, |root, job| {
        job.cursor.is_some() && !step_4_ended(root, job)
    });
    push(
        &mut archives,
        ("after the boundary", &run),
        &freeze,
        one,
        0,
        &[AFTER],
    );

    // Inside step 4.
    tick_until(&run, "a hold inside step 4", || {
        freeze.lock().unwrap().is_some()
            || job_in(&root).is_some_and(|job| step_4_ended(&root, &job))
    });
    look.lock().unwrap().take();
    assert!(
        freeze.lock().unwrap().is_some(),
        "no hold inside step 4: {:?}",
        job_in(&root)
    );
    push(
        &mut archives,
        ("inside step 4", &run),
        &freeze,
        one,
        0,
        &[AFTER],
    );
    tick_until(&run, "the end of step 4", || {
        job_in(&root).is_some_and(|job| step_4_ended(&root, &job))
    });

    // A row after the line, then the strays of step 5.
    send(&run, LATE..LATE + 1);
    sent.push(LATE);
    let late = [AFTER, LATE];
    assert!(run.stop());
    plant_strays(&mut run, &look);
    tick_until(&run, "the job at its step 5", || {
        job_in(&root).is_some_and(|job| step_4_ended(&root, &job))
    });

    // Step 5, before its deletes: the hook of the copy opens the gate.
    {
        let shared = Arc::clone(run.flow().shared());
        let clock = Arc::clone(&run.clock);
        let staging = copy_with(&root, &Arc::new(AtomicBool::new(false)), move |point| {
            if matches!(point, Point::Cut) {
                let finish = &shared.redaction_hooks.let_finish;
                finish.store(true, Ordering::Release);
                ticks(&clock);
                finish.store(false, Ordering::Release);
            }
        });
        let archive = Archive::of(("step 5, before its deletes", &run), staging, one, 0, &late);
        archives.push(archive);
    }

    // Step 6, before its record, with the request of the other column next.
    let second = ask(&run, other, false, &sent);
    let hooks = &run.flow().shared().redaction_hooks;
    hooks.before_finish.set({
        let (root, freeze) = (root.clone(), Arc::clone(&freeze));
        // The hold before step 6.
        move || freeze_held(&root, &freeze)
    });
    let (at_publish, go, step) = stopper();
    hooks.before_publish.set(step);
    gate(&run, true);
    tick_until(&run, "step 6", || freeze.lock().unwrap().is_some());
    gate(&run, false);
    let both = [first.clone(), second.clone()];
    let (_, listed) = marks_of(&root, &root);
    push(
        &mut archives,
        ("step 6, before its record", &run),
        &freeze,
        &both,
        0,
        &late,
    );

    // The change-over: the writer holds its hold, so the backup waits.
    tick_until(&run, "the change-over", || {
        at_publish.load(Ordering::Acquire)
    });
    let points = Arc::new(Mutex::new(Vec::new()));
    let waits = Arc::new(AtomicBool::new(false));
    let copying = std::thread::spawn({
        let (root, points, waits) = (root.clone(), Arc::clone(&points), Arc::clone(&waits));
        move || {
            copy_with(&root, &waits, move |point| {
                points.lock().unwrap().push(format!("{point:?}"));
            })
        }
    });
    until("the backup asks for its hold", || {
        waits.load(Ordering::Acquire)
    });
    // The event: a `flock` of the backup that waits, where `/proc/locks` reads; else a settle.
    until("the backup waits for its hold", || {
        copying.is_finished() || waits_on_prune(&root).unwrap_or(true)
    });
    if waits_on_prune(&root).is_none() {
        std::thread::sleep(Duration::from_millis(100));
    }
    let waited = !copying.is_finished();
    let reached = points.lock().unwrap().clone();
    let busy = try_shared(&root).is_none();
    // The next job stays at step 1: the first try of a hold after the change-over finds the hold
    // of the test.
    let next = second.ticket.job;
    freeze_at_hold(&look, &root, &freeze, move |_, job| {
        job.id == next && job.boundary.is_none()
    });
    go.send(()).unwrap();
    tick_until(&run, "the hold of the next job", || {
        freeze.lock().unwrap().is_some()
    });
    let staging = copying.join().unwrap();
    look.lock().unwrap().take();
    freeze.lock().unwrap().take();
    assert!(
        waited && busy,
        "a backup during the change-over did not wait"
    );
    assert!(
        reached.is_empty(),
        "the backup copied under the hold: {reached:?}"
    );
    archives.push(Archive::of(
        ("the change-over", &run),
        staging,
        &both,
        1,
        &late,
    ));

    // After the answer of the first, with the second held after its step 4.
    until_done(&run, first.ticket);
    tick_until(&run, "the step 4 of the second job", || {
        job_in(&root).is_some_and(|job| job.id == second.ticket.job && step_4_ended(&root, &job))
    });
    let (_, listed_next) = marks_of(&root, &root);
    push(
        &mut archives,
        ("after the first answer", &run),
        &freeze,
        &both,
        1,
        &late,
    );

    // After the answer of the second.
    gate(&run, true);
    until_done(&run, second.ticket);
    push(
        &mut archives,
        ("after the second answer", &run),
        &freeze,
        &both,
        2,
        &late,
    );
    assert!(run.stop());

    // The list of the jobs of the source, as a restore names them (step 6, then the second job).
    let listed = listed.unwrap();
    assert_eq!(
        listed
            .requests
            .iter()
            .map(|request| (request.column, request.purge))
            .collect::<Vec<_>>(),
        [(column, purge)]
    );
    let next = listed.next.as_ref().expect("the next job in the list");
    assert_eq!(next.requests[0].column, other);
    assert_eq!(listed_next.unwrap().id, second.ticket.job);

    for archive in &archives {
        marks(&root, archive);
    }
}

/// Assert that no id of `rows`, sorted, comes twice in `what` of the archive at `point`.
fn once_each(rows: &[(u64, i64)], point: &str, what: &str) {
    let twice: Vec<u64> = rows
        .windows(2)
        .filter(|pair| pair[0].0 == pair[1].0)
        .map(|pair| pair[0].0)
        .collect();
    assert!(
        twice.is_empty(),
        "{point}: an id twice in {what}: {twice:?}"
    );
}

/// Restore `archive` into a new state root at the time of its copy, run its job to its end, and
/// check what the restore holds and what its reads answer. The records of the restore.
fn restore(archive: &Archive) -> Vec<Redaction> {
    let point = archive.at;
    let staged = archive.staging.path();
    let held = job_in(staged);
    let (want, _) = log_rows(staged);
    once_each(&want, point, "the archive");
    let first = &archive.asked[0];
    assert!(
        want.iter().any(|(_, at)| first.before.contains(at)),
        "{point}: the archive holds no row before the line"
    );
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.root = restored_whole(staged);
    run.recorder = Recorder::attach(run.root.path());
    run.clock = Manual::at(archive.now);
    run.start(free());
    run.until_started();
    gate(&run, true);
    if let Some(job) = &held {
        let mut tickets: Vec<Ticket> = job
            .requests
            .iter()
            .map(|request| Ticket {
                job: job.id,
                request: request.number,
            })
            .collect();
        if let Some(next) = &job.next {
            tickets.extend(next.requests.iter().map(|request| Ticket {
                job: next.id,
                request: request.number,
            }));
        }
        for ticket in tickets {
            until_done(&run, ticket);
        }
    }
    let health = run.flow().health();
    let now = run.flow().shared().clock.wall_ms();
    assert!(run.stop());
    let restored = run.root.path();

    // The rows: those of the archive, but the rows of each segment that holds a frame of a later
    // version, which step 5 deletes. Each once.
    let (rows, later) = log_rows(restored);
    once_each(&rows, point, "the restore");
    assert_eq!(
        later,
        Vec::<std::path::PathBuf>::new(),
        "{point}: a later frame stands"
    );
    assert_eq!(rows, want, "{point}: the rows of the restore");

    // No cleared value in the files.
    for asked in &archive.asked {
        let named = rows_with(restored, asked.column, &asked.before);
        assert!(
            named.is_empty(),
            "{point}: {:?} stands in {named:?}",
            asked.column
        );
        let keys = list_keys(restored, asked.column);
        if asked.purge {
            let kept: Vec<_> = keys.iter().filter(|key| asked.keys.contains(key)).collect();
            assert!(kept.is_empty(), "{point}: a purge left {kept:?}");
        } else {
            let day: Vec<_> = asked.keys.iter().filter(|(day, _)| *day == DAY1).collect();
            assert!(!day.is_empty(), "{point}: no daily list before the request");
            for key in day {
                assert!(
                    keys.contains(key),
                    "{point}: a clear took {key:?} from the lists"
                );
            }
        }
    }
    let raw = raw_values(restored);
    assert!(raw.is_empty(), "{point}: a planted value stands in {raw:?}");
    for n in &archive.late {
        let late = rows_with(restored, first.column, &[at_of(*n)]);
        assert_eq!(
            late.len(),
            1,
            "{point}: the row {n} after the line keeps its value"
        );
    }

    // No cleared value in the answers of the reads, as the next start reads the store.
    let answers = read_back(restored, DAY1, now);
    assert_eq!(answers.unreadable, 0, "{point}");
    let mut paged: Vec<(u64, i64)> = answers
        .rows
        .iter()
        .map(|(id, row)| (u64::try_from(*id).unwrap(), row.at))
        .collect();
    paged.sort_unstable();
    once_each(&paged, point, "the pages");
    assert_eq!(paged, want, "{point}: the pages of the restore");
    for asked in &archive.asked {
        let named: Vec<i64> = answers
            .rows
            .iter()
            .filter(|(_, row)| asked.before.contains(&row.at) && answers_with(row, asked.column))
            .map(|(id, _)| *id)
            .collect();
        assert!(
            named.is_empty(),
            "{point}: a page gives {:?} of the rows {named:?}",
            asked.column
        );
        let keys = answers.keys(asked.column);
        let ours = |key: &&(i64, String)| keys.contains(&key.1);
        if asked.purge {
            let kept: Vec<_> = asked.keys.iter().filter(ours).collect();
            assert!(kept.is_empty(), "{point}: a top list gives {kept:?}");
        } else {
            let day = asked.keys.iter().filter(|(day, _)| *day == DAY1);
            let lost: Vec<_> = day.filter(|key| !ours(key)).collect();
            assert!(lost.is_empty(), "{point}: a top list lost {lost:?}");
        }
    }
    for n in &archive.late {
        let late = answers
            .rows
            .iter()
            .filter(|(_, row)| row.at == at_of(*n) && answers_with(row, first.column))
            .count();
        assert_eq!(late, 1, "{point}: a page gives the row {n} with its value");
    }

    // The health.
    assert_eq!(health.writes_stopped, None, "{point}");
    assert_eq!(health.redaction_stopped, None, "{point}");
    assert_eq!(health.rollups_stopped, None, "{point}");
    assert_eq!(health.lists_dropped, 0, "{point}");

    records_of(restored)
}

/// The checks of the records of `archive` against those of the source `source` once both jobs
/// ended.
fn marks(source: &Path, archive: &Archive) {
    let point = archive.at;
    let staged = archive.staging.path();
    // The records: the restore holds a record equal to that of the source for each request.
    let ours = records_of(source);
    let theirs = &archive.theirs;
    for asked in &archive.asked {
        let ticket = asked.ticket;
        let of = |record: &&Redaction| record.job == ticket.job && record.request == ticket.request;
        let mine = ours.iter().find(of).unwrap();
        assert!(
            theirs.iter().any(|record| key_of(record) == key_of(mine)),
            "{point}: no record of {ticket:?} like {mine:?} in {theirs:?}"
        );
    }

    // What the archive held: the job and the files that it still owes, or no job.
    let held_ids = job_in(staged).as_ref().map(|job| {
        (
            job.id,
            job.boundary.is_some(),
            job.next.as_ref().map(|next| next.id),
        )
    });
    let (first, second) = (
        archive.asked[0].ticket.job,
        archive.asked.get(1).map(|asked| asked.ticket.job),
    );
    let want = match archive.answered {
        0 => Some((
            first,
            point != "before the boundary",
            second.filter(|_| point.starts_with("step 6")),
        )),
        1 if point == "the change-over" => Some((second.unwrap(), false, None)),
        1 => Some((second.unwrap(), true, None)),
        _ => None,
    };
    assert_eq!(held_ids, want, "{point}: the job of the archive");
    if point.starts_with("step 5") {
        assert_eq!(raw_values(staged).len(), 2, "{point}: the strays of step 5");
    }
    // The marks of the list of a restore onto the source: the requests answered before the copy.
    let (marked, _) = marks_of(source, staged);
    assert_eq!(marked.len(), ours.len(), "{point}: the list hides a record");
    for (n, asked) in archive.asked.iter().enumerate() {
        let ticket = asked.ticket;
        let mark = marked
            .iter()
            .find(|(record, _)| record.job == ticket.job && record.request == ticket.request)
            .map(|(_, mark)| *mark);
        assert_eq!(
            mark,
            Some(n < archive.answered),
            "{point}: the mark of {ticket:?}"
        );
    }
}

/// [`each_step`] for the names, with no purge.
#[test]
fn a_backup_at_each_step_restores_with_no_cleared_value_for_names() {
    each_step(Column::Name, false);
}

/// [`each_step`] for the names, with a purge.
#[test]
fn a_backup_at_each_step_restores_with_no_cleared_value_for_names_with_purge() {
    each_step(Column::Name, true);
}

/// [`each_step`] for the clients, with no purge.
#[test]
fn a_backup_at_each_step_restores_with_no_cleared_value_for_clients() {
    each_step(Column::Client, false);
}

/// [`each_step`] for the clients, with a purge.
#[test]
fn a_backup_at_each_step_restores_with_no_cleared_value_for_clients_with_purge() {
    each_step(Column::Client, true);
}
