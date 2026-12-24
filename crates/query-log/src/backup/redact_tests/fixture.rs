//! The fixture of the tests of a backup during a redaction: the part and its records, the rows and
//! their values, the walks of the files, the holds of the tests on the real lock, the source of a
//! case with its strays, and the copies of a test.

use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{FlockOperation, Mode, OFlags};

use crate::Column;
use crate::backup::testing::{PRUNE_LOCK, prune_lock, restored};
use crate::backup::{
    CutHold, HOOK, PendingJob, Point, TREE, copy_tree, hold_cut, target_redactions,
};
use crate::durable::hooks::Recorder;
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, taken, until};
use crate::flow::{Manual, Outcome, Ticket};
use crate::frame::{self, Before, Body, FOOTER_BYTES, Footer, Job, Phase, Row};
use crate::part::{Redaction, read_redactions};
use crate::rollup::{DAY_MS, month_path, parse_month};

/// The start of the day of [`NOW`], whose daily lists the close of that day writes.
pub(super) const DAY1: i64 = NOW - NOW.rem_euclid(DAY_MS);

/// The rows of the first day, and of the second.
pub(super) const FIRST: u64 = 20;
pub(super) const SECOND: u64 = 10;

/// The number of the row that comes after the boundary of the first request, while its job waits
/// before step 4.
pub(super) const AFTER: u64 = 400;

/// The number of the row that comes after the line of the first request, once its step 4 ended.
pub(super) const LATE: u64 = 500;

/// The value that each planted file of a later version holds in its raw bytes.
pub(super) const RAW_VALUE: &[u8] = b"value-of-a-raw-row-14c";

/// The ticks of the clock that a hook of a copy gives the writer, while the copy holds its holds.
const TICKS: usize = 40;

// ---- The part, and the reads of its records: the one place that names them. ----

/// The state file of the state root `root`, which holds the part of the query log.
pub(super) fn part_of(root: &Path) -> PathBuf {
    root.join(sqlite_base::part::FILE)
}

/// The records of the part of the state root `root`, the newest first.
pub(super) fn records_of(root: &Path) -> Vec<Redaction> {
    read_redactions(root, None).unwrap()
}

/// The records of the part of the target `target`, each with whether the part of the archive
/// staged in `staging` holds an equal one, and the job of the job file of the target.
pub(super) fn marks_of(
    target: &Path,
    staging: &Path,
) -> (Vec<(Redaction, bool)>, Option<PendingJob>) {
    let job = target.join(TREE).join(crate::backup::JOB_FILE);
    let found = target_redactions(target, Some(&job), Some(staging));
    assert_eq!(found.no_mark, None);
    (found.records.unwrap(), found.job.unwrap())
}

/// What tells a record of a request apart, as a restore matches it: its job, its number, its
/// column, its time, its rows and who asked.
pub(super) fn key_of(record: &Redaction) -> (u64, u32, Column, i64, u64, &str) {
    (
        record.job,
        record.request,
        record.column,
        record.at_ms,
        record.rows,
        record.who.as_str(),
    )
}

/// Copy the part of `from` into the state file of the staging folder `staging`, as SQLite holds
/// it now.
pub(super) fn copy_part(from: &Path, staging: &Path) {
    let to = part_of(staging);
    rusqlite::Connection::open(part_of(from))
        .unwrap()
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
}

/// A new state root that holds the tree of `from`, as [`restored`] puts it in place, and the
/// state file of `from` with its WAL, where `from` holds one: the files as they stand.
pub(super) fn restored_whole(from: &Path) -> tempfile::TempDir {
    let root = restored(from);
    let part = part_of(from);
    for suffix in ["", "-wal", "-shm"] {
        let file = PathBuf::from(format!("{}{suffix}", part.display()));
        if file.exists() {
            let to = format!("{}{suffix}", part_of(root.path()).display());
            std::fs::copy(&file, to).unwrap();
        }
    }
    root
}

// ---- The rows and their values. ----

/// The values of the row `n`: its name, the address, the name and the group of its client, and
/// the address of the peer that it came through.
pub(super) struct Values {
    pub(super) name: String,
    pub(super) address: std::net::IpAddr,
    pub(super) client: String,
    pub(super) group: String,
    pub(super) via: std::net::IpAddr,
}

pub(super) fn values(n: u64) -> Values {
    let low = u16::try_from(n).unwrap() + 1;
    Values {
        name: format!("host-{n}.example."),
        address: std::net::IpAddr::from([0x2001, 0xdb8, 0x14c, 0xc11e, 0, 0, 0, low]),
        client: format!("client-14c-{n}"),
        group: format!("group-14c-{n}"),
        via: std::net::IpAddr::from([0x2001, 0xdb8, 0x14c, 0x7ea, 0, 0, 0, low]),
    }
}

/// The time of the row `n`, which tells each row apart in the log: no request clears it.
pub(super) fn at_of(n: u64) -> i64 {
    let base = match n {
        n if n < FIRST => NOW,
        n if n < FIRST + SECOND => NOW + 15 * HOUR,
        _ => NOW + 16 * HOUR,
    };
    base + i64::try_from(n).unwrap()
}

/// The row `n`, with each value of [`values`] and a transport.
pub(super) fn row_of(n: u64) -> crate::QueryRow {
    let value = values(n);
    let mut facts = crate::testing::facts(at_of(n), 1, 0, crate::Source::Cache);
    facts.name = Some(crate::testing::name(&value.name));
    facts.client = Some(value.address);
    facts.client_name = Some(crate::testing::client(&value.client));
    facts.client_group = Some(crate::testing::group(&value.group));
    facts.via = Some(value.via);
    facts.transport = Some(tadoru_core::Transport::Tls);
    crate::QueryRow::new(facts, crate::Privacy::STORE_ALL)
}

/// Send the rows `from..to` to `run`, and wait until each is synced.
pub(super) fn send(run: &Run, rows: std::ops::Range<u64>) {
    let on_disk = run.ids_on_disk().len() + usize::try_from(rows.end - rows.start).unwrap();
    let feed = run.flow().feed();
    for n in rows {
        feed.record_stamped(row_of(n));
    }
    taken(run);
    synced(run, on_disk);
}

/// Step the clock until the segments of `run` hold `rows` rows, and every row that the intake
/// took is synced. The count, because the intake can hold a row that it took and does not show
/// yet.
pub(super) fn synced(run: &Run, rows: usize) {
    run.step(crate::flow::FLUSH_EVERY);
    run.flush_until("every row synced", |flow| {
        let state = flow.shared().lock();
        state.chunks.is_empty()
            && state.in_flight.is_none()
            && state.fresh_rows == 0
            && state.unnumbered.is_empty()
            && run.ids_on_disk().len() >= rows
    });
}

/// Whether `row` holds a field of `column`.
fn holds(row: &Row<'_>, column: Column) -> bool {
    match column {
        Column::Name => {
            row.name.is_some()
                || row.upstream.is_some()
                || row.block_rule.is_some()
                || row.block_name.is_some()
                || row.chain.is_some()
                || row.path.is_some()
        }
        Column::Client => {
            row.client
                .as_ref()
                .is_some_and(|c| c.address.is_some() || c.name.is_some() || c.group.is_some())
                || row.via.is_some()
                || row.block_group.is_some()
                || row.transport.is_some()
        }
    }
}

// ---- The walks of the files. ----

/// Whether `path` is a segment or a month file, whose bytes are frames.
fn of_frames(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "seg" || extension == "rollup")
}

/// Each frame of each segment and month file under `folder`, with the path of its file. The files
/// that stop at a frame of a later version, which this build does not read past. A file that
/// stops before its end at anything else, but the footer of a sealed segment, fails the test.
pub(super) fn frames_under(folder: &Path, visit: &mut dyn FnMut(&Path, &Body<'_>)) -> Vec<PathBuf> {
    let mut later = Vec::new();
    let mut walk = vec![folder.to_path_buf()];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
                continue;
            }
            if !of_frames(&path) {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            let mut at = 0;
            let mut unpacked = Vec::new();
            while at < bytes.len() {
                match frame::read(&bytes, at, Before::default(), &mut unpacked) {
                    Ok(frame::Read::Valid { header, body }) => {
                        visit(&path, &body);
                        at += header.frame_len();
                    }
                    Ok(frame::Read::Unsupported(_)) => {
                        later.push(path.clone());
                        break;
                    }
                    Err(refusal) => {
                        // The footer of a sealed segment, after the parts of its trailer. A
                        // planted frame can come after it.
                        let footer = bytes
                            .get(at..at + FOOTER_BYTES)
                            .and_then(|footer| <&[u8; FOOTER_BYTES]>::try_from(footer).ok())
                            .is_some_and(|footer| Footer::parse(footer).is_ok());
                        assert!(
                            footer,
                            "{}: no frame at {at} of {}: {refusal:?}",
                            path.display(),
                            bytes.len()
                        );
                        at += FOOTER_BYTES;
                    }
                }
            }
        }
    }
    later.sort();
    later
}

/// The rows of the log of the state root `root` whose time is one of `times` and that hold a
/// field of `column`.
pub(super) fn rows_with(root: &Path, column: Column, times: &[i64]) -> Vec<String> {
    let mut found = Vec::new();
    frames_under(&root.join(TREE).join("log"), &mut |path, body| {
        if let Body::Rows(rows) = body {
            for row in rows.iter() {
                if times.contains(&row.at) && holds(row, column) {
                    found.push(format!(
                        "row {} at {} of {}",
                        row.id,
                        row.at,
                        path.display()
                    ));
                }
            }
        }
    });
    found
}

/// The id and the time of each row of the segments of the state root `root` that hold no frame
/// of a later version, sorted, and the segments that hold one.
pub(super) fn log_rows(root: &Path) -> (Vec<(u64, i64)>, Vec<PathBuf>) {
    let mut by_file: BTreeMap<PathBuf, Vec<(u64, i64)>> = BTreeMap::new();
    let later = frames_under(&root.join(TREE).join("log"), &mut |path, body| {
        if let Body::Rows(rows) = body {
            let file = by_file.entry(path.to_path_buf()).or_default();
            file.extend(rows.iter().map(|row| (row.id, row.at)));
        }
    });
    let mut rows: Vec<(u64, i64)> = by_file
        .into_iter()
        .filter(|(path, _)| !later.contains(path))
        .flat_map(|(_, rows)| rows)
        .collect();
    rows.sort_unstable();
    (rows, later)
}

/// The keys of `column` in each hourly lists frame of the log and each daily lists frame of the
/// month files of the state root `root`: the hour or the day, and the key.
pub(super) fn list_keys(root: &Path, column: Column) -> Vec<(i64, String)> {
    let mut keys = Vec::new();
    let mut take = |at: i64, lists: &frame::TopLists<'_>| {
        let of = match column {
            Column::Name => [&lists.names, &lists.blocked].to_vec(),
            Column::Client => [&lists.clients].to_vec(),
        };
        for list in of {
            keys.extend(list.entries.iter().map(|entry| (at, entry.key.to_owned())));
        }
    };
    frames_under(&root.join(TREE), &mut |_, body| match body {
        Body::HourlyLists(hourly) => take(hourly.hour, &hourly.lists),
        Body::DailyLists(daily) => take(daily.day, &daily.lists),
        _ => {}
    });
    keys.sort();
    keys
}

/// The files under the tree of `root`, the part with them, whose raw bytes hold [`RAW_VALUE`].
pub(super) fn raw_values(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut walk = vec![root.join(TREE)];
    let mut files = vec![part_of(root)];
    while let Some(folder) = walk.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk.push(path);
            } else if !files.contains(&path) {
                files.push(path);
            }
        }
    }
    for path in files {
        if std::fs::read(&path).is_ok_and(|bytes| {
            bytes
                .windows(RAW_VALUE.len())
                .any(|window| window == RAW_VALUE)
        }) {
            found.push(path.display().to_string());
        }
    }
    found
}

/// The job of the job file of the state root `root`, where one reads.
pub(super) fn job_in(root: &Path) -> Option<Box<Job>> {
    let bytes = std::fs::read(root.join(TREE).join(crate::backup::JOB_FILE)).ok()?;
    crate::backup::job_of(&bytes)
}

/// The months of the month files of the state root `root`, as the cursor of a job numbers them.
fn month_numbers(root: &Path) -> Vec<u64> {
    std::fs::read_dir(root.join(TREE).join("rollups"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| parse_month(&entry.file_name().to_string_lossy()))
        .map(|(year, month)| u64::try_from(year).unwrap() * 12 + u64::from(month) - 1)
        .collect()
}

/// Whether step 4 of `job` ended: its cursor passed the segment of its boundary, and with a
/// purge each month file of `root`.
pub(super) fn step_4_ended(root: &Path, job: &Job) -> bool {
    let purge = job.requests.iter().any(|request| request.purge);
    let Some((boundary, cursor)) = job.boundary.zip(job.cursor) else {
        return false;
    };
    job.in_work.is_none()
        && match (purge, cursor.phase) {
            (false, Phase::Months) => true,
            (false, _) => cursor.number == boundary.segment,
            (true, Phase::Months) => month_numbers(root)
                .iter()
                .all(|number| *number <= cursor.number),
            (true, _) => false,
        }
}

// ---- The holds of the tests on the real lock. ----

/// A shared hold of `prune.lock` of the state root `root`, with no wait: none where the writer
/// holds it.
pub(super) fn try_shared(root: &Path) -> Option<OwnedFd> {
    let file = rustix::fs::open(
        root.join(PRUNE_LOCK),
        OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    rustix::fs::flock(&file, FlockOperation::NonBlockingLockShared)
        .is_ok()
        .then_some(file)
}

/// A hold of a test that keeps the job of a writer where it is: the job finds the lock busy at
/// its next hold, and looks again later.
pub(super) type Freeze = Arc<Mutex<Option<OwnedFd>>>;

/// Take [`try_shared`] into `freeze` where it is free, and say whether it is held.
pub(super) fn freeze_now(root: &Path, freeze: &Freeze) -> bool {
    let mut slot = freeze.lock().unwrap();
    if slot.is_none() {
        *slot = try_shared(root);
    }
    slot.is_some()
}

/// [`freeze_now`], tried again for up to [`PATIENCE`], where the writer holds nothing. A child process
/// that another test starts has a copy of each open file until it runs its program, so a hold that
/// the writer let go can stay for that moment. Each try is shared, so a backup that copies now does
/// not hold it off.
pub(super) fn freeze_held(root: &Path, freeze: &Freeze) {
    until("a hold of the test that nothing keeps out", || {
        freeze_now(root, freeze)
    });
}

/// Whether a `flock` waits on `prune.lock` of the state root `root` now, as `/proc/locks` lists
/// it. None where that list does not read.
pub(super) fn waits_on_prune(root: &Path) -> Option<bool> {
    let inode = std::fs::metadata(root.join(PRUNE_LOCK)).ok()?.ino();
    let locks = std::fs::read_to_string("/proc/locks").ok()?;
    Some(locks.lines().any(|line| {
        line.contains("->")
            && line.contains("FLOCK")
            && line.split_whitespace().any(|field| {
                field.matches(':').count() == 2
                    && field.rsplit(':').next().and_then(|n| n.parse::<u64>().ok()) == Some(inode)
            })
    }))
}

/// Step the clock of `run` by a tick of a job until `done`. While step 6 waits for a seal past the
/// hours of a segment that the job deleted, the step is a minute, the time of a look of the job:
/// that wait ends with the clock alone.
pub(super) fn tick_until(run: &Run, what: &str, done: impl Fn() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(
            began.elapsed() < PATIENCE,
            "{what}: not within {PATIENCE:?}"
        );
        let waits = run
            .flow()
            .health()
            .redaction_waits
            .is_some_and(|why| why.starts_with("step 6 waits"));
        run.step(match waits {
            true => Duration::from_secs(60),
            false => Duration::from_millis(100),
        });
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// [`TICKS`] ticks of `clock`, each with a little real time for the threads.
pub(super) fn ticks(clock: &Manual) {
    for _ in 0..TICKS {
        clock.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Let the job of `run` go past its step 4, or hold it there again.
pub(super) fn gate(run: &Run, open: bool) {
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(open, Ordering::Release);
}

/// Step the clock until the job of `ticket` ends in `run`.
pub(super) fn until_done(run: &Run, ticket: Ticket) {
    tick_until(run, &format!("the end of {ticket:?}"), || {
        matches!(
            run.flow().wait_redaction(ticket, Duration::ZERO),
            Outcome::Done(_)
        )
    });
}

// ---- The copies of a test. ----

/// A copy of the tree of the state root `root` into a new staging folder, with the holds of a
/// backup on the real locks, `hook` at each point of the copy, and `waits` set just before the
/// wait for the shared hold of `prune.lock`.
pub(super) fn copy_tree_with(
    root: &Path,
    waits: &Arc<AtomicBool>,
    hook: impl FnMut(Point<'_>) + 'static,
) -> tempfile::TempDir {
    let staging = tempfile::tempdir().unwrap();
    HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    let (lock, waits) = (prune_lock(root), Arc::clone(waits));
    let copied = copy_tree(
        root,
        staging.path(),
        move || {
            waits.store(true, Ordering::Release);
            Ok(lock.shared())
        },
        |tree| Ok(hold_cut(tree)?.map(|lock| Box::new(lock) as Box<dyn CutHold>)),
    );
    HOOK.with(|slot| *slot.borrow_mut() = None);
    copied.unwrap();
    staging
}

/// [`copy_tree_with`], then the copy of the part. At the end of the cut of the month files, after
/// `hook`, the copy takes one more shared hold of `prune.lock`, which it lets go only after the
/// copy of the part: no writer takes its hold between the copy of the tree and that of the part.
pub(super) fn copy_with(
    root: &Path,
    waits: &Arc<AtomicBool>,
    mut hook: impl FnMut(&Point<'_>) + 'static,
) -> tempfile::TempDir {
    let kept: Freeze = Arc::new(Mutex::new(None));
    let staging = copy_tree_with(root, waits, {
        let (root, kept) = (root.to_path_buf(), Arc::clone(&kept));
        move |point| {
            hook(&point);
            if matches!(point, Point::Cut) {
                until("a shared hold under the holds of the copy", || {
                    freeze_now(&root, &kept)
                });
            }
        }
    });
    copy_part(root, staging.path());
    drop(kept.lock().unwrap().take());
    staging
}

/// A copy by [`copy_with`] whose hook gives the writer [`ticks`] of `clock` at the end of the cut
/// of the month files, after it lets `freeze` go: with its holds, the copy keeps the job where it
/// is.
pub(super) fn take(root: &Path, clock: &Arc<Manual>, freeze: &Freeze) -> tempfile::TempDir {
    let (clock, freeze) = (Arc::clone(clock), Arc::clone(freeze));
    copy_with(root, &Arc::new(AtomicBool::new(false)), move |point| {
        if matches!(point, Point::Cut) {
            freeze.lock().unwrap().take();
            ticks(&clock);
        }
    })
}

// ---- The source of a case. ----

/// The source of a case: rows of the first day with its close, which writes their daily lists,
/// and rows of the second day, on small segments, with the real lock of the backups.
pub(super) fn source(look: &Look) -> Run {
    let mut run = Run::new();
    run.size_bound = 4 << 10;
    run.start(looked(run.root.path(), look));
    run.until_started();
    for from in (0..FIRST).step_by(5) {
        send(&run, from..from + 5);
    }
    run.step(Duration::from_secs(15 * 3_600));
    let root = run.root.path().to_path_buf();
    run.step_until(
        "the daily lists of the first day",
        Duration::from_secs(120),
        |_| {
            list_keys(&root, Column::Name)
                .iter()
                .any(|(at, _)| *at == DAY1)
        },
    );
    for from in (FIRST..FIRST + SECOND).step_by(5) {
        send(&run, from..from + 5);
    }
    run
}

/// Plant into the stopped `run` what step 5 owes and the copy carries, each with
/// [`RAW_VALUE`]: a frame of a later version in the first segment, and a month file of a later
/// version. Also a file of `set-aside/`, which the copy leaves out. Then start again on the real
/// lock, with `look` before each try of the hold of the writer, as [`source`] starts.
pub(super) fn plant_strays(run: &mut Run, look: &Look) {
    let tree = run.telemetry();
    let later = later_frame(9, NOW);
    let first = tree.join("log/2026/12/03/001.seg");
    let mut bytes = std::fs::read(&first).unwrap();
    bytes.extend_from_slice(&later);
    bytes.extend_from_slice(RAW_VALUE);
    std::fs::write(&first, bytes).unwrap();
    let mut month = later_frame(0, NOW);
    month.extend_from_slice(RAW_VALUE);
    std::fs::write(tree.join(month_path(2026, 10)), month).unwrap();
    std::fs::create_dir_all(tree.join("set-aside")).unwrap();
    std::fs::write(tree.join("set-aside/raw-14c"), RAW_VALUE).unwrap();
    run.recorder = Recorder::attach(run.root.path());
    run.start(looked(run.root.path(), look));
    run.until_started();
}

/// A frame of a later version, number `number`: version 2, with its CRC written again.
fn later_frame(number: u32, at: i64) -> Vec<u8> {
    let gap = Body::Gap(frame::Gap {
        from_at: at,
        to_at: at + 1_000,
        rows: Some(3),
        cause: frame::GapCause::Dropped,
    });
    let mut bytes = frame::write(number, &gap).unwrap();
    bytes[6] = 2;
    let crc = frame::crc_for(&bytes).unwrap();
    bytes[frame::CRC_AT..frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    bytes
}

/// A look that the writer runs at each try of its hold of `prune.lock`, before the try.
pub(super) type Look = Arc<Mutex<Option<Box<dyn Fn() + Send>>>>;

/// The hold of `prune.lock` of the state root `root` on the real lock, with `look` before each
/// try.
fn looked(root: &Path, look: &Look) -> Arc<dyn crate::KeepBackupsOut> {
    let lock = prune_lock(root);
    let look = Arc::clone(look);
    Arc::new(move || {
        if let Some(look) = look.lock().unwrap().as_ref() {
            look();
        }
        crate::KeepBackupsOut::try_hold(&lock)
    })
}

/// Set `look` so that, where the job file of `root` holds a job for which `at`, the next try of
/// the hold of the writer finds the hold of `freeze` first: the job stays where it is.
pub(super) fn freeze_at_hold(
    look: &Look,
    root: &Path,
    freeze: &Freeze,
    at: impl Fn(&Path, &Job) -> bool + Send + 'static,
) {
    let (root, freeze) = (root.to_path_buf(), Arc::clone(freeze));
    *look.lock().unwrap() = Some(Box::new(move || {
        if job_in(&root).is_some_and(|job| at(&root, &job)) {
            freeze_held(&root, &freeze);
        }
    }));
}
