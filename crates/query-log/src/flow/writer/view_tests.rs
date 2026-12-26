//! The view of the open hour on the writer: a close with no share left still publishes, and the
//! slot empties where the rollups go, by a close that turns them off and by a start again from
//! the disk after step 4 deleted a month file. A measure of one build of a view at full maps.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::Writer;
use crate::durable::{Step, Tree};
use crate::flow::testing::{HOUR, NOW, PATIENCE, Run, frames, free, send, taken};
use crate::flow::{Cleared, Outcome, Ticket};
use crate::frame::{self, Body, Mark};
use crate::reads::BodyChunk;
use crate::rollup::{EARLY_SEALS_A_DAY, HOUR_MS, MonthFile, month_of, month_path, read_month};
use crate::stats::{VIEW_EVERY, View};
use crate::{Column, Privacy, QueryRow, Source, Top};

/// The name that a purge must leave in no answer.
const SECRET: &str = "secret.example.";

/// The month file of [`NOW`], below the root of a run.
const MONTH: &str = "telemetry/rollups/2026-12.rollup";

/// The first segment of a run, below its root.
const SEGMENT: &str = "telemetry/log/2026/12/03/001.seg";

/// The seal of the empty hour `hour`, early or not.
fn seal(hour: i64, early: bool) -> frame::Seal {
    frame::Seal {
        hour,
        hours: 1,
        counters: frame::Counters::default(),
        devices: 0,
        percentiles: None,
        devices_estimated: false,
        times_estimated: false,
        early,
        purged: false,
        sampling: frame::Sampling::default(),
        origin: None,
        early_parts: 0,
        lists: None,
        covers: None,
        corrections: Vec::new(),
    }
}

/// Append each seal of `seals` to the month file of its hour, in its order.
fn put_seals(tree: &Tree, seals: &[frame::Seal]) {
    for one in seals {
        let (year, month) = month_of(one.hour);
        let found = read_month(tree, year, month).unwrap();
        let mut file = MonthFile::open(tree, year, month, found.as_ref()).unwrap();
        file.append(&Body::Seal(Box::new(one.clone()))).unwrap();
        file.sync().unwrap();
    }
}

/// Run `step` on the writer of `run` in its next wait for a turn, and give what it gives.
fn on_writer<T: Send + 'static>(
    run: &Run,
    step: impl FnOnce(&mut Writer) -> T + Send + 'static,
) -> T {
    let (answer, answered) = channel();
    *run.flow().shared().on_writer.lock().unwrap() = Some(Box::new(move |writer: &mut Writer| {
        let _ = answer.send(step(writer));
    }));
    answered.recv_timeout(PATIENCE).unwrap()
}

/// Send `count` rows of [`SECRET`] at `at`.
fn send_secret(run: &Run, count: u64, at: i64) {
    let feed = run.flow().feed();
    for _ in 0..count {
        let mut facts = crate::testing::facts(at, 1, 0, Source::Cache);
        facts.name = Some(crate::testing::name(SECRET));
        feed.record_stamped(QueryRow::new(facts, Privacy::STORE_ALL));
    }
}

/// The JSON of the top list of the names of `run` from the hour before [`NOW`] to three hours
/// after it, as text.
fn top_text(run: &Run) -> String {
    let mut body = run
        .flow()
        .top(Top::Domains, NOW - HOUR, NOW + 3 * HOUR, 1000)
        .unwrap();
    let chunks: Vec<BodyChunk> = std::iter::from_fn(|| body.next_chunk()).collect();
    let bytes: Vec<u8> = chunks.iter().flat_map(|c| c.bytes().to_vec()).collect();
    String::from_utf8(bytes).unwrap()
}

/// Ask the clear of `column` with its purge, at the clock of `run`, let the job go past its step
/// 4, and step the clock until it gives `Done`.
fn purge(run: &Run, column: Column) -> Cleared {
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(column, true, "admin", at, PATIENCE)
        .unwrap();
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    until_done(run, ticket)
}

/// Step the clock until the wait of `ticket` gives `Done`.
fn until_done(run: &Run, ticket: Ticket) -> Cleared {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(cleared) => return cleared,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        assert!(began.elapsed() < PATIENCE, "the end of {ticket:?}");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Whether the slot of the view of `run` is empty.
fn no_view(run: &Run) -> bool {
    run.flow().shared().views.lock().is_none()
}

/// Step the clock by flushes until the files of `run` hold `count` rows.
fn on_disk(run: &Run, count: usize) {
    taken(run);
    run.flush_until("the rows on the disk", |_| run.ids_on_disk().len() == count);
}

/// V-6. The day of the open hour took its eight early seals, and the open hour holds questions:
/// an early close gives no `Closed`, and still builds one view. Break: the publish of a close
/// after its return where it gives nothing.
#[test]
fn a_close_that_gives_nothing_still_builds_one_view() {
    let mut run = Run::new();
    let tree = Tree::make(run.root.path(), "telemetry", free()).unwrap();
    // An early seal of each of eight hours of the day, each with its seal that is not early.
    let mut seals: Vec<frame::Seal> = (0..i64::from(EARLY_SEALS_A_DAY))
        .flat_map(|n| {
            let hour = NOW - (9 - n) * HOUR;
            [seal(hour, true), seal(hour, false)]
        })
        .collect();
    seals.push(seal(NOW - HOUR, false));
    put_seals(&tree, &seals);
    drop(tree);
    run.start(free());
    run.until_started();
    send(&run, 0, 4, NOW + 5);
    on_disk(&run, 4);
    let (left, before, closed, after) = on_writer(&run, |writer| {
        let now = writer.shared.clock.wall_ms();
        let left = writer
            .rollups
            .as_ref()
            .map(|rollups| rollups.share_left(now));
        let before = writer.shared.views.built();
        let closed = writer.close_early(now);
        (left, before, closed, writer.shared.views.built())
    });
    assert_eq!(left, Some(0), "the share of the day is used");
    assert!(closed.is_none(), "{closed:?}");
    assert_eq!(after, before + 1);
}

/// The place and the length of the last frame of rows of the segment file `bytes`.
fn last_rows(bytes: &[u8]) -> (usize, usize) {
    let mut budget = frame::Budget::of_file(bytes);
    let mut before = frame::Before::default();
    let (mut at, mut last) = (0, None);
    while at < bytes.len() {
        let mut unpacked = Vec::new();
        match frame::state(bytes, at, before, &mut unpacked, &mut budget) {
            frame::State::Valid { header, .. } => {
                before.number = Some(header.number);
                if header.kind == frame::Kind::Rows {
                    before.last_id = Some(header.last_id);
                    last = Some((at, header.frame_len()));
                }
                at += header.frame_len();
            }
            _ => break,
        }
    }
    last.expect("a frame of rows")
}

/// Write `version` into the frame at `at` of `len` bytes of the file at `path`, with its CRC.
fn put_version_of(path: &Path, (at, len): (usize, usize), version: u16) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[at + 6..at + 8].copy_from_slice(&version.to_le_bytes());
    let crc = frame::crc_for(&bytes[at..at + len]).unwrap();
    bytes[at + frame::CRC_AT..at + frame::CRC_AT + 4].copy_from_slice(&crc.to_le_bytes());
    std::fs::write(path, &bytes).unwrap();
}

/// A build that takes a second of the clock of the flow, then a frame that waits: the next build
/// waits twenty seconds from the start of the slow one, not `VIEW_EVERY`, and then comes once.
/// Break: the gap is `VIEW_EVERY` alone, whatever a build took.
#[test]
fn a_slow_build_pushes_the_next_one_to_twenty_times_its_time() {
    let run = Run::started();
    send(&run, 0, 3, NOW + 5);
    on_disk(&run, 3);
    let (last, views) = on_writer(&run, |writer| {
        writer.view.slow = Some(Duration::from_secs(1));
        writer.publish_view();
        writer.view.slow = None;
        writer.counted();
        (writer.view.last.unwrap(), writer.shared.views.built())
    });
    let settled = || {
        let clock = std::sync::Arc::clone(&run.clock);
        crate::flow::testing::until("the writer waits", move || {
            clock.writer_waits() >= clock.mono()
        });
    };
    while run.clock.mono() + Duration::from_secs(1) < last + Duration::from_secs(20) {
        run.step(Duration::from_secs(1));
        settled();
        assert_eq!(
            run.flow().shared().views.built(),
            views,
            "a build within the gap"
        );
    }
    assert!(run.clock.mono() > last + 2 * VIEW_EVERY);
    run.step(Duration::from_secs(1));
    crate::flow::testing::until("the build after the gap", || {
        run.flow().shared().views.built() > views
    });
    settled();
    assert_eq!(run.flow().shared().views.built(), views + 1);
}

/// Wait until the writer of `run` ended every turn that the clock asked for up to now.
fn settled(run: &Run) {
    let clock = std::sync::Arc::clone(&run.clock);
    crate::flow::testing::until("the writer waits", move || {
        clock.writer_waits() >= clock.mono()
    });
}

/// New rollups, as a start again from the disk sets them, within the gap of the last build: their
/// first close builds a view at once, though it commits no seal and leaves the open hour, so the
/// slot holds a view as soon as they run. Break: a close builds at once only where it changed
/// what a view shows.
#[test]
fn the_first_close_of_new_rollups_builds_a_view_at_once() {
    let run = Run::started();
    send(&run, 0, 3, NOW + 5);
    on_disk(&run, 3);
    let (before, after, viewed) = on_writer(&run, |writer| {
        let rollups = writer.rollups.take();
        writer.set_rollups(None);
        writer.view.last = Some(writer.shared.clock.mono());
        writer.set_rollups(rollups);
        let before = writer.shared.views.built();
        writer.close(writer.shared.clock.wall_ms(), None);
        let viewed = writer.shared.views.lock().is_some();
        (before, writer.shared.views.built(), viewed)
    });
    assert_eq!(after, before + 1);
    assert!(viewed, "no view of the new rollups");
}

/// A close that a backup stalls at `rollups.lock`, with nothing written, goes again each
/// `BUSY_AGAIN`: over more than 100 tries within one gap, at most one view is built, and once the
/// gap passed, one more. Breaks: a close builds a view at each try; a close that changed nothing
/// marks no view as waiting.
#[test]
fn a_close_that_a_backup_stalls_builds_at_most_one_view_in_a_gap() {
    let run = Run::started();
    send(&run, 0, 5, NOW + 1);
    on_disk(&run, 5);
    let held = crate::backup::testing::hold_months(run.root.path());
    run.step(Duration::from_secs(3_600));
    run.step_until("the stall of the close", Duration::from_secs(600), |flow| {
        flow.health().rollups_waits.is_some()
    });
    settled(&run);
    let views = run.flow().shared().views.built();
    let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    run.flow().shared().before_sync.every({
        let tries = std::sync::Arc::clone(&tries);
        move || {
            tries.fetch_add(1, Ordering::AcqRel);
        }
    });
    for _ in 0..150 {
        run.step(crate::backup::BUSY_AGAIN);
        settled(&run);
    }
    run.flow().shared().before_sync.clear();
    assert!(tries.load(Ordering::Acquire) > 100, "{tries:?} tries");
    assert!(
        run.flow().health().rollups_waits.is_some(),
        "the close still stalls"
    );
    let built = run.flow().shared().views.built();
    assert!(built <= views + 1, "{} views in one gap", built - views);
    // The tries marked the view as waiting: once the gap after the last build passed, while the
    // close still stalls, one view comes.
    let (last, built) = on_writer(&run, |writer| {
        (writer.view.last.unwrap(), writer.shared.views.built())
    });
    while run.clock.mono() < last + VIEW_EVERY {
        run.step(Duration::from_millis(100));
        settled(&run);
    }
    settled(&run);
    assert!(
        run.flow().health().rollups_waits.is_some(),
        "the close still stalls"
    );
    assert_eq!(run.flow().shared().views.built(), built + 1);
    drop(held);
}

/// Flushes that each fail after the gap of their sync, one after another: a view that is due
/// still comes between two of them, while they go on failing. Break: a flush that is due comes
/// before the view that is due.
#[test]
fn a_due_view_comes_between_flushes_that_fail() {
    let run = Run::started();
    send(&run, 0, 3, NOW + 5);
    on_disk(&run, 3);
    for _ in 0..40 {
        run.recorder.fail(Step::Write, SEGMENT, Errno::IO);
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    run.flow().shared().before_sync.every({
        let (shared, clock) = (
            std::sync::Arc::clone(run.flow().shared()),
            std::sync::Arc::clone(&run.clock),
        );
        let seen = std::sync::Arc::clone(&seen);
        move || {
            seen.lock().unwrap().push(shared.views.built());
            clock.step(crate::flow::SYNC_GAP);
        }
    });
    send(&run, 3, 1, NOW + 6);
    taken(&run);
    // The view waits, and comes due after the first flush of the row, five seconds on.
    let views = on_writer(&run, |writer| {
        writer.counted();
        writer.view.last = Some(writer.shared.clock.mono() + crate::flow::FLUSH_EVERY);
        writer.shared.views.built()
    });
    // The row shows before the clock passes the flush: a flush with no row fails nowhere, and
    // nothing steps the clock after it.
    crate::flow::testing::step_shown(&run, crate::flow::FLUSH_EVERY);
    crate::flow::testing::until("twenty flushes", || seen.lock().unwrap().len() >= 20);
    run.flow().shared().before_sync.clear();
    let seen = seen.lock().unwrap().clone();
    let failed = run
        .recorder
        .lines(0)
        .iter()
        .filter(|line| **line == format!("write {SEGMENT} failed"))
        .count();
    assert!(failed >= 19, "{failed} failed writes");
    assert_eq!(seen[0], views, "a view before the first flush: {seen:?}");
    assert!(
        seen[19] > views,
        "no view between the failed flushes: {seen:?}"
    );
}

/// P-2. As planned, a view that names a key before the rollups go off cannot be: a close turns
/// them off only while the start counts its frames, and no view is built meanwhile. So a view
/// that names [`SECRET`], taken in an earlier run, is planted in the slot as a view of before.
/// The start of the run waits at its close before a frame of a later hour, and that frame then
/// turns into one of a later version, so the next close turns the rollups off. The slot is then
/// empty, before any purge, and after a purge of the names and `Done` the top
/// list names it nowhere. Break: the close that turns the rollups off drops them without the
/// setter, so the slot keeps its view.
#[test]
fn rollups_that_a_close_turns_off_leave_no_view_in_the_slot() {
    let mut run = Run::started();
    send_secret(&run, 3, NOW + 1);
    on_disk(&run, 3);
    run.step_until("a view of the rows", VIEW_EVERY * 2, |_| {
        top_text(&run).contains("secret")
    });
    let view = on_writer(&run, |writer| writer.rollups.as_mut().and_then(View::of)).unwrap();
    send(&run, 3, 3, NOW + 2 * HOUR + 5);
    on_disk(&run, 6);
    assert!(run.stop());
    run.clock.step_wall(3 * HOUR_MS);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    run.recorder.fail(Step::Write, MONTH, Errno::NOSPC);
    run.start(free());
    run.until_started();
    run.flush_until("the close waits", |flow| flow.health().full);
    assert!(run.flow().health().rollups_waits.is_some());
    run.flow().flow_stats().publish(view);
    assert!(top_text(&run).contains("secret"), "the planted view");
    // The frame that the start waits before becomes one of a later version, so the read of it
    // after the close that waited fails.
    let path = run.telemetry().join(&frames(&run.telemetry())[0].0);
    let place = last_rows(&std::fs::read(&path).unwrap());
    put_version_of(&path, place, 2);
    run.flush_until("the rollups off", |flow| {
        flow.health().rollups_stopped.is_some()
    });
    assert!(run.flow().health().writes_stopped.is_none());
    assert!(no_view(&run), "a view in the slot after the rollups went");
    // Step 1 deletes the segment of a later version, which held rows: step 6 waits for a seal
    // past their hours.
    let at = run.flow().shared().clock.wall_ms();
    let ticket = run
        .flow()
        .redact(Column::Name, true, "admin", at, PATIENCE)
        .unwrap();
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    run.step(Duration::from_secs(4 * 3_600));
    assert_eq!(until_done(&run, ticket), Cleared { record_lost: false });
    let text = top_text(&run);
    assert!(!text.contains("secret"), "{text}");
}

/// Append to the file at `path` a tail of 40,000 headers of frames that do not read, each with
/// a length that reaches the end of the file: a scan of it runs out of its budget.
fn past_budget(path: &Path) {
    let day = crate::rollup::day_of(NOW);
    let template = frame::write(900, &Body::Mark(Mark::Day(day))).unwrap();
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

/// P-3. Questions of [`SECRET`] in the next hour, in a view. Job 1 purges the clients, and its
/// step 4 deletes a month file that no build reads in full, so the rollups start again from the
/// disk, and each such start fails. After `Done` the slot is empty, before any purge of the names.
/// Job 2 purges the names, and after its `Done` the top list names it nowhere. Break: the start
/// again from the disk takes the rollups without the setter, so the slot keeps its view.
#[test]
fn rollups_that_start_again_from_the_disk_leave_no_view_in_the_slot() {
    let run = Run::started();
    send(&run, 0, 5, NOW + 5);
    on_disk(&run, 5);
    let full = run.telemetry().join(month_path(2026, 12));
    run.step(Duration::from_secs(3_600));
    run.step_until("the seal of the hour", Duration::from_secs(300), |_| {
        full.exists()
    });
    send_secret(&run, 4, NOW + 2 * HOUR + 5);
    on_disk(&run, 9);
    run.step_until("a view of the next hour", VIEW_EVERY * 2, |_| {
        top_text(&run).contains("secret")
    });
    crate::flow::redact::damaged_tests::FAILED_STARTS
        .lock()
        .unwrap()
        .push(run.telemetry());
    run.flow().shared().redaction_hooks.before_month.set({
        let full = full.clone();
        move || past_budget(&full)
    });
    assert_eq!(purge(&run, Column::Client), Cleared { record_lost: false });
    assert!(run.flow().health().rollups_stopped.is_some());
    assert!(no_view(&run), "a view in the slot after the rollups went");
    assert_eq!(purge(&run, Column::Name), Cleared { record_lost: false });
    let text = top_text(&run);
    assert!(!text.contains("secret"), "{text}");
}

/// A row of a question of `at` for `name` from `client`, blocked.
fn blocked_row(at: i64, name: &'static str, client: IpAddr) -> frame::Row<'static> {
    frame::Row {
        id: 0,
        at,
        elapsed_us: 1_000,
        qtype: 1,
        rcode: 0,
        answers: 0,
        source: Source::Blocked,
        dnssec: None,
        policy: crate::PolicyState::Applied,
        block_origin: None,
        kind: crate::Kind::Query,
        authoritative: None,
        extended_errors: None,
        transport: None,
        name: Some(name),
        client: Some(frame::Client {
            address: Some(client),
            name: None,
            group: None,
        }),
        via: None,
        upstream: None,
        block_list: None,
        block_rule: None,
        block_name: None,
        chain: None,
        path: None,
        block_group: None,
    }
}

/// M-1, a measure and no check of a bound: the three maps of the open hour and of the next hour
/// at their bound of keys, and one build of a view. To read the figures, run `cargo test -p
/// query-log --lib -- --ignored flow::writer::view_tests --nocapture`.
#[test]
#[ignore = "a measure: run it alone with --ignored and --nocapture"]
fn the_cost_of_one_view_at_full_maps() {
    let root = tempfile::tempdir().unwrap();
    let open = NOW;
    let mut bench = crate::rollup::bench::Bench::fresh(root.path(), open + 60_000);
    let keys = u32::try_from(crate::rollup::TOP_KEYS).unwrap();
    for (n, hour) in [open, open + HOUR_MS].into_iter().enumerate() {
        let base = u32::try_from(n).unwrap() * keys;
        for batch in 0..keys / 4096 {
            let rows = (0..4096)
                .map(|at| {
                    let key = base + batch * 4096 + at;
                    let name: &'static str = Box::leak(format!("n{key}.example").into_boxed_str());
                    let client = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + key));
                    blocked_row(hour + 1_000 + i64::from(at), name, client)
                })
                .collect();
            bench.rows(rows, crate::OneIn::EVERY);
        }
    }
    let began = Instant::now();
    let (view, bytes) = crate::stats::peak_tests::most_of(|| View::of(&mut bench.rollups));
    let took = began.elapsed();
    let view = view.unwrap();
    let listed: usize = view
        .lists()
        .iter()
        .map(|lists| {
            lists.names.entries.len() + lists.clients.entries.len() + lists.blocked.entries.len()
        })
        .sum();
    println!("one view at full maps: {took:?}, {bytes} bytes at most, {listed} listed keys");
}
