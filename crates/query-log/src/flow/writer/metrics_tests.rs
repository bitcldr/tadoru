//! The metrics of the store of segments, as the writer records them: the rows and the frames that
//! a sync covered, the segment files and the room of the account, and the time of each sync.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::{RECORDERS, Writer};
use crate::Column;
use crate::flow::testing::{
    HOUR, NOW, PATIENCE, Run, all_frames, frames, free, letters, send, shown, taken,
};
use crate::flow::{Outcome, Ticket};
use crate::frame::Kind;
use crate::segment::Rule;
use crate::telemetry;

/// The value of the sample `sample` of the page of `handle`, such as
/// `dns_querylog_frames_total{kind="rows"}`, or 0 where the page has none.
fn value(handle: &PrometheusHandle, sample: &str) -> f64 {
    handle
        .render()
        .lines()
        .find_map(|line| {
            line.strip_prefix(sample)?
                .strip_prefix(' ')?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0.0)
}

/// The frames of `kind` that the files of `run` hold.
fn on_disk(run: &Run, kind: Kind) -> usize {
    all_frames(run)
        .iter()
        .filter(|frame| frame.kind == kind)
        .count()
}

/// A run whose writer records into a recorder of the test, and the handle of its page.
fn recorded() -> (Run, PrometheusHandle) {
    recorded_with(|_| {})
}

/// [`recorded`], with the run set up by `prepare` before its start.
fn recorded_with(prepare: impl FnOnce(&mut Run)) -> (Run, PrometheusHandle) {
    let recorder = PrometheusBuilder::new()
        .set_buckets_for_metric(
            metrics_exporter_prometheus::Matcher::Full(telemetry::SYNC_SECONDS.to_owned()),
            telemetry::SYNC_SECONDS_BUCKETS,
        )
        .unwrap()
        .build_recorder();
    let handle = recorder.handle();
    let mut run = Run::new();
    prepare(&mut run);
    RECORDERS
        .lock()
        .unwrap()
        .push((run.telemetry(), Arc::new(recorder)));
    run.start(free());
    run.until_started();
    (run, handle)
}

/// Step the clock by a millisecond, and wait, for a bounded time, until the writer waits past it
/// with no turn due: it ended the turn that it ran, also one that no step of the clock asked for,
/// such as a step of a redaction, with its syncs, its counts and the report of the account.
fn settled(run: &Run) {
    run.step(Duration::from_millis(1));
    let now = run.clock.mono();
    run.until("the writer ended its turn", |_| {
        run.clock.writer_waits() >= now
    });
}

/// Send `count` rows from `from`, flush them into a frame that a sync covers, and wait for the
/// end of the turn of the writer.
fn synced(run: &Run, from: u64, count: u64) {
    send(run, from, count, NOW);
    taken(run);
    shown(run, usize::try_from(count).unwrap());
    run.flush_until("the rows on the disk", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    settled(run);
}

/// Step the clock until the wait of `ticket` gives `Done`, then wait for the end of the turn of
/// the writer, with no flush asked.
fn until_done(run: &Run, ticket: Ticket) {
    let began = Instant::now();
    loop {
        match run.flow().wait_redaction(ticket, Duration::ZERO) {
            Outcome::Done(_) => break,
            Outcome::Unknown => panic!("{ticket:?} is unknown"),
            Outcome::Pending | Outcome::TimedOut => {}
        }
        assert!(began.elapsed() < PATIENCE, "the end of {ticket:?}");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    settled(run);
}

/// The rows of a frame count once a sync covers it, and not while they wait. Each frame that a
/// sync covers counts by its kind, as the files hold them. The gauge of the segments follows each
/// roll, the gauge of the bytes is the charge of the account, and each sync gives a sample of its
/// time. Each check comes once the writer ended its turn. Breaks: count every frame of the
/// snapshot at each sync; count one frame for each sync; report the account at no end of a
/// turn; give no sample for a sync that works.
#[test]
fn the_writer_counts_what_each_sync_covered() {
    let (run, handle) = recorded();
    settled(&run);
    let rows = telemetry::ROWS;
    let segments = telemetry::SEGMENTS;
    assert_eq!(value(&handle, segments), 1.0, "the report of the start");
    send(&run, 0, 30, NOW);
    taken(&run);
    shown(&run, 30);
    settled(&run);
    assert_eq!(value(&handle, rows), 0.0, "rows that wait count nothing");
    run.flush_until("the rows on the disk", |flow| {
        flow.snapshot().waiting().count() == 0
    });
    settled(&run);
    assert_eq!(value(&handle, rows), 30.0);
    synced(&run, 30, 12);
    assert_eq!(value(&handle, rows), 42.0);
    assert_eq!(run.ids_on_disk().len(), 42);
    let kinds = |kind: Kind| {
        let label = telemetry::kind_label(kind);
        value(
            &handle,
            &format!("{}{{kind=\"{label}\"}}", telemetry::FRAMES),
        )
    };
    assert_eq!(kinds(Kind::Rows), on_disk(&run, Kind::Rows) as f64);
    assert_eq!(kinds(Kind::Counts), on_disk(&run, Kind::Counts) as f64);
    assert_eq!(value(&handle, segments), 1.0);
    // Two rolls, each with the open of a segment.
    for (files, from) in [(2, 100), (3, 200)] {
        run.flow()
            .shared()
            .seal_before
            .lock()
            .unwrap()
            .push(Kind::Rows);
        synced(&run, from, 5);
        assert_eq!(frames(&run.telemetry()).len(), files);
        assert_eq!(value(&handle, segments), files as f64, "{files} files");
    }
    assert_eq!(
        kinds(Kind::Head),
        2.0,
        "the head of each segment that a roll opened"
    );
    assert_eq!(kinds(Kind::Rows), on_disk(&run, Kind::Rows) as f64);
    let account = run.account.as_ref().unwrap().usage();
    assert_eq!(value(&handle, telemetry::BYTES), account.bytes as f64);
    assert!(account.bytes > 0);
    let syncs = value(&handle, &format!("{}_count", telemetry::SYNC_SECONDS));
    assert!(syncs >= 4.0, "{syncs}");
}

/// A redaction rolls the open segment and writes its segments again in turns of its own, with no
/// flush: once the job rolled and holds before its end, and again once it is done, the gauges
/// give the segment files and the charge of the account as they stand, before any later flush.
/// It holds no break of its own: in this job the open of a segment or a sync follows each change,
/// so the tests of a roll outside a turn, of a prune and of the last drain hold the reports apart.
#[test]
fn the_gauges_follow_a_redaction_with_no_flush_after_it() {
    let (run, handle) = recorded();
    synced(&run, 0, 20);
    let files = frames(&run.telemetry()).len();
    assert_eq!(value(&handle, telemetry::SEGMENTS), files as f64);
    let ticket = run
        .flow()
        .redact(Column::Name, false, "admin", NOW + 3, PATIENCE)
        .unwrap();
    // The job rolls the open segment in a turn of its own, then holds before its end.
    let began = Instant::now();
    while frames(&run.telemetry()).len() == files {
        assert!(began.elapsed() < PATIENCE, "the roll of the job");
        run.step(Duration::from_millis(100));
        std::thread::sleep(Duration::from_millis(2));
    }
    settled(&run);
    let held = run.account.as_ref().unwrap().usage();
    assert_eq!(value(&handle, telemetry::SEGMENTS), held.segments as f64);
    assert_eq!(value(&handle, telemetry::BYTES), held.bytes as f64);
    run.flow()
        .shared()
        .redaction_hooks
        .let_finish
        .store(true, Ordering::Release);
    until_done(&run, ticket);
    let after = frames(&run.telemetry()).len();
    assert_ne!(after, files, "the job rolled the open segment");
    assert_eq!(value(&handle, telemetry::SEGMENTS), after as f64);
    let account = run.account.as_ref().unwrap().usage();
    assert_eq!(account.segments as usize, after);
    assert_eq!(value(&handle, telemetry::BYTES), account.bytes as f64);
}

/// A roll that the writer runs outside a turn, as a step of a redaction can, seals the open
/// segment and opens the next one: once the head of the next one is in, the gauges give the two
/// segment files and the charge of the account, with no end of a turn and no flush after it.
/// Break: report the account only after a sync and at a turn of the prune.
#[test]
fn the_gauges_follow_a_roll_outside_a_turn() {
    let (run, handle) = recorded();
    synced(&run, 0, 10);
    assert_eq!(value(&handle, telemetry::SEGMENTS), 1.0);
    let (answer, answered) = std::sync::mpsc::channel();
    *run.flow().shared().on_writer.lock().unwrap() = Some(Box::new(move |writer: &mut Writer| {
        let _ = answer.send(writer.roll(Rule::Size).is_ok());
    }));
    assert!(answered.recv_timeout(PATIENCE).unwrap(), "the roll");
    assert_eq!(frames(&run.telemetry()).len(), 2);
    let account = run.account.as_ref().unwrap().usage();
    assert_eq!(account.segments, 2);
    assert_eq!(value(&handle, telemetry::SEGMENTS), 2.0);
    assert_eq!(value(&handle, telemetry::BYTES), account.bytes as f64);
}

/// The number of syncs that the writer timed, from the page of `handle`.
fn syncs(handle: &PrometheusHandle) -> f64 {
    value(handle, &format!("{}_count", telemetry::SYNC_SECONDS))
}

/// A prune by the days of retention deletes segments as the last change of its turn, with no
/// segment opened after it: once the turn ends, before any later flush, the gauges give the
/// segment files and the charge of the account. Break: report the account at no end of a turn.
#[test]
fn the_gauges_follow_a_prune_that_ends_its_turn() {
    let (run, handle) = recorded_with(|run| {
        run.size_bound = 1;
        run.retention_days = 1;
    });
    for round in 0..4u64 {
        send(&run, round * 10, 3, NOW + i64::try_from(round).unwrap());
        taken(&run);
        shown(&run, 3);
        run.flush_until("the rows on the disk", |flow| {
            flow.snapshot().waiting().count() == 0
        });
    }
    settled(&run);
    let before = frames(&run.telemetry()).len();
    assert!(before >= 4, "{before} segments");
    assert_eq!(value(&handle, telemetry::SEGMENTS), before as f64);
    // Past the day of retention, with three hours for the seals of the rollups.
    run.step(Duration::from_millis(u64::try_from(3 * HOUR).unwrap()));
    run.clock.step_wall(40 * HOUR);
    run.flush_until("the prune", |_| {
        frames(&run.telemetry()).len() + 2 <= before
    });
    let timed = syncs(&handle);
    settled(&run);
    assert_eq!(syncs(&handle), timed, "no flush came after the prune");
    let account = run.account.as_ref().unwrap().usage();
    assert_eq!(account.segments as usize, frames(&run.telemetry()).len());
    assert_eq!(value(&handle, telemetry::SEGMENTS), account.segments as f64);
    assert_eq!(value(&handle, telemetry::BYTES), account.bytes as f64);
}

/// The drain of a stop is the last turn of the writer. On a file system with no `fallocate`, each
/// write of the segment is charged as it grows the file, so the drain of the rows that wait
/// changes the charge of the account, with no segment opened after it. After the stop, the gauge
/// gives that charge. Break: no report at the end of the drain.
#[test]
fn the_gauges_follow_the_last_drain_at_a_stop() {
    let (mut run, handle) = recorded_with(|run| {
        run.recorder.fail(
            crate::durable::Step::Allocate,
            "telemetry/log/2026/12/03/001.seg",
            rustix::io::Errno::OPNOTSUPP,
        );
    });
    synced(&run, 0, 10);
    let before = run.account.as_ref().unwrap().usage();
    assert_eq!(value(&handle, telemetry::BYTES), before.bytes as f64);
    // Names of random letters, so the frame of the drain takes many blocks.
    let feed = run.flow().feed();
    for _ in 0..200 {
        let name = format!("{}.{}.{}.example.", letters(), letters(), letters());
        feed.record_stamped(crate::flow::testing::row_named(NOW, &name));
    }
    taken(&run);
    shown(&run, 200);
    assert!(run.stop(), "the stop ended");
    let after = run.account.as_ref().unwrap().usage();
    assert_eq!(frames(&run.telemetry()).len(), 1, "no segment opened");
    assert!(
        after.bytes > before.bytes,
        "the drain grew the charge: {} then {}",
        before.bytes,
        after.bytes
    );
    assert_eq!(value(&handle, telemetry::BYTES), after.bytes as f64);
    assert_eq!(value(&handle, telemetry::SEGMENTS), after.segments as f64);
}
