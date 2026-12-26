//! What the task publishes, from its start to its end: the report, the gauge of each zone and the
//! counter of removed records, and the warnings once a day.

use tadoru_core::UnixSeconds;
use tadoru_core::{ExpiryBlocked, ExpiryReport, ExpiryTask};

use super::tasks::{
    holds, mark, noted, records_at, refused_cut, served, serving, serving_zones, stopped, submit,
    until,
};
use super::*;
use crate::aname::testing::Kept;

/// Freeze `example-test`, so the sweep passes over it.
fn freeze(manager: &config::ConfigManager) {
    manager
        .zones()
        .freeze(
            &id("example-test"),
            tadoru_core::CommandId::new("freeze").unwrap(),
            (
                tadoru_core::ChangeOrigin::Filesystem,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(160),
        )
        .unwrap();
}

/// The report that `sweeper` publishes.
fn report_of(sweeper: &Sweeper) -> Arc<arc_swap::ArcSwap<ExpiryReport>> {
    Arc::clone(&sweeper.report)
}

/// The reason of `example-test` in the report at `report`.
fn reason(report: &arc_swap::ArcSwap<ExpiryReport>) -> Option<ExpiryBlocked> {
    report
        .load()
        .zones
        .get("example-test")
        .and_then(|zone| zone.blocked)
}

/// The value of the series of `metric` with `labels` in the text of `rendered`, where it has one.
fn series(rendered: &str, metric: &str, labels: &str) -> Option<String> {
    let head = format!("{metric}{{{labels}}} ");
    rendered
        .lines()
        .find_map(|line| line.strip_prefix(&head).map(str::to_owned))
}

/// The lines of `kept` at WARN that hold `message`.
fn warned(kept: &Kept, message: &str) -> usize {
    kept.text()
        .lines()
        .filter(|line| line.contains("WARN") && line.contains(message))
        .count()
}

/// From start to stop: `Starting` before the first read, then `Running`, with the clock that holds
/// a record past its time as `clock`, the gauge of `clock` at 1 and one warning of the node; after
/// the resume the record goes, the reason ends, the gauge of `clock` goes to 0 and the counter
/// counts the record; and the stop leaves `Stopped` with no gauge at 1. Breaks: the gauge of the
/// reason before left at 1; the counter left out; the terminal publish left out.
#[tokio::test(start_paused = true)]
async fn the_report_and_the_gauges_follow_the_task_from_start_to_stop() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::RecordExpiry);
    let (sweeper, _counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    assert_eq!(report.load().task, ExpiryTask::Starting);
    // The first report, waited for by what it says rather than by time.
    until("the first report", || {
        report.load().task == ExpiryTask::Running && reason(&report).is_some()
    })
    .await;
    assert_eq!(reason(&report), Some(ExpiryBlocked::Clock));
    let rendered = metrics.render();
    let clock_series = r#"zone="example-test",reason="clock""#;
    assert_eq!(
        series(&rendered, "dns_record_expiry_blocked", clock_series).as_deref(),
        Some("1"),
        "{rendered}"
    );
    assert_eq!(warned(&kept, "the zone clock holds"), 1, "{}", kept.text());
    let resumed = {
        let clock = Arc::clone(&clock);
        tokio::task::spawn_blocking(move || clock.resume().map(|_| ()))
            .await
            .unwrap()
    };
    assert!(resumed.is_ok(), "{resumed:?}");
    until("the record leaves", || !holds(&live, "old")).await;
    until("the report after the sweep", || reason(&report).is_none()).await;
    let rendered = metrics.render();
    assert_eq!(
        series(&rendered, "dns_record_expiry_blocked", clock_series).as_deref(),
        Some("0"),
        "{rendered}"
    );
    assert_eq!(
        series(
            &rendered,
            "dns_records_expired_total",
            r#"zone="example-test""#
        )
        .as_deref(),
        Some("1"),
        "{rendered}"
    );
    stopped(running).await;
    assert_eq!(report.load().task, ExpiryTask::Stopped);
    assert!(
        !metrics
            .render()
            .lines()
            .any(|line| line.starts_with("dns_record_expiry_blocked") && line.ends_with(" 1")),
        "{}",
        metrics.render()
    );
}

/// An abort before the first poll of the task still publishes its end, `Failed`: the watch is made
/// before the spawn and moves into the task.
#[tokio::test(start_paused = true)]
async fn an_abort_before_the_first_poll_publishes_the_end() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let report = report_of(&sweeper);
    let (stop, task) = super::super::start(sweeper).parts_for_tests();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(reads(&counts), 0);
    assert_eq!(report.load().task, ExpiryTask::Failed);
    // The report holds no zone, and the zone is due all the same: health reads the live zones, so
    // it says that the task ended, with the restart.
    assert!(report.load().zones.is_empty());
    let timed = api::expiry::timed_zones(live.snapshot().zones.iter());
    let health = api::expiry::health_of(Some(&report.load()), Some(&clock.snapshot()), timed)
        .expect("health names the ended task");
    let ended = health.clock.expect("the clock part");
    assert_eq!(ended.state, api::expiry::ZoneClockState::Ended);
    assert!(
        ended.way_out.contains("restart the server"),
        "{}",
        ended.way_out
    );
    drop(stop);
}

/// An abort after a report leaves `Failed`, and each zone with a group past its time held by the
/// clock, since no sweep runs in this run. The zone is held by a state first, so the reason changes
/// at the end.
#[tokio::test(start_paused = true)]
async fn an_abort_after_a_report_holds_the_zones_past_their_time() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    freeze(&manager);
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let report = report_of(&sweeper);
    let (stop, task) = super::super::start(sweeper).parts_for_tests();
    until("the first read", || reads(&counts) == 1).await;
    until("the report", || reason(&report).is_some()).await;
    assert!(matches!(reason(&report), Some(ExpiryBlocked::State(_))));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(report.load().task, ExpiryTask::Failed);
    assert_eq!(reason(&report), Some(ExpiryBlocked::Clock));
    drop(stop);
}

/// A panic of the task publishes `Failed` on its unwind, and a clock that a panic broke ends the
/// task with `Failed` too, each zone past its time held by the clock.
#[tokio::test(start_paused = true)]
async fn a_panic_and_a_broken_clock_publish_the_end() {
    // A panic of the task itself, at its second look.
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    freeze(&manager);
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut panicking, _counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    panicking.after_seen = Some(Arc::new(|loops| {
        assert!(loops == 0, "a panic of the task of a test");
    }));
    let report = report_of(&panicking);
    let (stop, task) = super::super::start(panicking).parts_for_tests();
    // The first report with its zone, not the count of reads, which moves before the read runs.
    until("the first report", || reason(&report).is_some()).await;
    // A tick wakes the task for its second look.
    host.pass(Duration::from_secs(1)).await;
    let ticking = Arc::clone(&clock);
    tokio::task::spawn_blocking(move || ticking.tick().map(|_| ()))
        .await
        .unwrap()
        .unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the task ends at its panic");
    assert!(ended.unwrap_err().is_panic());
    assert_eq!(report.load().task, ExpiryTask::Failed);
    assert_eq!(reason(&report), Some(ExpiryBlocked::Clock));
    drop(stop);

    // A broken clock.
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    freeze(&manager);
    let clock_dir = tempfile::tempdir().unwrap();
    let (started, _) = ZoneClock::start(clock_dir.path(), host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    let panics = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&panics);
    let clock = Arc::new(SharedClock::new(
        started,
        move || {
            assert!(
                !panicking.load(Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(sampler.reading())
        },
        |_| tadoru_core::Clock::Synchronized,
    ));
    let (mut sweeper, _counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    // A slow read before its sample: the count of reads moves before the read runs, so the test
    // waits for the report, not for the count, before it arms the panic.
    sweeper.before_read = Some(Arc::new(|| std::thread::sleep(Duration::from_millis(200))));
    let report = report_of(&sweeper);
    let (stop, task) = super::super::start(sweeper).parts_for_tests();
    // The first report with its zone, not the count of reads, which moves before the read runs.
    until("the first report", || reason(&report).is_some()).await;
    panics.store(true, Ordering::SeqCst);
    let ticked = {
        let clock = Arc::clone(&clock);
        tokio::task::spawn_blocking(move || clock.tick().map(|_| ())).await
    };
    assert!(ticked.is_err(), "the tick panicked");
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("the task ends at a broken clock")
        .unwrap();
    assert_eq!(report.load().task, ExpiryTask::Failed);
    assert_eq!(reason(&report), Some(ExpiryBlocked::Clock));
    assert!(clock.snapshot().broken, "the snapshot says the clock broke");
    drop(stop);
}

/// A sweep that fails at each try warns once in the day, though it is tried again many times, and
/// again after the day; its report says `failed` with the time of the retry. The journal of the
/// zone fails through a hook that a build with debug assertions alone holds. Break: the limiter
/// left out, and the warning comes at each try.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_sweep_that_keeps_failing_warns_once_a_day() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    sweeper.before_sweep = Some(Arc::new(|_| {
        zone_store::journal::fail_next_new_journal_for_tests()
    }));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    until("the first try", || sweeps(&counts) == 1).await;
    until("the report of the failure", || {
        reason(&report) == Some(ExpiryBlocked::Failed)
    })
    .await;
    assert!(report.load().zones["example-test"].retry_at.is_some());
    // Six hours of retries, each a minute or more apart.
    for _ in 0..360 {
        host.pass(Duration::from_secs(60)).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(sweeps(&counts) > 3, "{}", sweeps(&counts));
    assert!(holds(&live, "old"));
    let failures = || warned(&kept, "an expiry sweep failed");
    assert_eq!(failures(), 1, "{}", kept.text());
    for _ in 0..(18 * 60 + 5) {
        host.pass(Duration::from_secs(60)).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(failures(), 2, "{}", kept.text());
    stopped(running).await;
}

/// What the route reads is what the scheduler saw: a rule refuses the sweep of a timed NS whose DS
/// has no time, and the row of the zone, read as the route reads it from the zone that it serves
/// and its version, gives `rule` with the retry an hour on, the health report lists the zone, and
/// the gauge of `rule` reads 1. A fix of the zone moves its version, so the row gives no reason of
/// the zone before, though the task has not looked yet; the record then leaves, and the gauge of
/// `rule` goes to 0.
#[tokio::test(start_paused = true)]
async fn the_route_reads_what_the_scheduler_saw() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    let (_dir, manager, live) = serving(&refused_cut());
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    until("the refused sweep", || sweeps(&counts) == 1).await;
    until("the report of the refusal", || {
        reason(&report) == Some(ExpiryBlocked::Rule)
    })
    .await;
    let id = id("example-test");
    let row = |now: i64| {
        let version = manager
            .zones()
            .zone_view()
            .and_then(|view| view.records_version(&id));
        api::expiry::row_of(
            &served(&live),
            version.as_deref(),
            Some(&report.load()),
            tadoru_core::UnixSeconds::new(now),
        )
    };
    let now = i64::try_from(T).unwrap();
    let json = serde_json::to_value(row(now)).unwrap();
    assert_eq!(json["blocked"], "rule", "{json}");
    assert_eq!(json["next_at"], now - 5, "{json}");
    let retry = json["retry_at"].as_i64().unwrap();
    assert!((now + 3_599..=now + 3_601).contains(&retry), "{json}");
    let health = api::expiry::health_of(Some(&report.load()), Some(&clock.snapshot()), true);
    let health = serde_json::to_value(health).unwrap();
    assert_eq!(health["zones"][0]["zone"], "example-test", "{health}");
    assert_eq!(health["zones"][0]["blocked"], "rule", "{health}");
    let rule = r#"zone="example-test",reason="rule""#;
    assert_eq!(
        series(&metrics.render(), "dns_record_expiry_blocked", rule).as_deref(),
        Some("1")
    );
    submit(
        &manager,
        "fix",
        records_at(2, &format!("sec IN NS ns.example.test. {}\n", mark(T - 5))),
    );
    assert_eq!(row(now).blocked, None, "a reason of the zone before");
    until("the record leaves after the fix", || !holds(&live, "sec")).await;
    until("the report after the fix", || reason(&report).is_none()).await;
    assert_eq!(
        series(&metrics.render(), "dns_record_expiry_blocked", rule).as_deref(),
        Some("0")
    );
    stopped(running).await;
}

/// Each outcome shows before the later zones of the round run: a rule refuses the sweep of
/// `a-test`, and the sweep of `b-test`, due after it, waits at a rendezvous while the test reads
/// the report. Break: no publish after an outcome, and the report still says nothing of `a-test`
/// there.
#[tokio::test(start_paused = true)]
async fn each_outcome_shows_before_the_next_zone_of_the_round() {
    let cut = format!(
        "sec IN NS ns.example.test. {}\n\
         sec IN DS 12345 13 2 \
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        mark(T - 10)
    );
    let old = format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5));
    let (_dir, manager, live) = serving_zones(&[("a", &cut), ("b", &old)]);
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, _counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let (entered, at_rendezvous) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(Mutex::new(released));
    sweeper.before_sweep = Some(Arc::new(move |id| {
        if id.as_str() == "b-test" {
            let _ = entered.send(());
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30));
        }
    }));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    tokio::task::spawn_blocking(move || at_rendezvous.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the sweep of b-test starts");
    let held = report.load();
    assert_eq!(
        held.zones["a-test"].blocked,
        Some(ExpiryBlocked::Rule),
        "{held:?}"
    );
    release.send(()).unwrap();
    until("b-test swept", || {
        reason(&report).is_none() && !holds_b(&live)
    })
    .await;
    stopped(running).await;
}

/// Whether `live` still serves `old.b.test`.
fn holds_b(live: &settings::Live) -> bool {
    let name = dns_proto::Name::from_text("old.b.test").unwrap();
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "b-test")
        .is_some_and(|zone| zone.holds().any(|record| record.name == name))
}

/// A publish between the read of the zones and the read of their versions leaves the report with no
/// version, so the route shows no reason of records that the scheduler did not read; the next look
/// gives the version and the reason again. Break: the versions from a view of another snapshot, and
/// the route shows the reason at once.
#[tokio::test(start_paused = true)]
async fn a_publish_between_the_reads_leaves_no_version() {
    let (_dir, manager, live) = serving(&refused_cut());
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    // At the second read, the one right after the refused sweep, a hand edit lands between the
    // zones and their versions.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let changing = Arc::clone(&manager);
    sweeper.between_reads = Some(Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            submit(&changing, "between", records_at(2, &refused_cut()));
        }
    }));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    // The read with no version keeps the refusal, because the zones it took are those before the
    // edit, and it holds until the wake of the edit, a second of the runtime later at the soonest.
    until("the report with no version", || {
        reason(&report) == Some(ExpiryBlocked::Rule)
            && report.load().zones["example-test"].version.is_none()
    })
    .await;
    let id = id("example-test");
    let row = || {
        let version = manager
            .zones()
            .zone_view()
            .and_then(|view| view.records_version(&id));
        api::expiry::row_of(
            &served(&live),
            version.as_deref(),
            Some(&report.load()),
            tadoru_core::UnixSeconds::new(i64::try_from(T).unwrap()),
        )
    };
    assert_eq!(row().blocked, None, "no version, no reason");
    until("the report with a version", || {
        report.load().zones["example-test"].version.is_some()
    })
    .await;
    until("the refusal of the edited zone", || {
        row().blocked == Some(api::expiry::BlockedReason::Rule)
    })
    .await;
    assert_eq!(served(&live).soa().serial, 2);
    assert!(reads(&counts) >= 3);
    stopped(running).await;
}

/// A comment alone keeps the serial and the wait of a refusal, and moves the version of the
/// records: the route gives no reason of the records before the note, until the task looks again,
/// and then the reason again.
#[tokio::test(start_paused = true)]
async fn a_comment_moves_the_version_and_the_reason_follows_it() {
    let (_dir, manager, live) = serving(&refused_cut());
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    until("the refused sweep", || sweeps(&counts) == 1).await;
    until("the report of the refusal", || {
        reason(&report) == Some(ExpiryBlocked::Rule)
    })
    .await;
    let id = id("example-test");
    let now = i64::try_from(T).unwrap();
    let row = |now: i64| {
        let version = manager
            .zones()
            .zone_view()
            .and_then(|view| view.records_version(&id));
        api::expiry::row_of(
            &served(&live),
            version.as_deref(),
            Some(&report.load()),
            tadoru_core::UnixSeconds::new(now),
        )
    };
    assert_eq!(row(now).blocked, Some(api::expiry::BlockedReason::Rule));
    // A comment alone keeps the serial and the wait of the refusal, and moves the version: the
    // route gives no reason of the records before, until the task looks again, and then the reason
    // again.
    let before = manager
        .zones()
        .zone_view()
        .and_then(|view| view.records_version(&id))
        .unwrap();
    noted(
        &manager,
        &live,
        "c1",
        dns_proto::RecordType::NS,
        (
            zone::NoteField::Set(String::from("one")),
            zone::NoteField::Keep,
        ),
    )
    .await;
    let after_note = manager
        .zones()
        .zone_view()
        .and_then(|view| view.records_version(&id))
        .unwrap();
    assert_ne!(before, after_note, "a comment moves the version");
    assert_eq!(served(&live).soa().serial, 1, "and keeps the serial");
    // The note waits on the blocking pool, so the paused time stood still and the task did not
    // look again yet.
    assert_eq!(
        report.load().zones["example-test"].version.as_deref(),
        Some(before.as_str())
    );
    assert_eq!(
        row(now).blocked,
        None,
        "a reason of the records before the note"
    );
    until("the report of the noted zone", || {
        report.load().zones["example-test"].version.as_deref() == Some(after_note.as_str())
    })
    .await;
    assert_eq!(row(now).blocked, Some(api::expiry::BlockedReason::Rule));
    assert_eq!(sweeps(&counts), 1, "a comment ends no wait");
    stopped(running).await;
}

/// A writer outcome keeps the version of the read only where it judged the records of that read: at
/// v1 a record is past its time, and right before the writer a hand edit publishes v2, whose cut a
/// rule refuses. The refusal is of v2, so a route that still serves v1 gets no reason; once the
/// task looks at v2, the route of v2 gets `rule`. Break: the version of the read kept for the
/// outcome, and the v1 row reads `rule`.
#[tokio::test(start_paused = true)]
async fn a_refusal_of_newer_records_gives_no_reason_to_the_older_version() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let id = id("example-test");
    let older = served(&live);
    let v1 = manager
        .zones()
        .zone_view()
        .and_then(|view| view.records_version(&id))
        .unwrap();
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    // The edit lands on the thread of the writer, after the read and before the writer runs.
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let editing = Arc::clone(&manager);
    sweeper.before_sweep = Some(Arc::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            submit(&editing, "edit", records_at(2, &refused_cut()));
        }
    }));
    // The second read, right after the publish of the outcome, waits at a rendezvous, so the
    // test reads that publish and not the next one.
    let (entered, at_rendezvous) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = Arc::new(Mutex::new(released));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    sweeper.between_reads = Some(Arc::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            let _ = entered.send(());
            let _ = released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30));
        }
    }));
    let report = report_of(&sweeper);
    let running = super::super::start(sweeper);
    tokio::task::spawn_blocking(move || at_rendezvous.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the read after the outcome starts");
    assert_eq!(
        reason(&report),
        Some(ExpiryBlocked::Rule),
        "the publish of the outcome"
    );
    let now = i64::try_from(T).unwrap();
    let held = report.load();
    assert_ne!(
        held.zones["example-test"].version.as_deref(),
        Some(v1.as_str()),
        "{held:?}"
    );
    let row = api::expiry::row_of(
        &older,
        Some(&v1),
        Some(&held),
        tadoru_core::UnixSeconds::new(now),
    );
    assert_eq!(row.blocked, None, "a reason of v2 on the row of v1");
    release.send(()).unwrap();
    let current = || {
        let version = manager
            .zones()
            .zone_view()
            .and_then(|view| view.records_version(&id));
        api::expiry::row_of(
            &served(&live),
            version.as_deref(),
            Some(&report.load()),
            tadoru_core::UnixSeconds::new(now),
        )
    };
    until("the refusal of v2 with its version", || {
        current().blocked == Some(api::expiry::BlockedReason::Rule)
    })
    .await;
    assert!(sweeps(&counts) >= 2, "v2 was swept again at its own read");
    stopped(running).await;
}
