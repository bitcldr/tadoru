//! The task of the expiry sweep on paused time, with a fake host under the zone clock and a real
//! manager over a zone of `record_expiry`.

use super::*;
use tadoru_core::UnixSeconds;

/// The `zone.toml` of `label.test` with `record_expiry`, and no rule of an update.
fn meta(label: &str) -> String {
    format!("name = \"{label}.test\"\nkind = \"primary\"\nrecord_expiry = true\n")
}

/// The SOA at `serial`, the NS and its address of `label.test`.
fn apex(label: &str, serial: u32) -> String {
    format!(
        "$TTL 300\n\
         @  IN SOA ns.{label}.test. admin.{label}.test. ( {serial} 3600 600 604800 300 )\n\
         @  IN NS  ns.{label}.test.\n\
         ns IN A   192.0.2.1\n"
    )
}

/// The longest a test waits for the task, in the time of the runtime.
const DEADLINE: Duration = Duration::from_secs(3_600);

/// The text of a time `seconds` since 1970, as a mark writes it.
pub(super) fn mark(seconds: u64) -> String {
    let datetime = file_io::moment::to_datetime(at(seconds));
    format!(";expires={datetime}")
}

/// A manager in `dir` serving `example-test` with `records` after the apex, published into the
/// live set that it gives.
pub(super) fn serving(
    records: &str,
) -> (
    tempfile::TempDir,
    Arc<config::ConfigManager>,
    Arc<settings::Live>,
) {
    serving_zones(&[("example", records)])
}

/// [`serving`] with a zone `label-test` at `label.test` for each label, with its records.
pub(super) fn serving_zones(
    zones: &[(&str, &str)],
) -> (
    tempfile::TempDir,
    Arc<config::ConfigManager>,
    Arc<settings::Live>,
) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let live = Arc::new(settings::Live::starting());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&live));
    let mut files = Vec::new();
    for (label, records) in zones {
        let file = |name: &str, content: String| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/{label}-test/{name}")),
            content,
        };
        files.push(file("zone.toml", meta(label)));
        files.push(file("records.zone", format!("{}{records}", apex(label, 1))));
    }
    submit(&manager, "timed", config::Payload::Batch(files));
    (dir, Arc::new(manager), live)
}

/// Submit `payload` as the command `name`, as an edit of the files does.
pub(super) fn submit(manager: &config::ConfigManager, name: &str, payload: config::Payload) {
    manager
        .submit(
            config::Command {
                id: tadoru_core::CommandId::new(name).unwrap(),
                origin: tadoru_core::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload,
            },
            UnixSeconds::new(150),
        )
        .unwrap();
}

/// The records of `example-test` as a hand edit writes them, at `serial`.
pub(super) fn records_at(serial: u32, records: &str) -> config::Payload {
    config::Payload::ReplaceFile {
        path: std::path::PathBuf::from("zones/example-test/records.zone"),
        content: format!("{}{records}", apex("example", serial)),
    }
}

/// Whether `live` serves `label.example.test`, served or turned off.
pub(super) fn holds(live: &settings::Live, label: &str) -> bool {
    holds_in(live, "example", label)
}

/// Whether `live` serves `label.zone.test` in the zone `zone-test`, served or turned off.
fn holds_in(live: &settings::Live, zone: &str, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.{zone}.test")).unwrap();
    let id = format!("{zone}-test");
    live.load()
        .zones
        .iter()
        .find(|held| held.id().as_str() == id)
        .is_some_and(|zone| {
            zone.holds().any(|record| record.name == name)
                || zone.turned_off().iter().any(|record| record.name == name)
        })
}

/// The journal of `example-test` under `dir`.
fn journal(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path()
        .join("state")
        .join("zones")
        .join("example-test")
        .join(zone_store::journal::FILE)
}

/// Let the task run until `done` holds, in steps of 10 ms of the runtime, for [`DEADLINE`] at most.
/// Gives the time it took.
pub(super) async fn until(what: &str, done: impl Fn() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < DEADLINE, "{what}: no end");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    start.elapsed()
}

/// The stop of `running`, which must end within a minute of the runtime.
pub(super) async fn stopped(running: super::super::task::Running) {
    tokio::time::timeout(Duration::from_secs(60), running.stop())
        .await
        .expect("the task stops within a minute");
}

/// A record leaves within a second of its time, with no tick and no publish between, and the
/// journal holds its frame. The record is due two seconds after the start.
#[tokio::test(start_paused = true)]
async fn a_record_leaves_within_a_second_of_its_time() {
    let (dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 2)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the first read", || reads(&counts) == 1).await;
    host.pass(Duration::from_millis(1_900)).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(reads(&counts), 1, "no wake before the time of the record");
    assert!(holds(&live, "old"), "not before its time");
    assert_eq!(sweeps(&counts), 0);
    host.pass(Duration::from_millis(100)).await;
    let took = until("the record leaves", || !holds(&live, "old")).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(journal(&dir).exists());
    assert_eq!(sweeps(&counts), 1);
    stopped(running).await;
}

/// A failed sweep with a past record tries again once after one minute, with no try between. The
/// first journal of the zone fails on the thread of the writer, through a hook that a build with
/// debug assertions alone holds.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_failed_sweep_tries_again_once_after_a_minute() {
    let (dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let arming = Arc::clone(&armed);
    sweeper.before_sweep = Some(Arc::new(move |_| {
        if arming.swap(false, Ordering::SeqCst) {
            zone_store::journal::fail_next_new_journal_for_tests();
        }
    }));
    let running = super::super::start(sweeper);
    until("the first try", || sweeps(&counts) == 1).await;
    // The first try failed: nothing left the zone, and no journal was made.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(holds(&live, "old"));
    assert!(!journal(&dir).exists());
    host.pass(Duration::from_secs(59)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(sweeps(&counts), 1, "no try before the minute");
    host.pass(Duration::from_secs(1)).await;
    until("the second try", || !holds(&live, "old")).await;
    assert_eq!(sweeps(&counts), 2);
    assert!(journal(&dir).exists());
    stopped(running).await;
}

/// A frozen zone with a past time and no publish wakes the task once a tick, and sweeps nothing;
/// its record goes after the thaw (the task line).
#[tokio::test(start_paused = true)]
async fn a_frozen_zone_wakes_the_task_once_a_tick_and_its_record_goes_after_the_thaw() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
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
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let ticking = tokio::spawn(crate::zone_clock::ticks(
        Arc::clone(&clock),
        crate::zone_clock::EVERY,
    ));
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the first read", || reads(&counts) == 1).await;
    for tick in 1..=3 {
        host.pass(crate::zone_clock::EVERY).await;
        until("the read of a tick", || reads(&counts) == 1 + tick).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(reads(&counts), 1 + tick, "one read a tick");
    }
    assert_eq!(sweeps(&counts), 0);
    assert!(holds(&live, "old"));
    manager
        .zones()
        .thaw(
            &id("example-test"),
            tadoru_core::CommandId::new("thaw").unwrap(),
            (
                tadoru_core::ChangeOrigin::Filesystem,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(170),
            config::ThawSerial::AsWritten,
        )
        .unwrap();
    until("the record leaves after the thaw", || !holds(&live, "old")).await;
    stopped(running).await;
    ticking.abort();
}

/// At a start after a stop of ten minutes, a record due before the outage leaves at once, and one
/// due inside it stays until the quiet hour of `Synchronized` ends the outage at a tick.
#[tokio::test(start_paused = true)]
async fn a_record_inside_the_outage_waits_for_its_end_and_one_before_it_goes() {
    let (_dir, manager, live) = serving(&format!(
        "before 60 IN A 192.0.2.10 {}\ninside 60 IN A 192.0.2.11 {}\n",
        mark(T - 60),
        mark(T + 300)
    ));
    let clock_dir = tempfile::tempdir().unwrap();
    // The last run: its clock stops at T, which its file keeps.
    let host = Host::at(T);
    clock_on(clock_dir.path(), &host, Reliance::Nothing)
        .stop()
        .unwrap()
        .unwrap();
    // The start, ten minutes later.
    let host = Host::at(T + 600);
    let clock = clock_on(clock_dir.path(), &host, Reliance::RecordExpiry);
    let ticking = tokio::spawn(crate::zone_clock::ticks(
        Arc::clone(&clock),
        crate::zone_clock::EVERY,
    ));
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the record before the outage leaves", || {
        !holds(&live, "before")
    })
    .await;
    assert!(holds(&live, "inside"), "it waits for the end of the outage");
    for _ in 0..59 {
        host.pass(crate::zone_clock::EVERY).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(holds(&live, "inside"), "before the quiet hour");
    host.pass(crate::zone_clock::EVERY * 2).await;
    until("the record inside the outage leaves", || {
        !holds(&live, "inside")
    })
    .await;
    assert_eq!(sweeps(&counts), 2);
    stopped(running).await;
    ticking.abort();
}

/// A step of the wall clock during a long sleep is seen at the next tick: the clock holds, and no
/// sweep runs at the time of the record (the task line).
#[tokio::test(start_paused = true)]
async fn a_step_during_a_long_sleep_is_seen_at_the_next_tick() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 1_800)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let ticking = tokio::spawn(crate::zone_clock::ticks(
        Arc::clone(&clock),
        crate::zone_clock::EVERY,
    ));
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the first read", || reads(&counts) == 1).await;
    host.pass(Duration::from_secs(30)).await;
    host.step(Duration::from_secs(600));
    host.pass(Duration::from_secs(30)).await;
    // The tick wakes the task, rather than the timer of the record half an hour later.
    let took = until("the read of the tick", || reads(&counts) == 2).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert_eq!(clock.held(), Some(true));
    // The time of the record passes while the clock holds, which a quiet hour from the step ends.
    for _ in 0..40 {
        host.pass(crate::zone_clock::EVERY).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(sweeps(&counts), 0);
    assert!(holds(&live, "old"));
    stopped(running).await;
    ticking.abort();
}

/// A busy queue holds a due sweep for 10 minutes at most, and then it goes.
#[tokio::test(start_paused = true)]
async fn a_busy_queue_holds_a_due_sweep_for_ten_minutes() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| true));
    let running = super::super::start(sweeper);
    host.pass(GIVE_WAY - Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(sweeps(&counts), 0);
    assert!(holds(&live, "old"));
    host.pass(Duration::from_secs(3)).await;
    until("the sweep after the ten minutes", || !holds(&live, "old")).await;
    stopped(running).await;
}

/// The stop during a sweep returns once the sweep has returned, and no second zone starts after it.
/// The sweep of the first zone waits at a barrier in its blocking closure.
#[tokio::test(start_paused = true)]
async fn the_stop_waits_for_the_sweep_in_flight_and_starts_no_other() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let (entered, in_sweep) = std::sync::mpsc::channel();
    let (release, go) = std::sync::mpsc::channel::<()>();
    let go = Mutex::new(go);
    sweeper.before_sweep = Some(Arc::new(move |_| {
        entered.send(()).unwrap();
        go.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
    }));
    let running = super::super::start(sweeper);
    tokio::task::spawn_blocking(move || in_sweep.recv_timeout(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    let stopping = tokio::spawn(stopped(running));
    // The paused clock does not move while the sweep holds its blocking thread, so the test
    // yields rather than sleeps.
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!stopping.is_finished(), "the stop waits for the sweep");
    release.send(()).unwrap();
    stopping.await.unwrap();
    assert_eq!(sweeps(&counts), 1);
    assert!(!holds(&live, "old"), "the sweep in flight ends");
}

/// A clock that a panic broke ends the task: every zone is parked behind a timer a day ahead, a
/// tick panics, and the task reads the clock once more and ends, while its stop stays alive.
#[tokio::test(start_paused = true)]
async fn the_task_ends_at_a_broken_clock() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 99_999)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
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
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let (stop, task) = super::super::start(sweeper).parts_for_tests();
    until("the first read", || reads(&counts) == 1).await;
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
    assert_eq!(reads(&counts), 2, "it read the broken clock");
    assert_eq!(sweeps(&counts), 0);
    drop(stop);
}

/// A resume of a held clock wakes the task, which sweeps the record that the hold kept, with no
/// tick between. The clock of a lost file holds until the resume.
#[tokio::test(start_paused = true)]
async fn a_resume_of_the_clock_wakes_the_task() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::RecordExpiry);
    assert_eq!(clock.held(), Some(true));
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the first read", || reads(&counts) == 1).await;
    host.pass(Duration::from_secs(30)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(holds(&live, "old"), "the clock holds");
    let resumed = {
        let clock = Arc::clone(&clock);
        tokio::task::spawn_blocking(move || clock.resume().map(|_| ()))
            .await
            .unwrap()
    };
    assert!(resumed.is_ok(), "{resumed:?}");
    let took = until("the record leaves after the resume", || {
        !holds(&live, "old")
    })
    .await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    stopped(running).await;
}

/// A stop sent before the task reads anything ends it with no read and no sweep.
#[tokio::test(start_paused = true)]
async fn a_stop_before_the_first_read_ends_the_task() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    stopped(running).await;
    assert_eq!((reads(&counts), sweeps(&counts)), (0, 0));
    assert!(holds(&live, "old"));
}

/// A publish during a round is not lost: the sweep of a record finds nothing, because a hand edit
/// moved its time five seconds on right before the writer, and the record still leaves at its new
/// time, with no tick between. The test waits for the edit and for the outcome `Nothing` before the
/// time moves.
#[tokio::test(start_paused = true)]
async fn a_publish_during_a_round_wakes_the_zone_that_waits() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let editing = Arc::clone(&manager);
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let edited = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let marking = Arc::clone(&edited);
    sweeper.before_sweep = Some(Arc::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            submit(
                &editing,
                "later",
                records_at(2, &format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 5))),
            );
            marking.store(true, Ordering::SeqCst);
        }
    }));
    let running = super::super::start(sweeper);
    until("the first outcome", || {
        !counts.outcomes.lock().unwrap().is_empty()
    })
    .await;
    assert!(edited.load(Ordering::SeqCst));
    assert_eq!(*counts.outcomes.lock().unwrap(), [ExpiryOutcome::Nothing]);
    assert!(holds(&live, "old"), "its new time is to come");
    host.pass(Duration::from_secs(5)).await;
    let took = until("the record leaves at its new time", || !holds(&live, "old")).await;
    assert!(took < Duration::from_secs(2), "{took:?}");
    stopped(running).await;
}

/// A publish right after the task took its counts wakes it again, so a zone that waits for an event
/// is looked at again with no tick between. The writer finds the gate wrong where the read found it
/// set, so the zone waits; the gate is set again, and a publish lands right after the counts of the
/// next loop. The control of the order: the publish lands after the count of the zones was taken,
/// which a count read before the mark would lose.
#[tokio::test(start_paused = true)]
async fn a_publish_after_the_counts_wakes_the_task_again() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let wrong = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (started, _) = ZoneClock::start(clock_dir.path(), host.reading(), Reliance::Nothing);
    let (sampler, judging) = (host.clone(), Arc::clone(&wrong));
    let clock = Arc::new(SharedClock::new(
        started,
        move || Sample::Coherent(sampler.reading()),
        move |_| match judging.load(Ordering::SeqCst) {
            true => tadoru_core::Clock::Wrong,
            false => tadoru_core::Clock::Synchronized,
        },
    ));
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let gate = Arc::clone(&wrong);
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    sweeper.before_sweep = Some(Arc::new(move |_| {
        if first.swap(false, Ordering::SeqCst) {
            gate.store(true, Ordering::SeqCst);
        }
    }));
    let (publishing, gate) = (Arc::clone(&live), Arc::clone(&wrong));
    sweeper.after_seen = Some(Arc::new(move |loops| {
        // The loop after the round of the sweep that the gate blocked.
        if loops == 1 {
            gate.store(false, Ordering::SeqCst);
            let zones = Arc::clone(&publishing.snapshot().zones);
            publishing.publish_zones(zones, |_| {});
        }
    }));
    let running = super::super::start(sweeper);
    let took = until("the record leaves", || !holds(&live, "old")).await;
    assert!(took < Duration::from_secs(3), "{took:?}");
    let outcomes = counts.outcomes.lock().unwrap().clone();
    assert!(
        matches!(
            outcomes.first(),
            Some(ExpiryOutcome::Blocked(config::ClockBlock::Gate(_)))
        ),
        "{outcomes:?}"
    );
    stopped(running).await;
}

/// The refused cut of the record-command tests: a timed NS whose DS has no time.
pub(super) fn refused_cut() -> String {
    format!(
        "sec IN NS ns.example.test. {}\n\
         sec IN DS 12345 13 2 \
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        mark(T - 5)
    )
}

/// The zone `example-test` that `live` serves.
pub(super) fn served(live: &settings::Live) -> zone::Zone {
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .unwrap()
        .clone()
}

/// A change of records of `example-test` through the record command of the API, under `key`, that
/// sets the notes of the record of `owner` of type `kind` with `comment` and `expires_at`. It runs
/// on a thread of its own, and the test waits for its answer 30 s at most, so a command that stalls
/// fails the test and leaves no blocking task for the end of the runtime.
pub(super) async fn noted(
    manager: &Arc<config::ConfigManager>,
    live: &settings::Live,
    key: &str,
    kind: dns_proto::RecordType,
    (comment, expires_at): (zone::NoteField<String>, zone::NoteField<u64>),
) {
    let record = served(live)
        .holds()
        .find(|record| record.record_type() == kind)
        .unwrap()
        .clone();
    let lists = zone::Lists {
        notes: vec![zone::Note {
            item: zone::Item::new(record.name.clone(), record.rdata.clone()),
            comment,
            expires_at,
        }],
        ..zone::Lists::default()
    };
    let submission = config::command::record_change::RecordSubmission::new(
        id("example-test"),
        config::command::record_change::CallerId::new("acct-1").unwrap(),
        &config::command::record_change::IdempotencyKey::new(key).unwrap(),
        lists,
        None,
        (
            String::from("op"),
            tadoru_core::rights::Authority::Socket,
            tadoru_core::Acting::server(),
        ),
        config::command::record_change::QuotaScope::Shared,
    )
    .unwrap();
    let (answered, answer) = std::sync::mpsc::channel();
    let changing = Arc::clone(manager);
    std::thread::spawn(move || {
        let changed = changing.zones().submit_record_change(
            &submission,
            &|| UnixSeconds::new(200),
            &|| true,
            &|| UnixSeconds::new(200),
        );
        let _ = answered.send(changed);
    });
    let changed = tokio::task::spawn_blocking(move || answer.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("the record command answers within 30 s");
    assert!(
        matches!(
            changed,
            config::command::record_submit::RecordChangeOutcome::Answered(_)
        ),
        "{changed:?}"
    );
}

/// An expiry time that a change of records gives a DS lets the timed NS of its cut go, at once: the
/// change keeps the serial and the next due time of the zone, and its expiry times end the wait of
/// the refusal. The change goes through the record command of the API. The sweep after it waits at
/// a barrier while the test reads the zone that the change left.
#[tokio::test(start_paused = true)]
async fn an_expiry_time_that_the_record_command_gives_ends_the_wait_of_a_refusal() {
    let (_dir, manager, live) = serving(&refused_cut());
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let entering = Arc::clone(&entered);
    let (release, go) = std::sync::mpsc::channel::<()>();
    let go = Mutex::new(go);
    let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    sweeper.before_sweep = Some(Arc::new(move |_| {
        if tries.fetch_add(1, Ordering::SeqCst) == 1 {
            entering.store(true, Ordering::SeqCst);
            go.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        }
    }));
    let running = super::super::start(sweeper);
    until("the refused sweep", || {
        !counts.outcomes.lock().unwrap().is_empty()
    })
    .await;
    assert!(
        matches!(
            counts.outcomes.lock().unwrap().first(),
            Some(ExpiryOutcome::Refused { .. })
        ),
        "{:?}",
        counts.outcomes.lock().unwrap()
    );
    let before = served(&live);
    noted(
        &manager,
        &live,
        "k1",
        dns_proto::RecordType::DS,
        (zone::NoteField::Keep, zone::NoteField::Set(T - 6)),
    )
    .await;
    // The read that the publish of the change causes comes a second later. The paused clock does
    // not move while the sweep holds its blocking thread at the barrier, so the test moves it by
    // hand and waits for the barrier in real time, 30 s at most.
    tokio::time::advance(Duration::from_secs(2)).await;
    let start = std::time::Instant::now();
    while !entered.load(Ordering::SeqCst) {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "no sweep after the change"
        );
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    // The sweep after the change waits at its barrier, so the zone is as the change left it.
    let after = served(&live);
    assert_eq!(after.soa().serial, before.soa().serial, "the serial stays");
    assert_eq!(
        after.next_expiry(),
        before.next_expiry(),
        "the next due time stays"
    );
    assert!(holds(&live, "sec"));
    release.send(()).unwrap();
    let took = until("the cut leaves after the change", || !holds(&live, "sec")).await;
    assert!(took < Duration::from_secs(3), "{took:?}");
    stopped(running).await;
}

/// A change of a comment alone keeps the wait of a refusal: three comments on the timed NS of a
/// refused cut add no sweep in the hour of the wait. The control is the test above, where an expiry
/// time ends the wait.
#[tokio::test(start_paused = true)]
async fn a_comment_alone_keeps_the_wait_of_a_refusal() {
    let (_dir, manager, live) = serving(&refused_cut());
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the refused sweep", || {
        !counts.outcomes.lock().unwrap().is_empty()
    })
    .await;
    for (key, text) in [("c1", "one"), ("c2", "two"), ("c3", "three")] {
        noted(
            &manager,
            &live,
            key,
            dns_proto::RecordType::NS,
            (
                zone::NoteField::Set(String::from(text)),
                zone::NoteField::Keep,
            ),
        )
        .await;
        host.pass(Duration::from_secs(5)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(sweeps(&counts), 1, "a comment ends no wait");
    assert!(holds(&live, "sec"));
    stopped(running).await;
}

/// The stop during the sweep of the first of three due zones lets that sweep end, and starts no
/// other: the first zone by id loses its record, and the other two keep theirs.
#[tokio::test(start_paused = true)]
async fn the_stop_between_zones_starts_no_other_sweep() {
    let record = format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5));
    let (_dir, manager, live) = serving_zones(&[("a", &record), ("b", &record), ("c", &record)]);
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let (entered, in_sweep) = std::sync::mpsc::channel();
    let (release, go) = std::sync::mpsc::channel::<()>();
    let go = Mutex::new(go);
    sweeper.before_sweep = Some(Arc::new(move |id| {
        if id.as_str() == "a-test" {
            entered.send(()).unwrap();
            go.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        }
    }));
    let running = super::super::start(sweeper);
    tokio::task::spawn_blocking(move || in_sweep.recv_timeout(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    let stopping = tokio::spawn(stopped(running));
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!stopping.is_finished(), "the stop waits for the sweep");
    release.send(()).unwrap();
    stopping.await.unwrap();
    assert_eq!(sweeps(&counts), 1);
    assert!(!holds_in(&live, "a", "old"));
    assert!(holds_in(&live, "b", "old"));
    assert!(holds_in(&live, "c", "old"));
}

/// A zone that falls due while the sweep of another waits for its writer waits for that sweep, and
/// goes right after it: the bound of a second is of the task, after the sweep before.
#[tokio::test(start_paused = true)]
async fn a_zone_due_during_a_slow_sweep_goes_right_after_it() {
    let (_dir, manager, live) = serving_zones(&[
        ("a", &format!("old 60 IN A 192.0.2.10 {}\n", mark(T - 5))),
        ("b", &format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 2))),
    ]);
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (mut sweeper, _counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let (entered, in_sweep) = std::sync::mpsc::channel();
    let (release, go) = std::sync::mpsc::channel::<()>();
    let go = Mutex::new(go);
    sweeper.before_sweep = Some(Arc::new(move |id| {
        if id.as_str() == "a-test" {
            entered.send(()).unwrap();
            go.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        }
    }));
    let running = super::super::start(sweeper);
    tokio::task::spawn_blocking(move || in_sweep.recv_timeout(Duration::from_secs(30)).unwrap())
        .await
        .unwrap();
    // The time of `b` passes while the writer of `a` waits.
    host.pass(Duration::from_secs(5)).await;
    assert!(holds_in(&live, "b", "old"));
    release.send(()).unwrap();
    let took = until("b goes right after a", || !holds_in(&live, "b", "old")).await;
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(!holds_in(&live, "a", "old"));
    stopped(running).await;
}

/// A storm of publishes costs one read a second: 100 publishes in one second wake the task for two
/// reads at most.
#[tokio::test(start_paused = true)]
async fn a_storm_of_publishes_costs_one_read_a_second() {
    let (_dir, manager, live) = serving(&format!("old 60 IN A 192.0.2.10 {}\n", mark(T + 99_999)));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the first read", || reads(&counts) == 1).await;
    for _ in 0..100 {
        let zones = Arc::clone(&live.snapshot().zones);
        live.publish_zones(zones, |_| {});
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let read = reads(&counts);
    assert!((2..=3).contains(&read), "{read} reads");
    stopped(running).await;
}

/// A fix of the zone ends the wait of a refusal: a rule refuses the sweep of a timed NS whose DS
/// has no time, a hand edit removes the DS, and the record leaves at the next read, not an hour
/// later.
#[tokio::test(start_paused = true)]
async fn a_fix_of_the_zone_ends_the_wait_of_a_refusal() {
    let cut = |ds: bool| {
        let mut records = format!("sec IN NS ns.example.test. {}\n", mark(T - 5));
        if ds {
            records.push_str(
                "sec IN DS 12345 13 2 \
                 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            );
        }
        records
    };
    let (_dir, manager, live) = serving(&cut(true));
    let clock_dir = tempfile::tempdir().unwrap();
    let host = Host::at(T);
    let clock = clock_on(clock_dir.path(), &host, Reliance::Nothing);
    let (sweeper, counts) = sweeper(&manager, &live, &clock, Arc::new(|| false));
    let running = super::super::start(sweeper);
    until("the refused sweep", || sweeps(&counts) == 1).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(holds(&live, "sec"));
    submit(&manager, "fix", records_at(2, &cut(false)));
    let took = until("the record leaves after the fix", || !holds(&live, "sec")).await;
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(sweeps(&counts), 2);
    stopped(running).await;
}
