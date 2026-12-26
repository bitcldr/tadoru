#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The runtime ticks the clock with a controlled host and gate. The loop runs
//! at a short interval of real time, and the host moves by hand, so each test waits for an outcome
//! with a deadline. A loop that never ticks fails each test at its deadline.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tadoru_core::Clock;
use zone_store::zone_clock::{
    Ask, Cause, ClockFile, HoldEnd, NoSigning, Reading, Sample, Stored, read,
};

use super::*;

/// 2026-11-11T15:00:00Z.
const T: u64 = 1_794_409_200;
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
/// The interval of the loop in these tests.
const QUICK: Duration = Duration::from_millis(10);
/// How long a test waits for an outcome, at most.
const DEADLINE: Duration = Duration::from_secs(20);

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A host and a gate that a test moves, and the count of the samples that the loop took.
#[derive(Clone)]
struct Controls {
    host: Arc<Mutex<Reading>>,
    gate: Arc<AtomicU8>,
    samples: Arc<AtomicU32>,
}

impl Controls {
    fn new(wall: SystemTime) -> Self {
        Self {
            host: Arc::new(Mutex::new(Reading::new(wall, Duration::from_secs(1_000)))),
            gate: Arc::new(AtomicU8::new(0)),
            samples: Arc::new(AtomicU32::new(0)),
        }
    }

    fn reading(&self) -> Reading {
        *self.host.lock().unwrap()
    }

    /// Time passes on both clocks.
    fn pass(&self, by: Duration) {
        let now = self.reading();
        *self.host.lock().unwrap() = Reading::new(now.wall() + by, now.boot() + by);
    }

    /// The wall alone moves forward.
    fn jump(&self, by: Duration) {
        let now = self.reading();
        *self.host.lock().unwrap() = Reading::new(now.wall() + by, now.boot());
    }

    fn set_gate(&self, gate: Clock) {
        let value = match gate {
            Clock::Synchronized => 0,
            Clock::Assumed => 1,
            Clock::Unconfirmed => 2,
            Clock::Wrong => 3,
        };
        self.gate.store(value, Ordering::SeqCst);
    }

    /// The clock started in `dir` on this host, shared with the sampler and the gate of the
    /// controls.
    fn shared(&self, dir: &Path) -> Arc<SharedClock> {
        let (clock, _) = ZoneClock::start(dir, self.reading(), Reliance::Nothing);
        let (host, samples, gate) = (
            self.clone(),
            Arc::clone(&self.samples),
            Arc::clone(&self.gate),
        );
        Arc::new(SharedClock::new(
            clock,
            move || {
                samples.fetch_add(1, Ordering::SeqCst);
                Sample::Coherent(host.reading())
            },
            move |_| match gate.load(Ordering::SeqCst) {
                0 => Clock::Synchronized,
                1 => Clock::Assumed,
                2 => Clock::Unconfirmed,
                _ => Clock::Wrong,
            },
        ))
    }
}

fn stored(dir: &Path) -> Stored {
    match read(dir) {
        ClockFile::Read(stored) => stored,
        other => panic!("the file gave {other:?}"),
    }
}

/// Wait until `done` holds, at most [`DEADLINE`].
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !done() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no {what} within the deadline"
        );
        tokio::time::sleep(QUICK).await;
    }
}

/// Wait for `n` more samples of the loop: `n` ticks.
async fn ticks_more(controls: &Controls, n: u32) {
    let from = controls.samples.load(Ordering::SeqCst);
    until("ticks", || {
        controls.samples.load(Ordering::SeqCst) >= from + n
    })
    .await;
}

/// The loop ticks again and again at its interval, and sees a step of the wall: the clock holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_ticks_and_sees_a_step() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    ticks_more(&controls, 3).await;
    assert_eq!(shared.held(), Some(false));
    controls.pass(MINUTE);
    controls.jump(10 * MINUTE);
    until("hold after the step", || shared.held() == Some(true)).await;
    assert_eq!(
        stored(dir.path()).hold().map(|hold| hold.ends()),
        Some(HoldEnd::Quiet)
    );
    ticking.abort();
}

/// The quiet hour ends the hold under the gate `Synchronized`, and not under `Assumed` (the
/// control).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_ends_a_hold_after_its_quiet_hour_under_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    controls.pass(MINUTE);
    controls.jump(10 * MINUTE);
    until("hold", || shared.held() == Some(true)).await;
    controls.set_gate(Clock::Assumed);
    controls.pass(HOUR + MINUTE);
    ticks_more(&controls, 3).await;
    assert_eq!(shared.held(), Some(true), "Assumed ends no hold");
    controls.set_gate(Clock::Synchronized);
    until("the end of the hold", || shared.held() == Some(false)).await;
    assert_eq!(stored(dir.path()).hold(), None);
    ticking.abort();
}

/// The loop ends the outage of a stopped server after its quiet hour under `Synchronized`, and the
/// file then takes the clock time. Under `Assumed` the file keeps the start of the outage.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_ends_an_outage_after_its_quiet_hour() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    controls.shared(dir.path()).stop().unwrap().unwrap();
    controls.pass(24 * HOUR);
    let shared = controls.shared(dir.path());
    assert_eq!(
        stored(dir.path()).time(),
        at(T),
        "the outage keeps the time of the file"
    );
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    controls.set_gate(Clock::Assumed);
    controls.pass(HOUR + MINUTE);
    ticks_more(&controls, 3).await;
    assert_eq!(stored(dir.path()).time(), at(T), "Assumed ends no outage");
    controls.set_gate(Clock::Synchronized);
    until("the end of the outage", || {
        stored(dir.path()).time() > at(T)
    })
    .await;
    ticking.abort();
}

/// The loop writes the time of a running clock once an hour of boot time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_writes_the_time_once_an_hour() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    controls.pass(59 * MINUTE);
    ticks_more(&controls, 3).await;
    assert_eq!(stored(dir.path()).time(), at(T), "no write before the hour");
    controls.pass(MINUTE);
    until("the hourly write", || {
        stored(dir.path()).time() == at(T + 3_600)
    })
    .await;
    ticking.abort();
}

/// A step whose write and repair both fail before their rename leaves the file as it was, and a
/// later tick writes the hold of the resume, before the hourly write is due. So the write comes
/// from the retry of a failed write alone: a loop with no retry never writes it. The hook is in a
/// build with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loop_writes_again_after_a_failed_write() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    zone_store::zone_clock::fail_next_write_for_tests(dir.path());
    zone_store::zone_clock::fail_next_write_for_tests(dir.path());
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    // A step, with a minute of boot time: the hourly write is 59 minutes away.
    controls.pass(MINUTE);
    controls.jump(10 * MINUTE);
    until("the hold of the resume on the disk", || {
        stored(dir.path()).hold().map(|hold| hold.ends()) == Some(HoldEnd::Resume)
    })
    .await;
    assert_eq!(
        zone_store::zone_clock::clock_failures_left_for_tests(dir.path()),
        0
    );
    assert_eq!(shared.held(), Some(true));
    ticking.abort();
}

/// The stop ends the loop and clears the running mark, and nothing ticks after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stop_ends_the_loop_and_clears_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    let running = Running {
        shared: Arc::clone(&shared),
        ticking: tokio::spawn(ticks(Arc::clone(&shared), QUICK)),
        watching: tokio::spawn(async {}),
    };
    ticks_more(&controls, 2).await;
    running.stop().await;
    assert!(!stored(dir.path()).running());
    assert_eq!(shared.held(), None);
    assert!(matches!(
        shared.tick(),
        Err(zone_store::zone_clock::ClockGone::Stopped)
    ));
}

/// The reliance of the active generation: a zone with `record_expiry` relies on the clock.
#[test]
fn a_zone_with_record_expiry_relies_on_the_clock() {
    let zones = |keyed: bool| {
        let zone = zone::Zone::read_files(
            zone::ZoneId::new("home-arpa").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            &zone::Files::one(
                "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.53\n",
            )
            .with_record_expiry(keyed),
        )
        .unwrap();
        zone::Zones::new(vec![zone], zone::Served::Upstream).unwrap()
    };
    assert_eq!(reliance(&zones(true)), Reliance::RecordExpiry);
    assert_eq!(reliance(&zones(false)), Reliance::Nothing);
}

/// The start of the runtime writes the mark, runs its ticking task at the interval it is given,
/// and the stop ends that task and clears the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_runs_its_tick_and_the_stop_ends_it() {
    let dir = tempfile::tempdir().unwrap();
    let zones = zone::Zones::new(Vec::new(), zone::Served::Upstream).unwrap();
    let gate = Arc::new(ClockGate::new(
        UNIX_EPOCH,
        std::time::Instant::now(),
        Duration::ZERO,
    ));
    let running = start(dir.path(), &zones, gate, || (Revision::new(1), None), QUICK);
    assert!(stored(dir.path()).running(), "the start writes the mark");
    tokio::time::sleep(5 * QUICK).await;
    assert!(!running.ticking.is_finished(), "the task ticks");
    let shared = Arc::clone(&running.shared);
    running.stop().await;
    assert!(!stored(dir.path()).running(), "the stop clears the mark");
    assert_eq!(shared.held(), None);
}

/// The limit of a warning: the first goes, the next within the day does not, and one after the day
/// goes again.
#[test]
fn a_daily_warning_goes_once_a_day() {
    let start = Instant::now();
    let mut daily = Daily::default();
    assert!(daily.due(start));
    assert!(!daily.due(start + Duration::from_secs(60)));
    assert!(!daily.due(start + Daily::EVERY - Duration::from_secs(1)));
    assert!(daily.due(start + Daily::EVERY));
    assert!(!daily.due(start + Daily::EVERY + Duration::from_secs(1)));
}

/// A write of `aging.clock` that fails at each tick warns once, though the tick tries it again and
/// again. The control: the failures are used up, so the tick did try again. Break: the limit left
/// out, and each failed try warns. The hook is in a build with debug assertions alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_write_that_keeps_failing_warns_once() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    for _ in 0..6 {
        zone_store::zone_clock::fail_next_write_for_tests(dir.path());
    }
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    controls.pass(MINUTE);
    controls.jump(10 * MINUTE);
    until("each failure used", || {
        zone_store::zone_clock::clock_failures_left_for_tests(dir.path()) == 0
    })
    .await;
    ticks_more(&controls, 3).await;
    ticking.abort();
    let failed = kept
        .text()
        .lines()
        .filter(|line| line.contains("a write of aging.clock failed"))
        .count();
    assert_eq!(failed, 1, "{}", kept.text());
}

/// A write that takes ends the limit of the warning: a failure, a resume that writes, and a new
/// failure within the day give two warnings, and each names the way out of its step. Break: the
/// limit kept across the heal, and the second failure is quiet. The hook is in a build with debug
/// assertions alone.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_write_that_takes_ends_the_limit_of_the_warning() {
    let kept = crate::aname::testing::Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::WARN));
    let dir = tempfile::tempdir().unwrap();
    let controls = Controls::new(at(T));
    let shared = controls.shared(dir.path());
    let ticking = tokio::spawn(ticks(Arc::clone(&shared), QUICK));
    let failed = || {
        kept.text()
            .lines()
            .filter(|line| line.contains("a write of aging.clock failed"))
            .count()
    };
    for round in 1..=2 {
        zone_store::zone_clock::fail_next_write_for_tests(dir.path());
        controls.pass(MINUTE);
        controls.jump(10 * MINUTE);
        until("the warning of the failed write", || failed() == round).await;
        assert!(shared.snapshot().failed.is_some());
        // The resume writes, which ends the failure, and a tick after it ends the limit.
        let resumed = {
            let shared = Arc::clone(&shared);
            tokio::task::spawn_blocking(move || shared.resume().map(|_| ()))
                .await
                .unwrap()
        };
        assert!(resumed.is_ok(), "{resumed:?}");
        assert_eq!(shared.snapshot().failed, None);
        ticks_more(&controls, 3).await;
    }
    ticking.abort();
    assert_eq!(failed(), 2, "{}", kept.text());
    assert!(
        kept.text().contains("then run `tadoru zone clock resume`"),
        "{}",
        kept.text()
    );
}

/// The file of the active revision decides for a signature, and not the witness that the gate holds,
/// which can be the default file. The grace window holds then too, a shorter one of a later revision
/// as well, and the floor comes first.
#[test]
fn a_signature_asks_the_witness_of_the_active_revision() {
    let floor = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let after = floor + MINUTE;
    let gate = Arc::new(ClockGate::new(floor, Instant::now(), 10 * MINUTE));
    let judge = |there: bool| {
        let witness = Witness::at_start(|| named("set"), move |_| Ok(there));
        signing_judge(Arc::clone(&gate), Arc::new(witness))
    };
    let (absent, there) = (judge(false), judge(true));
    gate.witness();
    assert_eq!(gate.clock(after, Instant::now()), Clock::Synchronized);
    assert_eq!(absent(after), Clock::Unconfirmed.into());
    assert_eq!(there(after), Clock::Synchronized.into());
    assert_eq!(there(floor - MINUTE), Clock::Wrong.into());
    gate.shorten(Duration::ZERO);
    assert_eq!(absent(after), Clock::Assumed.into());
    assert_eq!(there(after), Clock::Synchronized.into());
}

/// A grace window that ended before the zone clock started does not begin again for signatures.
#[test]
fn a_grace_window_that_ended_does_not_start_again() {
    let second = Duration::from_secs(1);
    let started = Instant::now().checked_sub(2 * second).unwrap();
    let gate = Arc::new(ClockGate::new(UNIX_EPOCH, started, second));
    let witness = Witness::at_start(|| named("set"), |_| Ok(false));
    let judge = signing_judge(gate, Arc::new(witness));
    assert_eq!(judge(at(T)), Clock::Assumed.into());
}

/// The first revision, which names `path`.
fn named(path: &str) -> (Revision, Option<PathBuf>) {
    (Revision::new(1), Some(path.into()))
}

/// Whether the clock refuses a signature now, and why.
fn refused(running: &Running) -> Option<NoSigning> {
    let look = running
        .shared
        .with_signing_time(Ask::default(), |now| now.signing);
    look.unwrap().err()
}

/// The clock that the server starts gives no signature on the default witness file alone, where the
/// active revision names another file that is not there. The gate says `Synchronized` meanwhile, as
/// the rest of the server needs it. The file of the revision then lets the clock sign.
#[tokio::test]
async fn the_default_witness_alone_gives_no_signature() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), 10 * MINUTE));
    gate.witness();
    let file = dir.path().join("set");
    let named = file.clone();
    let running = start(
        dir.path(),
        &zone::Zones::default(),
        Arc::clone(&gate),
        move || (Revision::new(1), Some(named.clone())),
        EVERY,
    );
    let unconfirmed = NoSigning::Gate(Clock::Unconfirmed);
    assert_eq!(refused(&running), Some(unconfirmed));
    assert_eq!(
        gate.clock(SystemTime::now(), Instant::now()),
        Clock::Synchronized
    );
    std::fs::write(&file, "").unwrap();
    until("the witness", || refused(&running).is_none()).await;
    running.stop().await;
}

/// The task that looks for the file also tells the change of the verdict, and no tick has to come for
/// it: here the first tick alone ran.
#[tokio::test]
async fn the_witness_that_comes_moves_the_count_of_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("set");
    let named = file.clone();
    let running = start(
        dir.path(),
        &zone::Zones::default(),
        Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), 10 * MINUTE)),
        move || (Revision::new(1), Some(named.clone())),
        HOUR,
    );
    let mut gate = running.shared.gate_changes();
    let first = tokio::time::timeout(MINUTE, gate.wait_for(|count| *count > 0)).await;
    let first = *first.expect("the first look").unwrap();
    assert!(refused(&running).is_some());
    std::fs::write(&file, "").unwrap();
    let next = tokio::time::timeout(MINUTE, gate.wait_for(|count| *count > first)).await;
    next.expect("a look after the file came").unwrap();
    assert_eq!(refused(&running), None);
    running.stop().await;
}

/// The clock began an hour behind its file, and then a time client set it. Only a run whose start
/// surely found no witness takes that as right: not one whose first look failed, and not one with
/// a later revision, which names another file, or the same one after another between two looks.
#[tokio::test]
async fn only_a_witness_that_came_in_this_run_closes_a_gap() {
    type Look = fn() -> std::io::Result<bool>;
    let failed: Look = || Err(std::io::ErrorKind::PermissionDenied.into());
    let cases: [(&str, Look, (u64, &str), bool); 5] = [
        ("absent", || Ok(false), (1, "set"), true),
        ("there", || Ok(true), (1, "set"), false),
        ("not readable", failed, (1, "set"), false),
        ("another file", || Ok(false), (2, "other"), false),
        ("away and back", || Ok(false), (3, "set"), false),
    ];
    for (case, first, (revision, last), closes) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (before, _) =
            ZoneClock::start(dir.path(), Reading::new(at(T), HOUR), Reliance::Nothing);
        before.stop(Reading::new(at(T), HOUR)).unwrap();
        let host = Controls::new(at(T) - HOUR);
        let revisions = Arc::new(Mutex::new(named("set")));
        let there = Arc::new(AtomicBool::new(false));
        let (active, came) = (Arc::clone(&revisions), Arc::clone(&there));
        let witness = Witness::at_start(
            move || active.lock().unwrap().clone(),
            move |_| match came.load(Ordering::SeqCst) {
                true => Ok(true),
                false => first(),
            },
        );
        let clocks = host.clone();
        let running = start_on(
            dir.path(),
            &zone::Zones::default(),
            Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), 10 * MINUTE)),
            witness,
            EVERY,
            move || clocks.reading().into(),
        );
        *revisions.lock().unwrap() = (Revision::new(revision), Some(last.into()));
        there.store(true, Ordering::SeqCst);
        host.jump(HOUR + MINUTE);
        let expected = match closes {
            true => None,
            false => Some(NoSigning::Held(Cause::Gap)),
        };
        until(case, || {
            !matches!(refused(&running), Some(NoSigning::Gate(_)))
        })
        .await;
        assert_eq!(refused(&running), expected, "{case}");
        running.stop().await;
    }
}

/// A look at the file that hangs stops no read of the limit, no look of a signer, no resume, no tick
/// and no stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_look_that_hangs_stops_nothing_of_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let (looks, release) = (
        Arc::new(AtomicU32::new(0)),
        std::sync::mpsc::channel::<()>(),
    );
    let (count, hangs) = (Arc::clone(&looks), Mutex::new(release.1));
    let witness = Witness::at_start(
        || named("set"),
        move |_| {
            // The first look is the one of the start.
            if count.fetch_add(1, Ordering::SeqCst) > 0 {
                let _ = hangs.lock().unwrap().recv();
            }
            Ok(false)
        },
    );
    let host = Controls::new(at(T));
    let running = start_on(
        dir.path(),
        &zone::Zones::default(),
        Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO)),
        witness,
        EVERY,
        move || host.reading().into(),
    );
    until("the look that hangs", || looks.load(Ordering::SeqCst) == 2).await;
    let shared = Arc::clone(&running.shared);
    let calls = tokio::task::spawn_blocking(move || {
        shared.with_limit(|limit| limit.is_ok()).unwrap()
            && shared
                .with_signing_time(Ask::default(), |now| now.signing.is_ok())
                .unwrap()
            && shared.resume().is_ok()
            && shared.tick().is_ok()
    });
    let calls = tokio::time::timeout(DEADLINE, calls).await;
    let stop = tokio::time::timeout(DEADLINE, running.stop()).await;
    assert_eq!(looks.load(Ordering::SeqCst), 2, "the look still hangs");
    drop(release.0);
    assert!(calls.unwrap().unwrap());
    stop.unwrap();
}
