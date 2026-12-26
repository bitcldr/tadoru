#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use metrics_exporter_prometheus::PrometheusBuilder;
use tadoru_core::Clock::{Assumed, Synchronized, Unconfirmed, Wrong};

use super::super::file::{WriteStep, hooks as hook};
use super::super::{ClockFile, FILE, Found, HoldEnd, Reading, Stored, read};
use super::*;

/// 2026-11-11T15:00:00Z.
const T: u64 = 1_794_409_200;
/// The floor of the build in the tests: a wall before it is `Wrong`.
const FLOOR: u64 = T - 86_400;
const MINUTE: Duration = Duration::from_secs(60);
/// How long a test waits for a thread, at most.
const DEADLINE: Duration = Duration::from_secs(30);

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A host that a test moves, shared with the sampler of the clock.
#[derive(Clone)]
struct Host(Arc<Mutex<Reading>>);

impl Host {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Reading::new(
            at(T),
            Duration::from_secs(1_000),
        ))))
    }

    fn reading(&self) -> Reading {
        *self.0.lock().unwrap()
    }

    fn set(&self, reading: Reading) {
        *self.0.lock().unwrap() = reading;
    }

    /// Time passes on both clocks.
    fn pass(&self, by: Duration) -> Reading {
        let now = self.reading();
        let next = Reading::new(now.wall() + by, now.boot() + by);
        self.set(next);
        next
    }
}

/// The gate of the tests: `Wrong` before the floor, and `Synchronized` after it.
fn judge(wall: SystemTime) -> Clock {
    match wall < at(FLOOR) {
        true => Wrong,
        false => Synchronized,
    }
}

/// A clock started in `dir` on `host`, shared, with the gate of the tests.
fn shared(dir: &Path, host: &Host) -> SharedClock {
    let (clock, _) = ZoneClock::start(dir, host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    SharedClock::new(clock, move || Sample::Coherent(sampler.reading()), judge)
}

fn stored(dir: &Path) -> Stored {
    match read(dir) {
        ClockFile::Read(stored) => stored,
        other => panic!("the file gave {other:?}"),
    }
}

fn text(dir: &Path) -> String {
    std::fs::read_to_string(dir.join(FILE)).unwrap()
}

/// A held clock in `dir`: a step of 10 minutes after a minute.
fn held(dir: &Path, host: &Host) -> SharedClock {
    let clock = shared(dir, host);
    let now = host.pass(MINUTE);
    host.set(Reading::new(now.wall() + 10 * MINUTE, now.boot()));
    assert!(clock.tick().unwrap().step.is_some());
    assert_eq!(clock.held(), Some(true));
    clock
}

/// A resume samples after it gets the lock. The sampler and the gate of this clock each check that
/// the call holds the lock of the clock, so a sample or a verdict taken anywhere before the lock
/// fails the test, right above the lock too. The resume also waits right before the lock, at a
/// rendezvous with the test. The test moves the wall below the floor of the build there, and lets
/// it go. A resume that samples after the lock reads that wall and is refused, and the clock stays
/// held. The control: the same with no move ends the hold.
#[test]
fn a_resume_samples_after_it_gets_the_lock() {
    for wall_moves in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let (clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
        // The clock itself, for the checks of its sampler and its gate, once it is shared.
        let probe: Arc<std::sync::OnceLock<std::sync::Weak<SharedClock>>> = Arc::default();
        let under_lock = |probe: &std::sync::OnceLock<std::sync::Weak<SharedClock>>, what: &str| {
            let clock = probe.get().and_then(std::sync::Weak::upgrade);
            assert!(
                clock.is_some_and(|clock| clock.locked()),
                "the {what} runs with no lock of the clock"
            );
        };
        let (sampler, sampled) = (host.clone(), Arc::clone(&probe));
        let judged = Arc::clone(&probe);
        let (reached, at_the_lock) = mpsc::channel();
        let (release, go) = mpsc::channel::<()>();
        let go = Mutex::new(go);
        let shared = Arc::new(
            SharedClock::new(
                clock,
                move || {
                    under_lock(&sampled, "sampler");
                    Sample::Coherent(sampler.reading())
                },
                move |wall| {
                    under_lock(&judged, "gate");
                    judge(wall)
                },
            )
            .with_before_lock(move || {
                reached.send(()).unwrap();
                go.lock().unwrap().recv_timeout(DEADLINE).unwrap();
            }),
        );
        probe.set(Arc::downgrade(&shared)).unwrap();
        // A step of 10 minutes after a minute holds the clock.
        let now = host.pass(MINUTE);
        host.set(Reading::new(now.wall() + 10 * MINUTE, now.boot()));
        assert!(shared.tick().unwrap().step.is_some());
        assert_eq!(shared.held(), Some(true));
        let resuming = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || shared.resume())
        };
        at_the_lock.recv_timeout(DEADLINE).unwrap();
        if wall_moves {
            let now = host.reading();
            host.set(Reading::new(at(FLOOR - 1), now.boot()));
        }
        release.send(()).unwrap();
        let resumed = resuming
            .join()
            .expect("the sampler and the gate of the resume run under the lock");
        match wall_moves {
            true => {
                assert!(matches!(resumed, Err(ResumeRefused::Wrong)), "{resumed:?}");
                assert_eq!(shared.held(), Some(true));
            }
            false => {
                assert!(resumed.unwrap().held_before);
                assert_eq!(shared.held(), Some(false));
            }
        }
    }
}

/// A panic under the lock breaks the clock: a tick, a resume and the stop each say so, and none
/// writes.
#[test]
fn a_poisoned_lock_is_a_broken_clock() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let (clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let panics = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (sampler, panic_once) = (host.clone(), Arc::clone(&panics));
    let shared = Arc::new(SharedClock::new(
        clock,
        move || {
            assert!(
                !panic_once.swap(false, std::sync::atomic::Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(sampler.reading())
        },
        judge,
    ));
    let ticking = {
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || shared.tick().map(|_| ()))
    };
    assert!(ticking.join().is_err(), "the tick panicked under the lock");
    let before = text(dir.path());
    assert!(matches!(shared.tick(), Err(ClockGone::Poisoned)));
    assert!(matches!(shared.resume(), Err(ResumeRefused::Poisoned)));
    assert!(matches!(shared.stop(), Err(ClockGone::Poisoned)));
    assert_eq!(shared.held(), None);
    assert_eq!(text(dir.path()), before, "nothing writes");
    assert!(
        stored(dir.path()).running(),
        "the next start finds the mark"
    );
}

/// No write follows the stop. A tick holds the lock while a resume, a second
/// tick and the stop wait for it. Whatever order they take the lock in, the file ends with the
/// running mark clear, and a call after the stop does nothing.
#[test]
fn no_write_follows_the_stop() {
    for _ in 0..8 {
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        let (clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
        let (entered, in_sampler) = mpsc::channel();
        let (release, go) = mpsc::channel::<()>();
        let go = Mutex::new(Some(go));
        let sampler = host.clone();
        let first = std::sync::atomic::AtomicBool::new(true);
        let shared = Arc::new(SharedClock::new(
            clock,
            move || {
                if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    entered.send(()).unwrap();
                    let go = go.lock().unwrap().take().unwrap();
                    go.recv_timeout(DEADLINE).unwrap();
                }
                Sample::Coherent(sampler.reading())
            },
            judge,
        ));
        host.pass(2 * 60 * MINUTE);
        let first_tick = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || shared.tick())
        };
        in_sampler.recv_timeout(DEADLINE).unwrap();
        let waiting: Vec<_> = (0..3)
            .map(|n| {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || match n {
                    0 => format!("{:?}", shared.resume().map(|_| ())),
                    1 => format!("{:?}", shared.tick().map(|_| ())),
                    _ => format!("{:?}", shared.stop().map(|stopped| stopped.is_ok())),
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(20));
        release.send(()).unwrap();
        first_tick.join().unwrap().unwrap();
        for thread in waiting {
            thread.join().unwrap();
        }
        assert!(
            !stored(dir.path()).running(),
            "the stop came last on the disk"
        );
        let after = text(dir.path());
        assert!(matches!(shared.resume(), Err(ResumeRefused::Stopped)));
        assert!(matches!(shared.tick(), Err(ClockGone::Stopped)));
        assert!(matches!(shared.stop(), Err(ClockGone::Stopped)));
        assert_eq!(text(dir.path()), after, "nothing writes after the stop");
    }
}

/// The gauge follows the hold at each tick, so a recorder that comes after the hold began reads
/// it at the next tick with no change of the hold. An open outage alone gives
/// 0.
#[test]
fn the_gauge_reads_the_hold_at_each_tick() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = held(dir.path(), &host);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        let tick = clock.tick().unwrap();
        assert!(tick.step.is_none() && !tick.ended);
    });
    assert!(
        handle.render().contains("dns_zone_clock_held 1"),
        "{}",
        handle.render()
    );

    // An outage with no hold: a clean file at T, and a start a day later.
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    shared(dir.path(), &host).stop().unwrap().unwrap();
    host.pass(24 * 60 * MINUTE);
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let clock = metrics::with_local_recorder(&recorder, || shared(dir.path(), &host));
    assert_eq!(clock.held(), Some(false));
    assert!(
        handle.render().contains("dns_zone_clock_held 0"),
        "{}",
        handle.render()
    );
}

/// The resume with the server stopped refuses under the gate `Wrong` and on an incoherent sample,
/// and then the file keeps its bytes. Under `Assumed` and `Unconfirmed` it ends a hold, and the
/// file has no hold and the running mark clear.
#[test]
fn the_stopped_resume_refuses_or_ends_the_hold() {
    for (gate, coherent, ends) in [
        (Wrong, true, false),
        (Synchronized, false, false),
        (Assumed, true, true),
        (Unconfirmed, true, true),
    ] {
        let context = format!("{gate:?} {coherent}");
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        held(dir.path(), &host).stop().unwrap().unwrap();
        let before = text(dir.path());
        let now = host.pass(MINUTE);
        let sample = match coherent {
            true => Sample::Coherent(now),
            false => Sample::Incoherent(now),
        };
        let answer = resume_stopped(dir.path(), sample, gate);
        match ends {
            false => {
                let expected = match coherent {
                    true => matches!(answer, Err(ResumeRefused::Wrong)),
                    false => matches!(answer, Err(ResumeRefused::Unsampled)),
                };
                assert!(expected, "{context}: {answer:?}");
                assert_eq!(text(dir.path()), before, "{context}");
            }
            true => {
                let resumed = answer.unwrap();
                assert_eq!((resumed.at, resumed.held_before), (now.wall(), true));
                let file = stored(dir.path());
                assert_eq!((file.hold(), file.running()), (None, false), "{context}");
            }
        }
    }
}

/// What a stopped server says of a signature is what a start finds, and the file keeps its bytes.
/// Breaks: the look begins a clock, which writes the mark. A missing file is a new clock. The time of
/// the file is not asked.
#[test]
fn a_stopped_look_judges_as_a_start_and_writes_nothing() {
    use super::super::{Cause, NoSigning};
    type Make = fn(&Path, &Host);
    let clean: Make = |dir, host| {
        let _ = resume_stopped(dir, host.reading(), Synchronized).unwrap();
    };
    let running: Make = |dir, host| {
        let (clock, _) = ZoneClock::start(dir, host.reading(), Reliance::Nothing);
        drop(clock);
    };
    let kept: Make = |dir, host| held(dir, host).stop().unwrap().unwrap();
    let missing: Make = |_, _| {};
    let damaged: Make = |dir, _| std::fs::write(dir.join(FILE), "version = 1\ntime =").unwrap();
    let (later, back) = (3_600, -600);
    let held_by = |cause| Err(NoSigning::Held(cause));
    for (name, make, moves, gate, expected) in [
        ("clean", clean, later, Assumed, Ok(())),
        ("behind", clean, back, Synchronized, held_by(Cause::Gap)),
        ("no floor", clean, later, Wrong, Err(NoSigning::Gate(Wrong))),
        ("running", running, later, Assumed, Ok(())),
        ("stepped", kept, later, Assumed, held_by(Cause::Forward)),
        ("stepped", kept, later, Synchronized, Ok(())),
        ("missing", missing, later, Assumed, held_by(Cause::Lost)),
        ("missing", missing, later, Synchronized, Ok(())),
        (
            "damaged",
            damaged,
            later,
            Synchronized,
            held_by(Cause::Unread),
        ),
    ] {
        let context = format!("{name} {gate:?}");
        let dir = tempfile::tempdir().unwrap();
        let host = Host::new();
        make(dir.path(), &host);
        let before = std::fs::read(dir.path().join(FILE)).ok();
        let seconds = T.checked_add_signed(moves).unwrap();
        let sample = Reading::new(at(seconds), Duration::from_secs(5_000));
        let look = || stopped_moment(dir.path(), sample.into(), gate, Ask::default()).signing;
        assert_eq!(look().map(|_| ()), expected, "{context}");
        assert_eq!(
            look().map(|time| time.wall()).ok(),
            expected.ok().map(|()| at(seconds))
        );
        assert_eq!(
            std::fs::read(dir.path().join(FILE)).ok(),
            before,
            "{context}"
        );
        let made = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(made, usize::from(before.is_some()), "{context}");
    }
}

/// The resume with the server stopped over a missing file, and over a damaged one, which goes
/// aside.
#[test]
fn the_stopped_resume_writes_a_missing_or_damaged_file() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    resume_stopped(dir.path(), host.reading(), Assumed).unwrap();
    let file = stored(dir.path());
    assert_eq!((file.hold(), file.running()), (None, false));

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), "version = 1\ntime = 2026-11").unwrap();
    let resumed = resume_stopped(dir.path(), host.reading(), Assumed).unwrap();
    assert!(resumed.held_before);
    assert_eq!(
        std::fs::read_to_string(dir.path().join(super::super::DAMAGED)).unwrap(),
        "version = 1\ntime = 2026-11"
    );
    assert_eq!(stored(dir.path()).hold(), None);
}

/// A crash after each step of each of the three writes of the resume with the server stopped: the
/// mark, the end of the hold, and the clear of the mark. Until the end of the
/// hold is renamed, the next start keeps the hold. After it and before the clear, it holds for a
/// quiet hour. After the clear, it runs.
#[test]
fn a_crash_inside_the_stopped_resume_holds_until_its_end_is_written() {
    let steps = [
        WriteStep::Write,
        WriteStep::Sync,
        WriteStep::Rename,
        WriteStep::SyncDirectory,
    ];
    for (write, name) in [(0, "the mark"), (1, "the end"), (2, "the clear")] {
        for step in steps {
            let context = format!("{name} {step:?}");
            let dir = tempfile::tempdir().unwrap();
            let host = Host::new();
            held(dir.path(), &host).stop().unwrap().unwrap();
            hook::crash_after_skipping(step, write);
            let _ = resume_stopped(dir.path(), host.pass(MINUTE), Assumed);
            hook::revive();
            let renamed = matches!(step, WriteStep::Rename | WriteStep::SyncDirectory);
            let expected = match (write, renamed) {
                (0, _) | (1, false) => (Found::Kept, Some(HoldEnd::Quiet)),
                (1, true) | (2, false) => (Found::Unclean, Some(HoldEnd::Quiet)),
                _ => (Found::Clean, None),
            };
            let (clock, started) =
                ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::Nothing);
            assert_eq!(
                (started.found, clock.hold().map(|hold| hold.ends())),
                expected,
                "{context}"
            );
        }
    }
}

/// A crash inside the stopped resume over a missing file and over a damaged one, restarted where
/// a zone relies on the clock. The missing file starts with a hold of the
/// resume, so a crash before the end of the hold is renamed keeps that hold. The damaged file goes
/// aside first, so a crash before the new file is renamed finds no file, which holds until the
/// resume.
#[test]
fn a_crash_inside_the_stopped_resume_over_a_missing_or_damaged_file() {
    let steps = [
        WriteStep::Write,
        WriteStep::Sync,
        WriteStep::Rename,
        WriteStep::SyncDirectory,
    ];
    let resume = Some(HoldEnd::Resume);
    let quiet = Some(HoldEnd::Quiet);
    for damaged in [false, true] {
        // The writes of a missing file: the mark, the end and the clear. A damaged file is kept by
        // the start, so its writes are the end and the clear.
        let writes: &[(u32, &str)] = match damaged {
            false => &[(0, "the mark"), (1, "the end"), (2, "the clear")],
            true => &[(0, "the end"), (1, "the clear")],
        };
        for &(write, name) in writes {
            for step in steps {
                let context = format!("damaged {damaged}, {name} {step:?}");
                let dir = tempfile::tempdir().unwrap();
                if damaged {
                    std::fs::write(dir.path().join(FILE), "version = 1\ntime = 2026-11").unwrap();
                }
                let host = Host::new();
                hook::crash_after_skipping(step, write);
                let _ = resume_stopped(dir.path(), host.pass(MINUTE), Assumed);
                hook::revive();
                let renamed = matches!(step, WriteStep::Rename | WriteStep::SyncDirectory);
                let expected = match (damaged, name, renamed) {
                    (false, "the mark", false) => (Found::Lost, resume),
                    (false, "the mark", true) | (false, "the end", false) => (Found::Kept, resume),
                    (true, "the end", false) => (Found::Lost, resume),
                    (_, "the end", true) | (_, "the clear", false) => (Found::Unclean, quiet),
                    _ => (Found::Clean, None),
                };
                let (clock, started) =
                    ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
                assert_eq!(
                    (started.found, clock.hold().map(|hold| hold.ends())),
                    expected,
                    "{context}"
                );
            }
        }
    }
}

/// A clear of the mark that fails at the sync of its directory: the clear is in place, so a process
/// restart runs, and the answer says that a power loss can bring the mark back.
#[test]
fn a_clear_that_fails_at_its_directory_is_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    held(dir.path(), &host).stop().unwrap().unwrap();
    hook::fail_after(2, &[WriteStep::SyncDirectory]);
    let answer = resume_stopped(dir.path(), host.pass(MINUTE), Assumed);
    let Err(ResumeRefused::Unfinished(error)) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.failed(), super::super::Failed::DirectorySync);
    assert!(
        error.clear_detail().contains("a power loss can bring"),
        "{}",
        error.clear_detail()
    );
    let file = stored(dir.path());
    assert_eq!((file.hold(), file.running()), (None, false));
    let (_, started) = ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
    assert_eq!(started.found, Found::Clean);
}

/// A move aside whose sync fails, and a repair that fails before its rename: the answer names the
/// move, not a write, and no `aging.clock` is left.
#[test]
fn a_failed_move_aside_names_the_move() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), "version = 1\ntime = 2026-11").unwrap();
    let host = Host::new();
    let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    hook::fail(&[WriteStep::AsideSync, WriteStep::Write]);
    let answer = clock.resume(host.pass(MINUTE), Assumed);
    let Err(ResumeRefused::Unwritten(error)) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.failed(), super::super::Failed::AsideSync);
    assert!(
        error.detail().contains("moved to aging.clock.damaged"),
        "{}",
        error.detail()
    );
    assert_eq!(hook::fails_left(), 0);
    assert!(!dir.path().join(FILE).exists());
    assert!(dir.path().join(super::super::DAMAGED).exists());
}

/// A failure of the end of the hold, and a failure of the clear after a good end. The first keeps
/// the hold on the disk, and the second keeps the running mark, each with its own answer.
#[test]
fn the_stopped_resume_tells_a_failed_end_from_a_failed_clear() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    held(dir.path(), &host).stop().unwrap().unwrap();
    // The mark passes, and the end and its repair fail before their rename.
    hook::fail_after(1, &[WriteStep::Write, WriteStep::Write]);
    let answer = resume_stopped(dir.path(), host.pass(MINUTE), Assumed);
    let Err(ResumeRefused::Unwritten(error)) = &answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.failed(), super::super::Failed::BeforeRename);
    assert_eq!(hook::fails_left(), 0);
    let file = stored(dir.path());
    assert_eq!(
        (file.hold().map(|hold| hold.ends()), file.running()),
        (Some(HoldEnd::Quiet), true),
        "the file keeps the hold and the mark"
    );

    let dir = tempfile::tempdir().unwrap();
    held(dir.path(), &host).stop().unwrap().unwrap();
    // The mark and the end pass, and the clear fails before its rename.
    hook::fail_after(2, &[WriteStep::Write]);
    let answer = resume_stopped(dir.path(), host.pass(MINUTE), Assumed);
    assert!(
        matches!(answer, Err(ResumeRefused::Unfinished(_))),
        "{answer:?}"
    );
    assert_eq!(hook::fails_left(), 0);
    let file = stored(dir.path());
    assert_eq!((file.hold(), file.running()), (None, true));
}

/// The hook of a state root fails a write on another thread, and no write of another root.
#[test]
fn the_hook_of_a_state_root_fails_a_write_on_another_thread() {
    let (mine, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (mine_path, other_path) = (mine.path().to_path_buf(), other.path().to_path_buf());
    super::super::fail_next_directory_sync_for_tests(&mine_path);
    let stored = Stored::new(at(T), false, None);
    let other_write = std::thread::spawn(move || super::super::write(&other_path, &stored).is_ok());
    assert!(other_write.join().unwrap(), "another root writes");
    assert_eq!(super::super::clock_failures_left_for_tests(&mine_path), 1);
    let failed = {
        let path = mine_path.clone();
        std::thread::spawn(move || {
            super::super::write(&path, &stored).map_err(|error| error.failed())
        })
    };
    assert_eq!(
        failed.join().unwrap(),
        Err(super::super::Failed::DirectorySync)
    );
    assert_eq!(super::super::clock_failures_left_for_tests(&mine_path), 0);
}

/// The count of the changes goes up after each tick, each resume, refused or not, and the stop, and
/// not for a read of the limit. It goes up after a tick whose sampler panicked too, so a reader
/// that waits on it finds the clock broken.
#[test]
fn the_count_of_the_changes_follows_each_call_that_can_change_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = held(dir.path(), &host);
    let mut changes = clock.changes();
    let seen = |changes: &mut tokio::sync::watch::Receiver<u64>| {
        let changed = changes.has_changed().unwrap();
        changes.borrow_and_update();
        changed
    };
    assert!(!seen(&mut changes));
    clock.with_limit(|limit| limit.is_err()).unwrap();
    assert!(!seen(&mut changes), "a read of the limit");
    clock.tick().unwrap();
    assert!(seen(&mut changes), "a tick");
    // A resume that the gate refuses, below the floor of the build.
    let now = host.reading();
    host.set(Reading::new(at(FLOOR - 1), now.boot()));
    assert!(matches!(clock.resume(), Err(ResumeRefused::Wrong)));
    assert!(seen(&mut changes), "a refused resume");
    host.set(now);
    clock.resume().unwrap();
    assert!(seen(&mut changes), "a resume");
    clock.stop().unwrap().unwrap();
    assert!(seen(&mut changes), "the stop");

    let dir = tempfile::tempdir().unwrap();
    let (started, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    let panics = std::sync::atomic::AtomicBool::new(true);
    let broken = Arc::new(SharedClock::new(
        started,
        move || {
            assert!(
                !panics.swap(false, std::sync::atomic::Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(sampler.reading())
        },
        judge,
    ));
    let mut changes = broken.changes();
    let ticking = {
        let broken = Arc::clone(&broken);
        std::thread::spawn(move || broken.tick().map(|_| ()))
    };
    assert!(ticking.join().is_err(), "the tick panicked under the lock");
    assert!(seen(&mut changes), "a tick that panicked");
    assert!(matches!(
        broken.with_limit(|_| ()),
        Err(ClockGone::Poisoned)
    ));
}

/// The verdict for a signature changes with the time alone, as at the end of the grace window, or with
/// its witness. Each change moves the count of the gate at the next look, with no tick, and only a
/// tick moves the count of the clock.
#[test]
fn a_look_finds_each_change_of_the_gate_with_no_tick() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let verdict = Arc::new(Mutex::new(SigningGate::from(Unconfirmed)));
    let says = Arc::clone(&verdict);
    let clock = shared(dir.path(), &host).with_signing_judge(move |_| *says.lock().unwrap());
    let (mut gate, ticks) = (clock.gate_changes(), clock.changes());
    let mut looked = || {
        clock.look_at_gate();
        let changed = gate.has_changed().unwrap();
        gate.borrow_and_update();
        changed
    };
    assert!(looked(), "the first look");
    assert!(!looked(), "the same verdict");
    for (case, next) in [
        ("another clock", SigningGate::from(Assumed)),
        (
            "the same clock with a witness that came",
            SigningGate {
                clock: Assumed,
                came: true,
            },
        ),
        ("back", SigningGate::from(Assumed)),
    ] {
        *verdict.lock().unwrap() = next;
        assert!(looked(), "{case}");
        assert!(!looked(), "{case}, seen");
    }
    assert!(!ticks.has_changed().unwrap(), "no tick ran");
}

/// The count moves once the call lets the lock go: the sampler of a tick and of a resume, which
/// runs under the lock, finds it unmoved.
#[test]
fn the_count_moves_after_the_lock_goes() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let (started, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let watching: Arc<Mutex<Option<tokio::sync::watch::Receiver<u64>>>> = Arc::default();
    let (sampler, watched) = (host.clone(), Arc::clone(&watching));
    let clock = SharedClock::new(
        started,
        move || {
            if let Some(changes) = watched.lock().unwrap().as_ref() {
                assert!(
                    !changes.has_changed().unwrap(),
                    "the count moved under the lock"
                );
            }
            Sample::Coherent(sampler.reading())
        },
        judge,
    );
    *watching.lock().unwrap() = Some(clock.changes());
    clock.tick().unwrap();
    assert!(
        watching
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .has_changed()
            .unwrap()
    );
    watching
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .borrow_and_update();
    let _ = clock.resume();
    assert!(
        watching
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .has_changed()
            .unwrap()
    );
}

/// The snapshot says what the clock said after the last call that held its lock, with no lock. A
/// failed write of the start shows, a tick that writes nothing keeps it, a resume that the gate
/// refuses keeps it, a resume that writes clears it, a stop whose write fails says so with the
/// stop, and a panic under the lock shows as broken.
#[test]
fn the_snapshot_follows_the_writes_of_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    super::super::fail_next_write_for_tests(dir.path());
    let (clock, started) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    assert!(started.unwritten.is_some());
    let sampler = host.clone();
    let clock = SharedClock::new(clock, move || Sample::Coherent(sampler.reading()), judge);
    let snapshot = clock.snapshot();
    assert_eq!(snapshot.failed, Some(Failed::BeforeRename), "{snapshot:?}");
    assert_eq!(snapshot.held, Some(HoldEnd::Resume));
    host.pass(MINUTE);
    clock.tick().unwrap();
    assert_eq!(
        clock.snapshot().failed,
        Some(Failed::BeforeRename),
        "a tick with no write"
    );
    let now = host.reading();
    host.set(Reading::new(at(FLOOR - 1), now.boot()));
    assert!(matches!(clock.resume(), Err(ResumeRefused::Wrong)));
    assert_eq!(
        clock.snapshot().failed,
        Some(Failed::BeforeRename),
        "a refused resume"
    );
    host.set(now);
    clock.resume().unwrap();
    let snapshot = clock.snapshot();
    assert_eq!(
        (snapshot.failed, snapshot.held),
        (None, None),
        "{snapshot:?}"
    );
    super::super::fail_next_write_for_tests(dir.path());
    assert!(clock.stop().unwrap().is_err());
    let snapshot = clock.snapshot();
    assert!(snapshot.stopped, "{snapshot:?}");
    assert_eq!(snapshot.failed, Some(Failed::BeforeRename));

    let dir = tempfile::tempdir().unwrap();
    let (started, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    let panics = std::sync::atomic::AtomicBool::new(true);
    let broken = Arc::new(SharedClock::new(
        started,
        move || {
            assert!(
                !panics.swap(false, std::sync::atomic::Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(sampler.reading())
        },
        judge,
    ));
    assert!(!broken.snapshot().broken);
    let ticking = {
        let broken = Arc::clone(&broken);
        std::thread::spawn(move || broken.tick().map(|_| ()))
    };
    assert!(ticking.join().is_err());
    assert!(broken.snapshot().broken);

    // A stop whose write takes ends an earlier failure.
    let dir = tempfile::tempdir().unwrap();
    super::super::fail_next_write_for_tests(dir.path());
    let (clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    let clock = SharedClock::new(clock, move || Sample::Coherent(sampler.reading()), judge);
    assert_eq!(clock.snapshot().failed, Some(Failed::BeforeRename));
    assert!(clock.stop().unwrap().is_ok());
    let snapshot = clock.snapshot();
    assert_eq!(
        (snapshot.stopped, snapshot.failed),
        (true, None),
        "{snapshot:?}"
    );
}

/// A panic of the sampler under the lock of a read of the limit poisons the clock: the snapshot
/// says broken and the count moves, so the scheduler wakes and the health report says it. A panic
/// of the closure lets the lock go first: the clock stays whole, and the snapshot and the count do
/// not move. Break: no guard, and the first read leaves no broken mark.
#[test]
fn a_panic_under_the_lock_of_a_read_of_the_limit_marks_the_clock_broken() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let (started, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    let sampler = host.clone();
    let panics = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&panics);
    let clock = Arc::new(SharedClock::new(
        started,
        move || {
            assert!(
                !panicking.swap(false, std::sync::atomic::Ordering::SeqCst),
                "a panic in the sampler of a test"
            );
            Sample::Coherent(sampler.reading())
        },
        judge,
    ));
    let changes = clock.changes();
    let reading = Arc::clone(&clock);
    let closure = std::thread::spawn(move || {
        reading.with_limit_and_wall(|_, _| panic!("a panic in the closure of a test"))
    });
    assert!(closure.join().is_err());
    assert!(!clock.snapshot().broken, "a panic of the closure");
    assert_eq!(*changes.borrow(), 0);
    assert!(clock.with_limit(|limit| limit.is_ok()).unwrap());
    panics.store(true, std::sync::atomic::Ordering::SeqCst);
    let reading = Arc::clone(&clock);
    let sampled = std::thread::spawn(move || reading.with_limit_and_wall(|_, _| ()).map(|_| ()));
    assert!(sampled.join().is_err());
    assert!(clock.snapshot().broken);
    assert_eq!(*changes.borrow(), 1);
    assert_eq!(clock.with_limit(|_| ()), Err(ClockGone::Poisoned));
}
