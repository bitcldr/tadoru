#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::file::{WriteStep, hook};
use super::*;
use tadoru_core::Clock::{Assumed, Synchronized, Unconfirmed, Wrong};

/// 2026-11-11T15:00:00Z.
const T: u64 = 1_794_409_200;
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
const NANO: Duration = Duration::from_nanos(1);

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The two clocks of a host that a test moves by hand.
#[derive(Debug, Clone, Copy)]
struct Host {
    wall: SystemTime,
    boot: Duration,
}

impl Host {
    fn new() -> Self {
        Self {
            wall: at(T),
            boot: Duration::from_secs(1_000),
        }
    }

    fn reading(&self) -> Reading {
        Reading::new(self.wall, self.boot)
    }

    /// Time passes, on both clocks.
    fn pass(&mut self, by: Duration) -> Reading {
        self.wall += by;
        self.boot += by;
        self.reading()
    }

    /// The wall clock alone moves forward.
    fn jump(&mut self, by: Duration) -> Reading {
        self.wall += by;
        self.reading()
    }

    /// The wall clock alone moves back.
    fn jump_back(&mut self, by: Duration) -> Reading {
        self.wall -= by;
        self.reading()
    }
}

fn start(dir: &Path, host: &Host) -> (ZoneClock, Started) {
    ZoneClock::start(dir, host.reading(), Reliance::Nothing)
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

fn ends(clock: &ZoneClock) -> Option<HoldEnd> {
    clock.hold().map(Hold::ends)
}

/// A clock started at `T` and stopped at `T`, so the file holds `T` with the mark clear.
fn clean_file(dir: &Path) {
    let host = Host::new();
    let (clock, _) = start(dir, &host);
    clock.stop(host.reading()).unwrap();
}

/// The wall moves 660 seconds while the boot clock moves 60: a forward step of 600 seconds. The
/// hold begins at the clock time of the old anchor, 60 seconds of boot time on, and the clock then
/// moves by boot time alone.
#[test]
fn a_forward_step_holds_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::New);
    assert!(started.unwritten.is_none());

    host.pass(MINUTE);
    let tick = clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    assert_eq!(tick.step, Some(Step::Forward(Duration::from_secs(600))));
    assert!(!tick.ended && tick.unwritten.is_none());
    assert_eq!(
        clock.hold(),
        Some(&Hold::new(
            at(T + 60),
            Duration::from_secs(600),
            HoldEnd::Quiet
        ))
    );
    assert_eq!(clock.now(host.reading()), at(T + 60));
    assert_eq!(
        text(dir.path()),
        "# The state of the zone clock of this node (ADR-156, ADR-334). The server writes this file.
version = 1
time = 2026-11-11T15:01:00Z
running = true
held = true

[hold]
since = 2026-11-11T15:01:00Z
steps = 600
ends = \"quiet\"
"
    );
    let later = host.pass(MINUTE);
    assert!(clock.tick(later, Synchronized).step.is_none());
    assert_eq!(clock.now(later), at(T + 120), "boot time alone moves it");
    assert_eq!(ends(&clock), Some(HoldEnd::Quiet));
}

/// The wall moves back 540 seconds while the boot clock moves 60: a backward step of 600 seconds,
/// which adds nothing to the forward steps.
#[test]
fn a_backward_step_holds_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    let tick = clock.tick(host.jump_back(Duration::from_secs(600)), Synchronized);
    assert_eq!(tick.step, Some(Step::Backward(Duration::from_secs(600))));
    assert_eq!(
        clock.hold(),
        Some(&Hold::new(at(T + 60), Duration::ZERO, HoldEnd::Quiet))
    );
    assert_eq!(clock.now(host.reading()), at(T + 60));
}

/// A step is a change of more than 300 seconds: exactly 300 is none, one nanosecond more is one,
/// either way.
#[test]
fn five_minutes_is_no_step() {
    let limit = Duration::from_secs(300);
    for (forward, by, step) in [
        (true, limit, None),
        (true, limit + NANO, Some(Step::Forward(limit + NANO))),
        (false, limit, None),
        (false, limit + NANO, Some(Step::Backward(limit + NANO))),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let (mut clock, _) = start(dir.path(), &host);
        host.pass(MINUTE);
        let reading = match forward {
            true => host.jump(by),
            false => host.jump_back(by),
        };
        let tick = clock.tick(reading, Synchronized);
        assert_eq!(tick.step, step, "{forward} {by:?}");
        assert_eq!(clock.hold().is_some(), step.is_some(), "{forward} {by:?}");
        assert_eq!(clock.now(reading), at(T + 60), "{forward} {by:?}");
    }
}

/// A correction under the step moves the wall and not the clock, because the anchor stays
/// (review ZC-P-001). Corrections that add up to more than 5 minutes hold the clock, in either
/// direction (ADR-354, review ZC-A-001). Corrections that add up to 300 seconds or less never hold.
#[test]
fn corrections_that_add_up_hold_the_clock() {
    for forward in [true, false] {
        let jump = |host: &mut Host, by: u64| match forward {
            true => host.jump(Duration::from_secs(by)),
            false => host.jump_back(Duration::from_secs(by)),
        };
        // The control: 100 and 200 seconds, and then 0, are 300 seconds in all.
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let (mut clock, _) = start(dir.path(), &host);
        for (minute, by) in [(1, 100), (2, 200), (3, 0)] {
            host.pass(MINUTE);
            let reading = jump(&mut host, by);
            let tick = clock.tick(reading, Synchronized);
            assert!(
                tick.step.is_none() && tick.drift.is_none(),
                "{forward} {minute}"
            );
            assert_eq!(clock.now(reading), at(T + 60 * minute), "{forward}");
        }
        assert!(clock.hold().is_none(), "{forward}");

        // Two corrections of 200 seconds: the second one holds.
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let (mut clock, _) = start(dir.path(), &host);
        host.pass(MINUTE);
        assert!(
            clock
                .tick(jump(&mut host, 200), Synchronized)
                .drift
                .is_none()
        );
        host.pass(MINUTE);
        let reading = jump(&mut host, 200);
        let tick = clock.tick(reading, Synchronized);
        assert!(tick.step.is_none(), "{forward}");
        let (drift, steps) = match forward {
            true => (
                Step::Forward(Duration::from_secs(400)),
                Duration::from_secs(400),
            ),
            false => (Step::Backward(Duration::from_secs(400)), Duration::ZERO),
        };
        assert_eq!(tick.drift, Some(drift), "{forward}");
        assert_eq!(
            clock.hold(),
            Some(&Hold::new(at(T + 120), steps, HoldEnd::Quiet)),
            "{forward}"
        );
        assert_eq!(stored(dir.path()).hold(), clock.hold());
        assert_eq!(
            clock.now(reading),
            at(T + 120),
            "the clock stays on boot time"
        );
        // The quiet hour ends the hold, and the anchor takes the wall.
        let end = host.pass(HOUR);
        assert!(clock.tick(end, Synchronized).ended);
        assert_eq!(clock.now(end), end.wall());
    }
}

/// A start 200 seconds behind a clean file begins at the file, and one correction of 200 seconds
/// back then puts the clock 400 seconds ahead of the wall, which holds (review ZC-A-001).
#[test]
fn a_start_behind_the_file_and_one_correction_hold() {
    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.boot += HOUR;
    host.jump_back(Duration::from_secs(200));
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::Clean);
    assert_eq!(clock.now(host.reading()), at(T));
    host.pass(MINUTE);
    let tick = clock.tick(host.jump_back(Duration::from_secs(200)), Synchronized);
    assert_eq!(tick.drift, Some(Step::Backward(Duration::from_secs(400))));
    assert_eq!(ends(&clock), Some(HoldEnd::Quiet));
}

/// A suspend moves both clocks, so it is no step, and the clock time is the wall after it. The
/// control: the wall moves 8 hours and the boot clock 1 minute, which is a step.
#[test]
fn a_suspend_is_no_step() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    let woke = host.pass(8 * HOUR);
    assert!(clock.tick(woke, Synchronized).step.is_none());
    assert_eq!(clock.now(woke), woke.wall());
    assert!(clock.hold().is_none());

    host.pass(MINUTE);
    let paused = host.jump(8 * HOUR - MINUTE);
    assert_eq!(
        clock.tick(paused, Synchronized).step,
        Some(Step::Forward(8 * HOUR - MINUTE))
    );
    assert!(clock.hold().is_some());
}

/// A step, then a quiet hour of boot time. Before the hour the hold stays under every gate. At
/// the hour it stays under `Wrong`, `Unconfirmed` and `Assumed`, and ends under `Synchronized`,
/// with the clock on the wall. A correction of 200 seconds inside the hour is no step, and the
/// hour counts boot time, not wall time.
#[test]
fn the_quiet_hour_ends_a_hold_only_with_the_gate_synchronized() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    host.pass(30 * MINUTE);
    assert!(
        clock
            .tick(host.jump(Duration::from_secs(200)), Synchronized)
            .step
            .is_none()
    );
    let early = host.pass(30 * MINUTE - NANO);
    let tick = clock.tick(early, Synchronized);
    assert!(
        !tick.ended && clock.hold().is_some(),
        "one nanosecond early"
    );
    let hour = host.pass(NANO);
    for gate in [Wrong, Unconfirmed, Assumed] {
        assert!(!clock.tick(hour, gate).ended, "{gate:?}");
        assert_eq!(ends(&clock), Some(HoldEnd::Quiet), "{gate:?}");
    }
    let tick = clock.tick(hour, Synchronized);
    assert!(tick.ended && tick.unwritten.is_none());
    assert!(clock.hold().is_none());
    assert_eq!(clock.now(hour), hour.wall());
    let file = stored(dir.path());
    assert_eq!((file.hold(), file.running()), (None, true));
    assert_eq!(file.time(), at(T + 60 + 600 + 200 + 3_600));
    let after = host.pass(MINUTE);
    assert!(
        clock.tick(after, Synchronized).step.is_none(),
        "the end moved the baseline"
    );
    assert_eq!(clock.now(after), after.wall());
}

/// A further step starts the quiet hour again and adds its forward part. A backward step starts it
/// again and adds nothing.
#[test]
fn a_further_step_starts_the_quiet_hour_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    host.pass(30 * MINUTE);
    let tick = clock.tick(host.jump(Duration::from_secs(400)), Synchronized);
    assert_eq!(tick.step, Some(Step::Forward(Duration::from_secs(400))));
    assert_eq!(clock.hold().unwrap().steps(), Duration::from_secs(1_000));
    assert_eq!(clock.hold().unwrap().since(), at(T + 60));
    assert!(!clock.tick(host.pass(30 * MINUTE), Synchronized).ended);
    let tick = clock.tick(host.jump_back(Duration::from_secs(400)), Synchronized);
    assert_eq!(tick.step, Some(Step::Backward(Duration::from_secs(400))));
    assert_eq!(clock.hold().unwrap().steps(), Duration::from_secs(1_000));
    assert_eq!(
        stored(dir.path()).hold().unwrap().steps(),
        Duration::from_secs(1_000)
    );
    assert!(!clock.tick(host.pass(59 * MINUTE), Synchronized).ended);
    assert!(clock.tick(host.pass(MINUTE), Synchronized).ended);
}

/// A crash during a hold: the start keeps the hold of the file, and its quiet hour counts from the
/// start, because a restart keeps no boot time.
#[test]
fn a_crash_during_a_hold_stays_held() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    let hold = *clock.hold().unwrap();
    host.pass(50 * MINUTE);
    drop(clock);

    host.pass(5 * MINUTE);
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::Kept);
    assert_eq!(clock.hold(), Some(&hold));
    assert!(!clock.tick(host.pass(59 * MINUTE), Synchronized).ended);
    assert!(clock.tick(host.pass(MINUTE), Synchronized).ended);
}

/// A clean stop keeps a hold and its end, and clears the mark. The control: a clean stop of a
/// running clock starts running.
#[test]
fn a_clean_stop_keeps_a_hold_and_clears_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (clock, _) = start(dir.path(), &host);
    clock.stop(host.pass(MINUTE)).unwrap();
    assert!(!stored(dir.path()).running());
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::Clean);
    assert!(clock.hold().is_none());

    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    let hold = *clock.hold().unwrap();
    clock.stop(host.pass(MINUTE)).unwrap();
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::Kept);
    assert_eq!(clock.hold(), Some(&hold));
    assert!(stored(dir.path()).running(), "the start sets the mark");

    // A hold of the resume stays one over a clean stop.
    hook::fail(&[WriteStep::Write]);
    clock.tick(host.pass(HOUR), Assumed);
    assert_eq!(ends(&clock), Some(HoldEnd::Resume));
    clock.stop(host.pass(MINUTE)).unwrap();
    let (mut clock, started) = start(dir.path(), &host);
    assert_eq!(
        (started.found, ends(&clock)),
        (Found::Kept, Some(HoldEnd::Resume))
    );
    assert!(!clock.tick(host.pass(2 * HOUR), Synchronized).ended);
}

/// The writes of the clock, for the crash and failure tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// The running mark of a start, over the file of a clean stop.
    Mark,
    /// The write of a step that holds the clock.
    Hold,
    /// The end of a hold after its quiet hour.
    End,
    /// The hourly write of a running clock.
    Hourly,
    /// The stop of a running clock.
    Stop,
    /// The stop of a held clock.
    StopHeld,
    /// The resume of a held clock.
    Resume,
    /// The resume of a clock whose hold of the resume is on the disk.
    ResumeOfResume,
    /// The end of the outage of the stopped server after its quiet hour.
    OutageEnd,
}

const WRITES: [Write; 9] = [
    Write::Mark,
    Write::Hold,
    Write::End,
    Write::Hourly,
    Write::Stop,
    Write::StopHeld,
    Write::Resume,
    Write::ResumeOfResume,
    Write::OutageEnd,
];

/// Make the state before `write` in `dir`, then run `write` with `arm` set just before it.
/// Returns the text of the file before the write.
fn run_write(dir: &Path, host: &mut Host, write: Write, arm: impl FnOnce()) -> String {
    clean_file(dir);
    host.pass(MINUTE);
    if write == Write::Mark {
        let before = text(dir);
        arm();
        let (clock, _) = start(dir, host);
        drop(clock);
        return before;
    }
    let (mut clock, _) = start(dir, host);
    if matches!(
        write,
        Write::End | Write::StopHeld | Write::Resume | Write::ResumeOfResume
    ) {
        host.pass(MINUTE);
        clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    }
    if write == Write::ResumeOfResume {
        // The hourly write fails, and the hold of the resume after it reaches the disk.
        hook::fail(&[WriteStep::Write]);
        clock.tick(host.pass(HOUR), Assumed);
        assert_eq!(stored(dir).hold().map(Hold::ends), Some(HoldEnd::Resume));
    }
    let before = text(dir);
    match write {
        Write::Mark => {}
        Write::Hold => {
            host.pass(MINUTE);
            arm();
            clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
        }
        Write::End => {
            host.pass(HOUR);
            arm();
            clock.tick(host.reading(), Synchronized);
        }
        Write::Hourly => {
            host.pass(HOUR);
            arm();
            clock.tick(host.reading(), Assumed);
        }
        Write::OutageEnd => {
            // The start after the clean file opened an outage, and its quiet hour ends it.
            assert_eq!(clock.outage(), Some(at(T)));
            host.pass(HOUR);
            arm();
            clock.tick(host.reading(), Synchronized);
        }
        Write::Stop | Write::StopHeld => {
            arm();
            let _ = clock.stop(host.pass(MINUTE));
            return before;
        }
        Write::Resume | Write::ResumeOfResume => {
            arm();
            let _ = clock.resume(host.pass(MINUTE), Assumed);
        }
    }
    drop(clock);
    before
}

/// The start after a crash: what it found, the end of its hold, and the start of its outage.
fn restart(dir: &Path, host: &mut Host) -> (Found, Option<HoldEnd>, Option<SystemTime>) {
    host.pass(MINUTE);
    let (clock, started) = start(dir, host);
    assert!(!dir.join(NEW).exists(), "the start removes the .new");
    assert!(started.unwritten.is_none());
    assert!(stored(dir).running(), "the start sets the mark");
    (started.found, ends(&clock), clock.outage())
}

/// The wall time of the tick that ends the outage in [`run_write`]: the clean file at `T`, a
/// minute, then the quiet hour.
const OUTAGE_END: u64 = T + 60 + 3_600;

/// A crash after each step of each write. After the rename and before the sync of the directory a
/// power loss can also bring back the file before it, with the `.new` beside it, so both images
/// start. Every start holds, except the start after a stop of a running clock whose rename is on
/// the disk.
#[test]
fn a_crash_after_each_step_of_a_write() {
    use Found::{Clean, Kept, Unclean};
    let (quiet, resume) = (Some(HoldEnd::Quiet), Some(HoldEnd::Resume));
    for write in WRITES {
        for step in [
            WriteStep::Write,
            WriteStep::Sync,
            WriteStep::Rename,
            WriteStep::SyncDirectory,
        ] {
            let images: &[bool] = match step {
                WriteStep::Rename => &[false, true],
                _ => &[false],
            };
            for &lost in images {
                let dir = tempfile::tempdir().unwrap();
                let mut host = Host::new();
                let before = run_write(dir.path(), &mut host, write, || hook::crash_after(step));
                hook::revive();
                let renamed = matches!(step, WriteStep::Rename | WriteStep::SyncDirectory);
                if lost {
                    std::fs::write(dir.path().join(NEW), text(dir.path())).unwrap();
                    std::fs::write(dir.path().join(FILE), &before).unwrap();
                }
                let on_disk = renamed && !lost;
                let expected = match (write, on_disk) {
                    (Write::ResumeOfResume, false) => (Kept, resume),
                    (Write::Stop, true) => (Clean, None),
                    (Write::Hold | Write::StopHeld, true) => (Kept, quiet),
                    (Write::End | Write::StopHeld | Write::Resume, false) => (Kept, quiet),
                    _ => (Unclean, quiet),
                };
                let (found, ends, outage) = restart(dir.path(), &mut host);
                assert_eq!((found, ends), expected, "{write:?} {step:?} lost {lost}");
                if write == Write::OutageEnd {
                    // The end of the outage on the disk opens a new outage from its time, and the
                    // file before it opens the old one again.
                    let start = match on_disk {
                        true => OUTAGE_END,
                        false => T,
                    };
                    assert_eq!(outage, Some(at(start)), "{step:?} lost {lost}");
                }
            }
        }
    }
}

/// A crash before any write of the run, and a `.new` cut short beside a clean file: each start
/// holds for a quiet hour.
#[test]
fn a_crash_before_a_write_and_a_partial_new_hold() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    clean_file(dir.path());
    let (clock, _) = start(dir.path(), &host);
    drop(clock);
    let (found, ends, _) = restart(dir.path(), &mut host);
    assert_eq!((found, ends), (Found::Unclean, Some(HoldEnd::Quiet)));

    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    std::fs::write(dir.path().join(NEW), "version = 1\ntime = 2026-11").unwrap();
    let (clock, started) = start(dir.path(), &Host::new());
    assert_eq!(started.found, Found::Unclean);
    assert_eq!(
        clock.hold(),
        Some(&Hold::new(at(T), Duration::ZERO, HoldEnd::Quiet))
    );
    assert_eq!(stored(dir.path()).hold(), clock.hold());
}

/// A write that fails, then a restart before any good write: the hold of the resume is on the
/// disk where a write reached its rename after the failure, and the file before the failure holds
/// otherwise. Each failure is one entry: the write, then the write of the hold of the resume.
#[test]
fn a_restart_after_a_failed_write_sees_what_reached_the_disk() {
    use Found::{Clean, Kept, Unclean};
    let (quiet, resume) = (Some(HoldEnd::Quiet), Some(HoldEnd::Resume));
    let early = [WriteStep::Write, WriteStep::Sync, WriteStep::Rename];
    for write in WRITES {
        for first in early.into_iter().chain([WriteStep::SyncDirectory]) {
            for second in [None, Some(WriteStep::Write), Some(WriteStep::SyncDirectory)] {
                let dir = tempfile::tempdir().unwrap();
                let mut host = Host::new();
                let steps: Vec<WriteStep> = [Some(first), second].into_iter().flatten().collect();
                run_write(dir.path(), &mut host, write, || hook::fail(&steps));
                let stops = matches!(write, Write::Stop | Write::StopHeld);
                // A stop writes once, so its second failure stays in the queue: use it up.
                assert_eq!(hook::fails_left(), usize::from(stops && second.is_some()));
                while hook::fails_left() > 0 {
                    let _ = write_nothing();
                }
                // The hold of the resume reaches the disk where its own write reached its rename.
                let failure_state = !stops && second != Some(WriteStep::Write);
                let renamed = first == WriteStep::SyncDirectory;
                let expected = match write {
                    Write::Stop if renamed => (Clean, None),
                    Write::Stop => (Unclean, quiet),
                    Write::StopHeld => (Kept, quiet),
                    _ if failure_state => (Kept, resume),
                    Write::ResumeOfResume if !renamed => (Kept, resume),
                    Write::Mark if !renamed => (Clean, None),
                    Write::Hold if renamed => (Kept, quiet),
                    Write::End | Write::Resume if !renamed => (Kept, quiet),
                    _ => (Unclean, quiet),
                };
                let (found, ends, outage) = restart(dir.path(), &mut host);
                assert_eq!(
                    (found, ends),
                    expected,
                    "{write:?} {first:?} then {second:?}"
                );
                if write == Write::OutageEnd {
                    // The repair writes the frozen time, and the end alone the time of its tick.
                    let start = match (failure_state, renamed) {
                        (false, true) => OUTAGE_END,
                        _ => T,
                    };
                    assert_eq!(outage, Some(at(start)), "{first:?} then {second:?}");
                }
            }
        }
    }
}

/// A power loss after a failed repair (review ZC-003). The disk holds a hold of the resume, synced.
/// The resume renames its clear, and the sync of the directory fails. The repair renames the hold
/// of the resume again, and its sync of the directory fails too. The file that a process restart
/// sees is the repair. A power loss can bring back any file since the last synced one: the hold
/// before, which holds until the resume, or the clear between, which holds only a quiet hour.
#[test]
fn a_power_loss_after_a_failed_repair_can_show_the_clear() {
    use Found::{Kept, Unclean};
    let images = [
        ("the repair", None, (Kept, Some(HoldEnd::Resume))),
        ("the hold before", Some(true), (Kept, Some(HoldEnd::Resume))),
        ("the clear", Some(false), (Unclean, Some(HoldEnd::Quiet))),
    ];
    for (name, image, expected) in images {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let (mut clock, _) = start(dir.path(), &host);
        hook::fail(&[WriteStep::Write]);
        clock.tick(host.pass(HOUR), Assumed);
        let before = text(dir.path());
        assert!(before.contains("ends = \"resume\""), "{before}");
        hook::fail(&[WriteStep::SyncDirectory, WriteStep::SyncDirectory]);
        let resumed = host.pass(MINUTE);
        assert!(matches!(
            clock.resume(resumed, Assumed),
            Err(ResumeRefused::Unwritten(_))
        ));
        assert_eq!(hook::fails_left(), 0);
        drop(clock);
        let clear = Stored::new(resumed.wall(), true, None).to_text();
        match image {
            None => assert!(text(dir.path()).contains("ends = \"resume\""), "{name}"),
            Some(true) => std::fs::write(dir.path().join(FILE), &before).unwrap(),
            Some(false) => std::fs::write(dir.path().join(FILE), &clear).unwrap(),
        }
        let (found, ends, _) = restart(dir.path(), &mut host);
        assert_eq!((found, ends), expected, "{name}");
    }
}

/// A pause inside a sample: between the first read of the boot clock and the read of the wall,
/// or between the wall and the second read. The bracket of one second rejects the try, and the
/// next try reads both clocks again (review ZC-001). A pause in every try gives an incoherent
/// sample, which pairs the wall with the later boot read, so the clock is behind the wall.
#[test]
fn a_pause_inside_a_sample_is_tried_again() {
    let pause = 8 * HOUR;
    for before_the_wall in [true, false] {
        // Each try reads boot, wall, boot. The host pauses inside the first try alone.
        let host = std::cell::Cell::new(Host::new());
        let reads = std::cell::Cell::new(0u32);
        let sample = Reading::sample(
            || {
                // Read 0 comes before the read of the wall, and read 1 after it.
                let read = reads.get();
                reads.set(read + 1);
                let mut now = host.get();
                if !before_the_wall && read == 1 {
                    now.pass(pause);
                    host.set(now);
                }
                let boot = now.boot;
                if before_the_wall && read == 0 {
                    now.pass(pause);
                    host.set(now);
                }
                boot
            },
            || host.get().wall,
        );
        let expected = Reading::new(at(T) + pause, Duration::from_secs(1_000) + pause);
        let Sample::Coherent(reading) = sample else {
            panic!("{before_the_wall}: {sample:?}");
        };
        // The pause came before the second try, so the second try reads the host after it.
        assert_eq!(reading, expected, "{before_the_wall}");
        assert_eq!(reads.get(), 4, "two tries");
    }

    // A pause in every try, between the wall and the second boot read.
    let host = std::cell::Cell::new(Host::new());
    let reads = std::cell::Cell::new(0u32);
    let sample = Reading::sample(
        || {
            let read = reads.get();
            reads.set(read + 1);
            let mut now = host.get();
            if read % 2 == 1 {
                now.pass(pause);
                host.set(now);
            }
            now.boot
        },
        || host.get().wall,
    );
    assert_eq!(reads.get(), 6, "three tries of two boot reads each");
    let Sample::Incoherent(reading) = sample else {
        panic!("{sample:?}");
    };
    let real = host.get();
    assert_eq!(reading.boot(), real.boot);
    assert_eq!(
        reading.wall(),
        real.wall - pause,
        "the wall of the last try, read before its pause"
    );
}

/// The bracket is one second exactly: two boot reads one second apart make a coherent sample at
/// the first try, and one nanosecond more makes it try again (review ZC-F-002).
#[test]
fn the_bracket_of_a_sample_is_one_second() {
    for (gap, reads_expected) in [(SECOND, 2u32), (SECOND + NANO, 4)] {
        // The host waits `gap` between the read of the wall and the second boot read, in the
        // first try alone.
        let host = std::cell::Cell::new(Host::new());
        let reads = std::cell::Cell::new(0u32);
        let sample = Reading::sample(
            || {
                let read = reads.get();
                reads.set(read + 1);
                let mut now = host.get();
                if read == 1 {
                    now.pass(gap);
                    host.set(now);
                }
                now.boot
            },
            || host.get().wall,
        );
        assert!(matches!(sample, Sample::Coherent(_)), "{gap:?}: {sample:?}");
        assert_eq!(reads.get(), reads_expected, "{gap:?}");
    }
}

/// An incoherent sample holds the clock: at a start, at a tick, and it is refused at a resume.
/// The reading puts the clock behind the wall, never ahead of it.
#[test]
fn an_incoherent_sample_holds_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.pass(MINUTE);
    let (mut clock, started) = ZoneClock::start(
        dir.path(),
        Sample::Incoherent(host.reading()),
        Reliance::Nothing,
    );
    assert_eq!(started.found, Found::Unsampled);
    assert_eq!(ends(&clock), Some(HoldEnd::Quiet));
    let reading = host.pass(MINUTE);
    assert!(matches!(
        clock.resume(Sample::Incoherent(reading), Assumed),
        Err(ResumeRefused::Unsampled)
    ));
    assert!(clock.hold().is_some());
    clock.resume(reading, Assumed).unwrap();
    assert!(clock.hold().is_none());

    let tick = clock.tick(Sample::Incoherent(host.pass(MINUTE)), Synchronized);
    assert!(tick.unsampled && tick.step.is_none());
    assert_eq!(ends(&clock), Some(HoldEnd::Quiet));
    assert_eq!(stored(dir.path()).hold(), clock.hold());
    // The quiet hour starts again at each incoherent sample.
    clock.tick(Sample::Incoherent(host.pass(30 * MINUTE)), Synchronized);
    assert!(!clock.tick(host.pass(59 * MINUTE), Synchronized).ended);
    assert!(clock.tick(host.pass(MINUTE), Synchronized).ended);
}

/// Use up the failures that a stop left in the queue of the hook.
fn write_nothing() -> Result<(), ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Stored::new(at(T), false, None))
}

/// A failed write in the running server holds the clock until the resume: a quiet hour under
/// `Synchronized` does not end it, the next tick writes the hold, and a resume ends it.
#[test]
fn a_failed_write_holds_until_the_resume() {
    for write in [Write::Hold, Write::End, Write::Hourly, Write::Resume] {
        for step in [WriteStep::Write, WriteStep::SyncDirectory] {
            let dir = tempfile::tempdir().unwrap();
            let mut host = Host::new();
            clean_file(dir.path());
            let (mut clock, _) = start(dir.path(), &host);
            host.pass(MINUTE);
            clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
            let failed = match write {
                Write::Hold => {
                    host.pass(MINUTE);
                    hook::fail(&[step, step]);
                    let tick = clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
                    tick.unwritten.is_some()
                }
                Write::End | Write::Hourly => {
                    if write == Write::Hourly {
                        clock.resume(host.pass(MINUTE), Assumed).unwrap();
                    }
                    hook::fail(&[step, step]);
                    let tick = clock.tick(host.pass(HOUR), Synchronized);
                    tick.unwritten.is_some() && !tick.ended
                }
                _ => {
                    hook::fail(&[step, step]);
                    matches!(
                        clock.resume(host.pass(MINUTE), Assumed),
                        Err(ResumeRefused::Unwritten(_))
                    )
                }
            };
            assert!(failed, "{write:?} {step:?}");
            assert_eq!(hook::fails_left(), 0);
            // The hold keeps its start and its steps, and only its end changes.
            let (since, steps) = match write {
                Write::Hold => (at(T + 60), Duration::from_secs(1_200)),
                Write::Hourly => (at(T + 720 + 3_600), Duration::ZERO),
                _ => (at(T + 60), Duration::from_secs(600)),
            };
            assert_eq!(
                clock.hold(),
                Some(&Hold::new(since, steps, HoldEnd::Resume)),
                "{write:?} {step:?}"
            );
            let tick = clock.tick(host.pass(MINUTE), Synchronized);
            assert!(tick.unwritten.is_none(), "the next tick writes again");
            assert_eq!(
                stored(dir.path()).hold().map(Hold::ends),
                Some(HoldEnd::Resume)
            );
            let tick = clock.tick(host.pass(2 * HOUR), Synchronized);
            assert!(!tick.ended, "{write:?} {step:?}");
            let resumed = host.pass(MINUTE);
            clock.resume(resumed, Assumed).unwrap();
            assert!(clock.hold().is_none());
            assert_eq!(clock.now(resumed), resumed.wall());
            assert_eq!(stored(dir.path()).hold(), None);
        }
    }
}

/// The write of the running mark fails at each step: the start answers it, and holds until the
/// resume, so this run sweeps nothing (ADR-156 point 10).
#[test]
fn a_failed_running_mark_runs_no_sweep() {
    for step in [
        WriteStep::Write,
        WriteStep::Sync,
        WriteStep::Rename,
        WriteStep::SyncDirectory,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        clean_file(dir.path());
        hook::fail(&[step, step]);
        let (mut clock, started) = start(dir.path(), &host);
        assert_eq!(started.found, Found::Clean);
        assert!(started.unwritten.is_some(), "{step:?}");
        assert_eq!(ends(&clock), Some(HoldEnd::Resume), "{step:?}");
        assert!(!clock.tick(host.pass(2 * HOUR), Synchronized).ended);
        assert!(clock.hold().is_some());
    }
}

/// The gate `Wrong` refuses the resume, and nothing changes, in memory or on the disk. Another
/// gate lets it end a hold of the quiet hour and a hold of the resume.
#[test]
fn the_resume_is_refused_under_the_gate_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Synchronized);
    let (hold, file) = (*clock.hold().unwrap(), text(dir.path()));
    let reading = host.pass(MINUTE);
    assert!(matches!(
        clock.resume(reading, Wrong),
        Err(ResumeRefused::Wrong)
    ));
    assert_eq!((clock.hold(), text(dir.path())), (Some(&hold), file));
    assert_eq!(clock.now(reading), at(T + 120));

    clock.resume(reading, Assumed).unwrap();
    assert!(clock.hold().is_none());
    assert_eq!(clock.now(reading), reading.wall());

    hook::fail(&[WriteStep::Write]);
    clock.tick(host.pass(HOUR), Assumed);
    assert_eq!(ends(&clock), Some(HoldEnd::Resume));
    clock.resume(host.pass(MINUTE), Unconfirmed).unwrap();
    assert!(clock.hold().is_none());
    assert_eq!(stored(dir.path()).hold(), None);
}

/// A resume trusts the wall as it is, and the step test counts from it: a jump that no tick saw
/// before the resume is no step at the next tick (review ZC-P-002).
#[test]
fn a_resume_before_the_next_tick_resets_the_step_test() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (mut clock, _) = start(dir.path(), &host);
    host.pass(MINUTE);
    let jumped = host.jump(Duration::from_secs(600));
    clock.resume(jumped, Assumed).unwrap();
    assert_eq!(clock.now(jumped), jumped.wall());
    let next = host.pass(MINUTE);
    let tick = clock.tick(next, Synchronized);
    assert!(tick.step.is_none() && clock.hold().is_none());
    assert_eq!(clock.now(next), next.wall());
}

/// The clock never begins before the time of the file, and a wall more than 300 seconds before it
/// is a step back across the stop, which holds. A wall after it runs, and opens the outage.
#[test]
fn a_backward_gap_at_a_start_holds() {
    for (back, found) in [
        (Duration::from_secs(300), Found::Clean),
        (Duration::from_secs(300) - NANO, Found::Clean),
        (Duration::from_secs(300) + NANO, Found::BackwardGap),
        (Duration::from_millis(300_500), Found::BackwardGap),
    ] {
        let dir = tempfile::tempdir().unwrap();
        clean_file(dir.path());
        let mut host = Host::new();
        host.boot += HOUR;
        host.jump_back(back);
        let (mut clock, started) = start(dir.path(), &host);
        assert_eq!(started.found, found, "{back:?}");
        assert_eq!(clock.file_time(), Some(at(T)));
        assert_eq!(clock.now(host.reading()), at(T), "{back:?}");
        let expected =
            (found == Found::BackwardGap).then(|| Hold::new(at(T), Duration::ZERO, HoldEnd::Quiet));
        assert_eq!(clock.hold(), expected.as_ref(), "{back:?}");
        let later = host.pass(MINUTE);
        assert!(clock.tick(later, Synchronized).step.is_none());
        assert_eq!(
            clock.now(later),
            at(T + 60),
            "the anchor stays at the floor"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.pass(Duration::from_secs(3 * 86_400));
    let (clock, started) = start(dir.path(), &host);
    assert_eq!(started.found, Found::Clean);
    assert_eq!(clock.now(host.reading()), host.wall);
}

/// The hourly write moves the time of the file: no write before the hour of boot time, and one at
/// it, rounded down.
#[test]
fn an_hourly_write_moves_the_time_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    host.wall += Duration::from_millis(500);
    let (mut clock, _) = start(dir.path(), &host);
    clock.tick(host.pass(HOUR - NANO), Synchronized);
    assert_eq!(stored(dir.path()).time(), at(T));
    let tick = clock.tick(host.pass(NANO), Synchronized);
    assert!(tick.unwritten.is_none());
    assert!(text(dir.path()).contains("\ntime = 2026-11-11T16:00:00Z\n"));
    assert_eq!(clock.published(), Some(&stored(dir.path())));
}

/// A start where a zone relies on the clock and the file is missing: the clock holds until the
/// resume, and the new file holds that hold, so a restart holds again. The control: no zone relies
/// on it, and the clock starts new.
#[test]
fn a_missing_file_holds_where_a_zone_relies_on_the_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let (clock, started) = ZoneClock::start(dir.path(), host.reading(), Reliance::Nothing);
    assert_eq!((started.found, clock.hold()), (Found::New, None));

    let dir = tempfile::tempdir().unwrap();
    let (mut clock, started) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    assert_eq!(started.found, Found::Lost);
    assert_eq!(
        clock.hold(),
        Some(&Hold::new(at(T), Duration::ZERO, HoldEnd::Resume))
    );
    assert_eq!(stored(dir.path()).hold(), clock.hold());
    assert_eq!(clock.outage(), None, "no file, no outage");
    assert!(!clock.tick(host.pass(2 * HOUR), Synchronized).ended);
    drop(clock);
    let (mut clock, started) =
        ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
    assert_eq!(
        (started.found, ends(&clock)),
        (Found::Kept, Some(HoldEnd::Resume))
    );
    let resumed = host.pass(MINUTE);
    clock.resume(resumed, Assumed).unwrap();
    assert_eq!(
        clock.limit(resumed, Assumed).map(|limit| limit.through),
        Ok(resumed.wall())
    );
}

/// A file that does not read holds until the resume under both values of `Reliance`, and its bytes
/// stay through the ticks, the hourly write and the stop. A restart holds again. The resume moves
/// it to `aging.clock.damaged` and writes a new file. The fixtures of a later version are not TOML
/// and are over 64 KiB, so the version must be read first (review ZC2-P-003).
#[test]
fn a_file_that_does_not_read_holds_and_is_kept() {
    let later = "version = 2\n".to_owned();
    let fixtures = [
        (
            "version = 1\ntime = 2026-11",
            ClockUnread::Damaged("it is not TOML"),
        ),
        (&*format!("{later}what = [\n"), ClockUnread::Version(2)),
        (
            &*format!("{later}{}", "#".repeat(64 * 1024)),
            ClockUnread::Version(2),
        ),
    ];
    for (text_of, why) in fixtures {
        for reliance in [Reliance::RecordExpiry, Reliance::Nothing] {
            let context = format!("{why:?} {reliance:?}");
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(FILE), text_of).unwrap();
            let mut host = Host::new();
            let (mut clock, started) = ZoneClock::start(dir.path(), host.reading(), reliance);
            assert_eq!(started.found, Found::Unread(why.clone()), "{context}");
            assert!(started.unwritten.is_none(), "{context}");
            assert_eq!(ends(&clock), Some(HoldEnd::Resume), "{context}");
            for _ in 0..3 {
                assert!(
                    !clock.tick(host.pass(HOUR), Synchronized).ended,
                    "{context}"
                );
            }
            assert_eq!(
                clock.limit(host.reading(), Synchronized),
                Err(Blocked::Held(HoldEnd::Resume))
            );
            clock.stop(host.pass(MINUTE)).unwrap();
            assert_eq!(text(dir.path()), text_of, "{context}: the file is kept");
            let (mut clock, started) = ZoneClock::start(dir.path(), host.pass(MINUTE), reliance);
            assert_eq!(started.found, Found::Unread(why.clone()), "{context}");
            let resumed = host.pass(MINUTE);
            clock.resume(resumed, Assumed).unwrap();
            assert_eq!(
                std::fs::read_to_string(dir.path().join(DAMAGED)).unwrap(),
                text_of,
                "{context}"
            );
            assert_eq!(stored(dir.path()).hold(), None, "{context}");
            let limit = clock
                .limit(resumed, Assumed)
                .expect("the resume ends the hold");
            assert_eq!(
                (limit.through, limit.outage),
                (resumed.wall(), None),
                "{context}"
            );
        }
    }
}

/// The resume over a file that did not read, at each result of its move aside (review
/// ZC2-P-001). A failed rename moves nothing, and a second resume moves the file. A failed sync of
/// the directory leaves the file aside, holds until the resume, and writes that hold. A process
/// restart then holds, and a power loss that brings the old file back holds too. A second resume
/// does not move the copy again.
#[test]
fn a_resume_over_a_file_that_did_not_read_survives_each_failure() {
    let damaged = "version = 1\ntime = 2026-11";
    let setup = || {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(FILE), damaged).unwrap();
        let mut host = Host::new();
        let (clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
        host.pass(MINUTE);
        (dir, host, clock)
    };
    let copy = |dir: &Path| std::fs::read_to_string(dir.join(DAMAGED)).ok();

    // The rename fails: nothing moved, and the next resume moves it.
    let (dir, mut host, mut clock) = setup();
    hook::fail(&[WriteStep::Aside]);
    let answer = clock.resume(host.reading(), Assumed);
    assert!(matches!(answer, Err(ResumeRefused::Unwritten(_))));
    assert_eq!(
        (text(dir.path()), copy(dir.path())),
        (damaged.to_owned(), None)
    );
    assert_eq!(ends(&clock), Some(HoldEnd::Resume));
    clock.resume(host.pass(MINUTE), Assumed).unwrap();
    assert_eq!(copy(dir.path()).as_deref(), Some(damaged));

    // The sync of the directory fails: the file is aside, and the repair holds on the disk.
    let (dir, mut host, mut clock) = setup();
    hook::fail(&[WriteStep::AsideSync]);
    assert!(matches!(
        clock.resume(host.reading(), Assumed),
        Err(ResumeRefused::Unwritten(_))
    ));
    assert_eq!(hook::fails_left(), 0);
    assert_eq!(copy(dir.path()).as_deref(), Some(damaged));
    assert_eq!(
        stored(dir.path()).hold().map(Hold::ends),
        Some(HoldEnd::Resume)
    );
    assert_eq!(
        clock.limit(host.reading(), Assumed),
        Err(Blocked::Held(HoldEnd::Resume))
    );
    // A second resume goes on with the write, and leaves the copy.
    std::fs::write(dir.path().join(DAMAGED), "a mark of the copy").unwrap();
    clock.resume(host.pass(MINUTE), Assumed).unwrap();
    assert_eq!(copy(dir.path()).as_deref(), Some("a mark of the copy"));
    assert_eq!(stored(dir.path()).hold(), None);

    // The same failure, then the restarts that a crash and a power loss can give.
    for image in ["the repair", "the old file", "no file"] {
        let (dir, mut host, mut clock) = setup();
        let mut fails = vec![WriteStep::AsideSync];
        if image == "no file" {
            fails.push(WriteStep::Write);
        }
        hook::fail(&fails);
        assert!(matches!(
            clock.resume(host.reading(), Assumed),
            Err(ResumeRefused::Unwritten(_))
        ));
        assert_eq!(hook::fails_left(), 0, "{image}");
        drop(clock);
        if image == "the old file" {
            std::fs::write(dir.path().join(FILE), damaged).unwrap();
        }
        let (clock, started) =
            ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
        let expected = match image {
            "the repair" => Found::Kept,
            "the old file" => Found::Unread(ClockUnread::Damaged("it is not TOML")),
            _ => Found::Lost,
        };
        assert_eq!(started.found, expected, "{image}");
        assert_eq!(ends(&clock), Some(HoldEnd::Resume), "{image}");
    }
}

/// A crash after each step of the move aside, and a failure of the new file or of its repair after
/// a good move. Each disk image restarts under both values of `Reliance` (review ZC2-001). The copy
/// keeps its octets, a second resume leaves a copy that it did not make, and a restart never runs
/// a clock that a hold should stop.
#[test]
fn a_resume_over_a_file_that_did_not_read_survives_each_crash() {
    let damaged = "version = 1\ntime = 2026-11";
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum After {
        /// No file: the move aside is on the disk, and nothing came after it.
        Gone,
        /// The old file, which a power loss brings back after an unsynced rename.
        Old,
        /// The new file of the resume, with no hold, and the running mark set.
        Cleared,
        /// The repair: the hold of the resume.
        Repair,
    }
    /// A case: its name, the failures of the hook, the step a crash stops after, and the disk
    /// images that a restart can find.
    type Case<'a> = (&'a str, Vec<WriteStep>, Option<WriteStep>, &'a [After]);
    let cases: [Case<'_>; 5] = [
        (
            "a crash after the rename",
            vec![],
            Some(WriteStep::Aside),
            &[After::Gone, After::Old],
        ),
        (
            "a crash after the sync",
            vec![],
            Some(WriteStep::AsideSync),
            &[After::Gone],
        ),
        (
            "the new file and its repair fail",
            vec![WriteStep::Write, WriteStep::Write],
            None,
            &[After::Gone],
        ),
        (
            "the new file fails at the directory, and its repair before the rename",
            vec![WriteStep::SyncDirectory, WriteStep::Write],
            None,
            &[After::Cleared],
        ),
        (
            "the new file fails, and its repair holds",
            vec![WriteStep::Write],
            None,
            &[After::Repair],
        ),
    ];
    for (name, fails, crash, images) in cases {
        for &image in images {
            for reliance in [Reliance::RecordExpiry, Reliance::Nothing] {
                let context = format!("{name}, {image:?}, {reliance:?}");
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join(FILE), damaged).unwrap();
                let mut host = Host::new();
                let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), reliance);
                hook::fail(&fails);
                if let Some(step) = crash {
                    hook::crash_after(step);
                }
                let _ = clock.resume(host.pass(MINUTE), Assumed);
                hook::revive();
                assert_eq!(hook::fails_left(), 0, "{context}");
                drop(clock);
                let copy = std::fs::read_to_string(dir.path().join(DAMAGED)).ok();
                assert_eq!(copy.as_deref(), Some(damaged), "{context}: the copy");
                if image == After::Old {
                    std::fs::write(dir.path().join(FILE), damaged).unwrap();
                }
                let on_disk = read(dir.path());
                let shown = match &on_disk {
                    ClockFile::Missing => After::Gone,
                    ClockFile::Unread(_) => After::Old,
                    ClockFile::Read(stored) if stored.hold().is_some() => After::Repair,
                    ClockFile::Read(_) => After::Cleared,
                };
                assert_eq!(shown, image, "{context}: the disk");
                let restarted = host.pass(MINUTE);
                let (mut clock, started) = ZoneClock::start(dir.path(), restarted, reliance);
                let (found, end) = match (image, reliance) {
                    (After::Gone, Reliance::RecordExpiry) => (Found::Lost, Some(HoldEnd::Resume)),
                    (After::Gone, Reliance::Nothing) => (Found::New, None),
                    (After::Old, _) => (
                        Found::Unread(ClockUnread::Damaged("it is not TOML")),
                        Some(HoldEnd::Resume),
                    ),
                    (After::Cleared, _) => (Found::Unclean, Some(HoldEnd::Quiet)),
                    (After::Repair, _) => (Found::Kept, Some(HoldEnd::Resume)),
                };
                assert_eq!((started.found, ends(&clock)), (found, end), "{context}");
                let limit = clock.limit(restarted, Synchronized);
                match end {
                    Some(ends) => assert_eq!(limit, Err(Blocked::Held(ends)), "{context}"),
                    None => assert!(matches!(limit, Ok(Limit { outage: None, .. })), "{context}"),
                }
                // A second resume leaves a copy that it did not make, and writes the new file.
                if image != After::Old {
                    std::fs::write(dir.path().join(DAMAGED), "a mark of the copy").unwrap();
                }
                clock.resume(host.pass(MINUTE), Assumed).unwrap();
                let copy = std::fs::read_to_string(dir.path().join(DAMAGED)).unwrap();
                let expected = match image {
                    After::Old => damaged,
                    _ => "a mark of the copy",
                };
                assert_eq!(
                    copy, expected,
                    "{context}: the copy after the second resume"
                );
                assert_eq!(stored(dir.path()).hold(), None, "{context}");
            }
        }
    }
}

/// The resume over a file that did not read finds the file gone, and goes on: nothing to move,
/// then the sync and the new file. A directory in the place of the copy refuses the move, and the
/// error names the copy (review ZC2-A-001). The file then stays, and the clock holds.
#[test]
fn a_resume_finds_the_file_gone_or_the_copy_in_the_way() {
    let damaged = "version = 1\ntime = 2026-11";
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), damaged).unwrap();
    let mut host = Host::new();
    let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    std::fs::remove_file(dir.path().join(FILE)).unwrap();
    clock.resume(host.pass(MINUTE), Assumed).unwrap();
    assert_eq!(stored(dir.path()).hold(), None);
    assert!(!dir.path().join(DAMAGED).exists(), "nothing was moved");

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), damaged).unwrap();
    std::fs::create_dir(dir.path().join(DAMAGED)).unwrap();
    std::fs::write(dir.path().join(DAMAGED).join("x"), "x").unwrap();
    let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    let Err(ResumeRefused::Unwritten(error)) = clock.resume(host.pass(MINUTE), Assumed) else {
        panic!("the copy is in the way");
    };
    assert!(error.to_string().contains(DAMAGED), "{error}");
    assert_eq!(text(dir.path()), damaged);
    assert_eq!(ends(&clock), Some(HoldEnd::Resume));
    clock.tick(host.pass(2 * HOUR), Synchronized);
    assert_eq!(text(dir.path()), damaged, "no write over the file");
}

/// A forward jump of the wall while the server was stopped opens the outage: a record before the
/// time of the file goes, and one inside the outage waits. The time of the file stays at the start
/// of the outage through the hourly write. The quiet hour under `Synchronized` ends it, and the
/// file then takes the clock time.
#[test]
fn a_forward_jump_while_stopped_opens_an_outage() {
    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.pass(2 * 86_400 * SECOND);
    let (mut clock, started) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    assert_eq!((started.found, clock.hold()), (Found::Clean, None));
    let limit = clock.limit(host.reading(), Synchronized).unwrap();
    assert_eq!(limit.outage, Some(at(T)));
    assert_eq!(limit.through, at(T));
    assert_eq!(limit.now, at(T + 2 * 86_400));
    // A sweep at that limit removes the record before the outage and keeps the one inside it. The
    // control: a sweep at now would remove both.
    let records = zone_with_expiry(&[T - 1, T + 86_400]);
    let after = |limit: SystemTime| match records
        .remove_expired(
            zone::Expiry::new(seconds_down(limit)).unwrap(),
            zone::SerialScheme::Increment,
            UNIX_EPOCH,
        )
        .unwrap()
        .outcome
    {
        zone::SweepOutcome::Removes { zone, .. } => zone,
        other => panic!("a sweep that removes, not {other:?}"),
    };
    let swept = after(limit.through);
    assert_eq!(
        swept.next_expiry(),
        zone::Expiry::new(T + 86_400),
        "the one inside waits"
    );
    assert_eq!(swept.records(), records.records() - 1);
    assert_eq!(after(limit.now).next_expiry(), None, "the control");
    assert_eq!(
        stored(dir.path()).time(),
        at(T),
        "the start keeps the time of the file"
    );

    // At 59 minutes of boot time no gate ends the outage.
    let early = clock.tick(host.pass(59 * MINUTE), Synchronized);
    assert!(!early.outage_ended && early.unwritten.is_none());
    assert_eq!(clock.outage(), Some(at(T)));
    let tick = clock.tick(host.pass(MINUTE), Assumed);
    assert!(tick.unwritten.is_none() && !tick.outage_ended);
    assert_eq!(
        stored(dir.path()).time(),
        at(T),
        "the hourly write keeps it too"
    );
    assert_eq!(clock.outage(), Some(at(T)));

    let end = host.pass(MINUTE);
    let tick = clock.tick(end, Synchronized);
    assert!(tick.outage_ended && !tick.ended);
    assert_eq!(clock.outage(), None);
    assert_eq!(stored(dir.path()).time(), whole(end.wall()));
    assert_eq!(
        clock.limit(end, Synchronized).map(|limit| limit.through),
        Ok(end.wall())
    );
}

/// The zone `home.arpa` with `record_expiry`, and one address for each expiry time of `times`.
fn zone_with_expiry(times: &[u64]) -> zone::Zone {
    let mut text =
        String::from("$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.53\n");
    for (n, time) in times.iter().enumerate() {
        let mark = crate::moment::to_datetime(at(*time));
        text.push_str(&format!("r{n} A 192.0.2.{} ;expires={mark}\n", n + 1));
    }
    zone::Zone::read_files(
        zone::ZoneId::new("home-arpa").unwrap(),
        dns_proto::Name::from_text("home.arpa").unwrap(),
        &zone::Files::one(&text).with_record_expiry(true),
    )
    .unwrap()
}

/// The wall time in whole seconds, as the file writes it.
fn whole(time: SystemTime) -> SystemTime {
    at(seconds_down(time))
}

/// A crash and a restart inside the outage, before the real deadline: the new start opens the
/// same outage, so the record inside it still waits. The end of the outage and of the hold of the
/// crash come at one tick.
#[test]
fn a_crash_and_a_restart_before_the_real_deadline() {
    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.pass(2 * 86_400 * SECOND);
    let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    clock.tick(host.pass(HOUR), Assumed);
    clock.tick(host.pass(10 * MINUTE), Assumed);
    drop(clock);
    let (mut clock, started) =
        ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
    assert_eq!(started.found, Found::Unclean);
    assert_eq!(
        clock.outage(),
        Some(at(T)),
        "the same outage, not a new one"
    );
    assert_eq!(
        clock.limit(host.reading(), Synchronized),
        Err(Blocked::Held(HoldEnd::Quiet))
    );
    let end = host.pass(HOUR);
    let tick = clock.tick(end, Synchronized);
    assert!(tick.ended && tick.outage_ended);
    assert_eq!(
        clock.limit(end, Synchronized).map(|limit| limit.through),
        Ok(end.wall())
    );
}

/// The write of the end of an outage fails (review ZC2-P-002). The run stays blocked in every case.
/// A failure before the rename keeps the frozen time, so a restart opens the old outage. A failed
/// sync of the directory with a good repair keeps it too, because the repair writes the frozen
/// time. A failed sync with a failed repair leaves the file of the end, so a restart opens a new
/// outage from that file, later than the old one.
#[test]
fn the_end_of_an_outage_is_on_the_disk_before_the_limit_moves() {
    for (fails, old) in [
        (vec![WriteStep::Write, WriteStep::Write], true),
        (vec![WriteStep::SyncDirectory], true),
        (vec![WriteStep::SyncDirectory, WriteStep::Write], false),
    ] {
        let context = format!("{fails:?}");
        let dir = tempfile::tempdir().unwrap();
        clean_file(dir.path());
        let mut host = Host::new();
        host.pass(2 * 86_400 * SECOND);
        let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
        let end = host.pass(HOUR);
        hook::fail(&fails);
        let tick = clock.tick(end, Synchronized);
        assert!(tick.unwritten.is_some() && !tick.outage_ended, "{context}");
        assert_eq!(hook::fails_left(), 0, "{context}");
        assert_eq!(
            clock.limit(end, Synchronized),
            Err(Blocked::Held(HoldEnd::Resume)),
            "{context}"
        );
        drop(clock);
        let (clock, _) = ZoneClock::start(dir.path(), host.pass(MINUTE), Reliance::RecordExpiry);
        let expected = match old {
            true => at(T),
            false => whole(end.wall()),
        };
        assert_eq!(clock.outage(), Some(expected), "{context}");
    }
}

/// The order of the limit: the gate, then the clock, then the outage (review ZC2-P-004).
#[test]
fn the_limit_takes_the_gate_then_the_clock_then_the_outage() {
    let dir = tempfile::tempdir().unwrap();
    clean_file(dir.path());
    let mut host = Host::new();
    host.pass(HOUR);
    let (mut clock, _) = ZoneClock::start(dir.path(), host.reading(), Reliance::RecordExpiry);
    let now = host.reading();
    for gate in [Wrong, Unconfirmed] {
        assert_eq!(clock.limit(now, gate), Err(Blocked::Gate(gate)));
    }
    for gate in [Assumed, Synchronized] {
        let limit = clock.limit(now, gate).unwrap();
        assert_eq!(
            (limit.through, limit.outage),
            (at(T), Some(at(T))),
            "{gate:?}"
        );
        assert_eq!(
            clock.limit(Sample::Incoherent(now), gate),
            Err(Blocked::Unsampled),
            "{gate:?}"
        );
    }
    // A held clock with an outage gives the clock, and the gate still comes first.
    host.pass(MINUTE);
    clock.tick(host.jump(Duration::from_secs(600)), Assumed);
    let now = host.reading();
    assert_eq!(clock.limit(now, Wrong), Err(Blocked::Gate(Wrong)));
    assert_eq!(
        clock.limit(now, Synchronized),
        Err(Blocked::Held(HoldEnd::Quiet))
    );
    // The resume ends the hold and the outage: the limit is the wall.
    let resumed = host.pass(MINUTE);
    clock.resume(resumed, Assumed).unwrap();
    let limit = clock.limit(resumed, Assumed).unwrap();
    assert_eq!((limit.through, limit.outage), (resumed.wall(), None));
}

/// A file as the model writes it: the time, the mark, and the start, the steps and the end of the
/// hold, in whole seconds.
type Published = (u64, bool, Option<(u64, u64, HoldEnd)>);

/// The model of the generated test: the rules of the Design, written again from the inputs
/// alone. It never reads the clock under test, so a clock that moves its anchor, its hold or its
/// file in any other way fails the test (reviews ZC-004 and ZC-A-007).
#[derive(Debug)]
struct Model {
    anchor: (SystemTime, Duration),
    last: Reading,
    /// The start, the steps and the end of the hold, exact.
    hold: Option<(SystemTime, Duration, HoldEnd)>,
    quiet_from: Duration,
    written_at: Duration,
    unwritten: bool,
    /// The time, the mark and the hold of the last good write, in the whole seconds of the file.
    published: Option<Published>,
    /// The failures that the hook still holds: each write meets one and fails.
    fails: usize,
    /// The start of the open outage, which each write keeps as the time of the file.
    outage: Option<SystemTime>,
    /// The time of the file at the last start, read from the disk: no limit passes it while an
    /// outage is open.
    floor: Option<SystemTime>,
    /// The file did not read at the last start, and nothing writes over it.
    keeps_file: bool,
}

/// The text that the generated test puts in the place of the file, which does not read.
const GARBAGE: &str = "version = 1\ntime = 2026-11";

/// Seconds since 1970, rounded down, and a duration in seconds, rounded up.
fn seconds_down(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn seconds_up(by: Duration) -> u64 {
    by.as_secs() + u64::from(by.subsec_nanos() > 0)
}

/// Wall less boot, in signed nanoseconds.
fn model_offset(at: Reading) -> i128 {
    at.wall().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i128 - at.boot().as_nanos() as i128
}

/// A file in the whole seconds of the model.
fn literal(stored: &Stored) -> Published {
    let hold = stored.hold().map(|hold| {
        (
            seconds_down(hold.since()),
            hold.steps().as_secs(),
            hold.ends(),
        )
    });
    (seconds_down(stored.time()), stored.running(), hold)
}

/// The file that the model wrote, for the start after it.
fn image((time, running, hold): Published) -> Stored {
    let hold =
        hold.map(|(since, steps, ends)| Hold::new(at(since), Duration::from_secs(steps), ends));
    Stored::new(at(time), running, hold)
}

/// More than 300 seconds either way: the signed size, as a step.
fn model_step(change: i128) -> Option<Step> {
    let size = Duration::from_nanos(change.unsigned_abs() as u64);
    match change {
        c if c > 300_000_000_000 => Some(Step::Forward(size)),
        c if c < -300_000_000_000 => Some(Step::Backward(size)),
        _ => None,
    }
}

fn forward_of(step: Step) -> Duration {
    match step {
        Step::Forward(size) => size,
        Step::Backward(_) => Duration::ZERO,
    }
}

impl Model {
    fn now(&self, at: Reading) -> SystemTime {
        self.anchor.0 + (at.boot() - self.anchor.1)
    }

    fn hold_quiet(&mut self, at: Reading, forward: Duration) {
        let now = self.now(at);
        self.hold = Some(match self.hold {
            None => (now, forward, HoldEnd::Quiet),
            Some((since, steps, ends)) => (since, steps + forward, ends),
        });
        self.quiet_from = at.boot();
    }

    /// One write: it fails where the hook still holds a failure.
    fn write(&mut self, at: Reading, time: SystemTime, running: bool) -> bool {
        if self.keeps_file {
            return true;
        }
        if self.fails > 0 {
            self.fails -= 1;
            return false;
        }
        let hold = self
            .hold
            .map(|(since, steps, ends)| (seconds_down(since), seconds_up(steps), ends));
        self.published = Some((seconds_down(time), running, hold));
        self.written_at = at.boot();
        self.unwritten = false;
        true
    }

    /// The time of a write: frozen at the start of an open outage.
    fn time_to_write(&self, at: Reading) -> SystemTime {
        self.outage.unwrap_or_else(|| self.now(at))
    }

    fn failed(&mut self, at: Reading) {
        let now = self.now(at);
        self.hold = Some(match self.hold {
            None => (now, Duration::ZERO, HoldEnd::Resume),
            Some((since, steps, _)) => (since, steps, HoldEnd::Resume),
        });
        self.unwritten = true;
        self.write(at, self.time_to_write(at), true);
    }

    fn publish_or_hold(&mut self, at: Reading) -> bool {
        let written = self.write(at, self.time_to_write(at), true);
        if !written {
            self.failed(at);
        }
        written
    }

    /// The resume of a coherent sample under an open gate. The move aside of a file that did not
    /// read meets no failure here, because the generated failures are of the four steps of a write.
    fn resume(&mut self, at: Reading) -> bool {
        self.keeps_file = false;
        self.release(at)
    }

    /// The end of a hold or the resume: the write first, and the change only after it.
    fn release(&mut self, at: Reading) -> bool {
        let saved = self.hold.take();
        let written = self.write(at, at.wall(), true);
        self.hold = saved;
        match written {
            true => {
                self.hold = None;
                self.outage = None;
                self.anchor = (at.wall(), at.boot());
                self.last = at;
            }
            false => self.failed(at),
        }
        written
    }

    /// A start on the file `on_disk`, with no `.new` beside it.
    fn start(
        on_disk: &ClockFile,
        at: Reading,
        coherent: bool,
        fails: usize,
        reliance: Reliance,
    ) -> (Self, Found) {
        let stored = match on_disk {
            ClockFile::Read(stored) => Some(*stored),
            _ => None,
        };
        let file_time = stored.map(|stored| stored.time());
        let begins = file_time.map_or(at.wall(), |time| time.max(at.wall()));
        let behind = file_time
            .and_then(|time| time.duration_since(at.wall()).ok())
            .is_some_and(|gap| gap > Duration::from_secs(300));
        let quiet = Some((begins, Duration::ZERO, HoldEnd::Quiet));
        let resume = Some((begins, Duration::ZERO, HoldEnd::Resume));
        let (found, hold) = match (on_disk, stored.and_then(|stored| stored.hold().copied())) {
            (ClockFile::Unread(why), _) => (Found::Unread(why.clone()), resume),
            (ClockFile::Missing, _) if reliance == Reliance::RecordExpiry => (Found::Lost, resume),
            (_, Some(hold)) => (Found::Kept, Some((hold.since(), hold.steps(), hold.ends()))),
            _ if stored.is_some_and(|stored| stored.running()) => (Found::Unclean, quiet),
            _ if !coherent => (Found::Unsampled, quiet),
            _ if behind => (Found::BackwardGap, quiet),
            _ if stored.is_none() => (Found::New, None),
            _ => (Found::Clean, None),
        };
        let mut model = Self {
            anchor: (begins, at.boot()),
            last: at,
            hold,
            quiet_from: at.boot(),
            written_at: at.boot(),
            unwritten: false,
            published: None,
            fails,
            outage: file_time.filter(|time| *time < begins),
            floor: file_time,
            keeps_file: matches!(on_disk, ClockFile::Unread(_)),
        };
        model.publish_or_hold(at);
        (model, found)
    }
}

/// The rules over generated runs: steps, corrections, drift, suspends, quiet hours under each
/// gate, incoherent samples, resumes, failed writes at each step, crashes and clean stops. The
/// model of its own says the hold, the clock time and the file, and the test holds the clock to
/// it after each operation. It also counts each transition, so a change of the generator cannot
/// leave one out.
#[test]
fn the_clock_follows_its_rules_over_generated_runs() {
    use rand::{Rng, SeedableRng};

    const STEPS: [WriteStep; 4] = [
        WriteStep::Write,
        WriteStep::Sync,
        WriteStep::Rename,
        WriteStep::SyncDirectory,
    ];
    const GATES: [Clock; 4] = [Wrong, Unconfirmed, Assumed, Synchronized];
    // Steps, drifts, ends, failed writes, kept holds of the resume, backward gaps, resumes of a
    // hold, incoherent samples, ends of an outage, limits inside an outage, lost or damaged files.
    let mut seen = [0u32; 11];
    for seed in 0..32u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let (mut clock, _) = start(dir.path(), &host);
        let (mut model, _) = Model::start(
            &ClockFile::Missing,
            host.reading(),
            true,
            0,
            Reliance::Nothing,
        );
        for op in 0..50 {
            let context = format!("seed {seed} op {op}");
            let mut fails = 0;
            if rng.random_bool(0.15) {
                fails = rng.random_range(1..=2usize);
                let steps: Vec<WriteStep> =
                    (0..fails).map(|_| STEPS[rng.random_range(0..4)]).collect();
                hook::fail(&steps);
            }
            model.fails = fails;
            let coherent = rng.random_bool(0.9);
            let sample = |reading: Reading| match coherent {
                true => Sample::Coherent(reading),
                false => Sample::Incoherent(reading),
            };
            match rng.random_range(0..10) {
                0..=6 => {
                    let pass = [SECOND, MINUTE, 59 * MINUTE, 61 * MINUTE][rng.random_range(0..4)];
                    host.pass(pass);
                    let change = [0, 0, 100, 200, 300, 301, 600, 7_200][rng.random_range(0..8)];
                    let change = Duration::from_secs(change);
                    match rng.random_bool(0.5) {
                        true => host.jump(change),
                        false => host.jump_back(change.min(Duration::from_secs(7_000))),
                    };
                    let gate = GATES[rng.random_range(0..4)];
                    let at = host.reading();
                    let tick = clock.tick(sample(at), gate);
                    let (mut step, mut drift, mut ended, mut outage_ended) =
                        (None, None, false, false);
                    if !coherent {
                        model.hold_quiet(at, Duration::ZERO);
                        model.publish_or_hold(at);
                    } else {
                        step = model_step(model_offset(at) - model_offset(model.last));
                        model.last = at;
                        let gap = at.wall().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i128
                            - model.now(at).duration_since(UNIX_EPOCH).unwrap().as_nanos() as i128;
                        if let Some(step) = step {
                            model.hold_quiet(at, forward_of(step));
                            model.publish_or_hold(at);
                        } else if let Some(gap) = model_step(gap).filter(|_| model.hold.is_none()) {
                            drift = Some(gap);
                            model.hold_quiet(at, forward_of(gap));
                            model.publish_or_hold(at);
                        } else if model
                            .hold
                            .is_some_and(|(_, _, ends)| ends == HoldEnd::Quiet)
                            && gate == Synchronized
                            && at.boot() - model.quiet_from >= HOUR
                        {
                            let outage = model.outage.is_some();
                            ended = model.release(at);
                            outage_ended = ended && outage;
                        } else if model.hold.is_none()
                            && model.outage.is_some()
                            && gate == Synchronized
                            && at.boot() - model.quiet_from >= HOUR
                        {
                            outage_ended = model.release(at);
                        } else if model.unwritten || at.boot() - model.written_at >= HOUR {
                            model.publish_or_hold(at);
                        }
                    }
                    assert_eq!(tick.step, step, "{context}");
                    assert_eq!(tick.drift, drift, "{context}");
                    assert_eq!(tick.ended, ended, "{context}");
                    assert_eq!(tick.outage_ended, outage_ended, "{context}");
                    seen[8] += u32::from(outage_ended);
                    assert_eq!(tick.unsampled, !coherent, "{context}");
                    seen[0] += u32::from(step.is_some());
                    seen[1] += u32::from(drift.is_some());
                    seen[2] += u32::from(ended);
                    seen[3] += u32::from(tick.unwritten.is_some());
                    seen[7] += u32::from(!coherent);
                }
                7 => {
                    let gate = GATES[rng.random_range(0..4)];
                    let at = host.pass(SECOND);
                    let held = model.hold.is_some();
                    let answer = clock.resume(sample(at), gate);
                    match (gate, coherent) {
                        (Wrong, _) => {
                            assert!(matches!(answer, Err(ResumeRefused::Wrong)), "{context}")
                        }
                        (_, false) => {
                            assert!(matches!(answer, Err(ResumeRefused::Unsampled)), "{context}")
                        }
                        _ => match model.resume(at) {
                            true => {
                                assert!(answer.is_ok(), "{context}");
                                seen[6] += u32::from(held);
                            }
                            false => assert!(
                                matches!(answer, Err(ResumeRefused::Unwritten(_))),
                                "{context}"
                            ),
                        },
                    }
                }
                8 => {
                    // A crash, then a start. The file can go, or be damaged, while the server is
                    // stopped, and a zone can rely on the clock at the start.
                    drop(clock);
                    host.pass(MINUTE);
                    match rng.random_range(0..10) {
                        0 => std::fs::remove_file(dir.path().join(FILE)).unwrap(),
                        1 => std::fs::write(dir.path().join(FILE), GARBAGE).unwrap(),
                        _ => {}
                    }
                    let reliance = match rng.random_bool(0.5) {
                        true => Reliance::RecordExpiry,
                        false => Reliance::Nothing,
                    };
                    let on_disk = read(dir.path());
                    let (next, started) =
                        ZoneClock::start(dir.path(), sample(host.reading()), reliance);
                    clock = next;
                    let found;
                    (model, found) =
                        Model::start(&on_disk, host.reading(), coherent, fails, reliance);
                    assert_eq!(started.found, found, "{context}");
                    seen[10] += u32::from(matches!(found, Found::Lost | Found::Unread(_)));
                    seen[4] +=
                        u32::from(found == Found::Kept && ends(&clock) == Some(HoldEnd::Resume));
                }
                _ => {
                    // A clean stop and a start. The wall can move back while the server is stopped.
                    let at = host.pass(SECOND);
                    let stop_time = model.time_to_write(at);
                    let stopped = model.write(at, stop_time, false);
                    assert_eq!(clock.stop(at).is_ok(), stopped, "{context}");
                    host.pass(MINUTE);
                    if rng.random_bool(0.3) {
                        host.jump_back(Duration::from_secs(600));
                    }
                    let on_disk = read(dir.path());
                    // A good stop wrote the image of the model, and the restart starts from that
                    // image, so a stop that drops a hold fails here (review ZC-F-001). After a
                    // failed stop the disk holds one of two files, and the restart reads it.
                    let on_disk = match (stopped, model.keeps_file, on_disk) {
                        // A file that did not read stays as it was.
                        (_, true, on_disk) => {
                            assert_eq!(text(dir.path()), GARBAGE, "{context}");
                            on_disk
                        }
                        (true, false, ClockFile::Read(on_disk)) => {
                            let expected = model.published.expect("a good stop");
                            assert_eq!(literal(&on_disk), expected, "{context}");
                            ClockFile::Read(image(expected))
                        }
                        (_, _, on_disk) => on_disk,
                    };
                    let (next, started) =
                        ZoneClock::start(dir.path(), sample(host.reading()), Reliance::Nothing);
                    clock = next;
                    let found;
                    let left = model.fails;
                    (model, found) =
                        Model::start(&on_disk, host.reading(), coherent, left, Reliance::Nothing);
                    assert_eq!(started.found, found, "{context}");
                    seen[5] += u32::from(found == Found::BackwardGap);
                }
            }
            // A failure that no write met stays for nothing: clear it.
            while hook::fails_left() > 0 {
                let _ = write_nothing();
            }
            let now = host.reading();
            let hold = model
                .hold
                .map(|(since, steps, ends)| Hold::new(since, steps, ends));
            assert_eq!(clock.hold(), hold.as_ref(), "{context}");
            assert_eq!(clock.now(now), model.now(now), "{context}");
            assert_eq!(clock.outage(), model.outage, "{context}");
            // The limit of a sweep, by the order of the gate, the clock and the outage. While an
            // outage is open no limit passes the time of the file at the start (the floor).
            let gate = GATES[rng.random_range(0..4)];
            let limit = clock.limit(now, gate);
            match (gate, model.hold) {
                (Wrong | Unconfirmed, _) => {
                    assert_eq!(limit, Err(Blocked::Gate(gate)), "{context}")
                }
                (_, Some((_, _, ends))) => assert_eq!(limit, Err(Blocked::Held(ends)), "{context}"),
                _ => {
                    let limit = limit.expect("a running clock under an open gate");
                    assert_eq!(
                        (limit.now, limit.outage),
                        (model.now(now), model.outage),
                        "{context}"
                    );
                    match model.outage {
                        Some(_) => {
                            let floor = model.floor.expect("an outage comes from a file");
                            assert!(limit.through <= floor, "{context}");
                            assert!(limit.through <= limit.now, "{context}");
                        }
                        None => assert_eq!(limit.through, limit.now, "{context}"),
                    }
                }
            }
            let expected = limit;
            seen[9] += u32::from(matches!(
                expected,
                Ok(Limit {
                    outage: Some(_),
                    ..
                })
            ));
            assert_eq!(clock.unwritten, model.unwritten, "{context}");
            // After a good write the disk holds it, in the literal seconds of the model.
            if model.keeps_file {
                assert_eq!(text(dir.path()), GARBAGE, "{context}: the file is kept");
            } else if !model.unwritten {
                let on_disk = literal(&stored(dir.path()));
                assert_eq!(Some(on_disk), model.published, "{context}");
            }
        }
    }
    assert!(
        seen.iter().all(|&count| count > 0),
        "steps, drifts, ends, failed writes, kept holds of the resume, backward gaps, resumes of \
         a hold, incoherent samples, ends of an outage, limits inside an outage, lost or damaged \
         files: {seen:?}"
    );
}
