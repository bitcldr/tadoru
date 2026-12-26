#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use tadoru_core::Clock::{Assumed, Synchronized, Unconfirmed, Wrong};

use super::super::{
    Hold, HoldEnd, Reliance, SharedClock, Stored, fail_next_write_for_tests, resume_stopped, write,
};
use super::*;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const GATES: [Clock; 4] = [Wrong, Unconfirmed, Assumed, Synchronized];

/// A wall time of the tests, `after` 2026-12-24.
fn wall(after: Duration) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_798_070_400) + after
}

/// The two clocks of a host.
#[derive(Debug, Clone, Copy)]
struct Host {
    wall: SystemTime,
    boot: Duration,
}

impl Host {
    fn new() -> Self {
        Self {
            wall: wall(Duration::ZERO),
            boot: HOUR,
        }
    }

    fn at(self) -> Reading {
        Reading::new(self.wall, self.boot)
    }

    fn pass(&mut self, by: Duration) -> Reading {
        self.wall += by;
        self.boot += by;
        self.at()
    }

    fn forward(&mut self, by: Duration) -> Reading {
        self.wall += by;
        self.at()
    }

    fn back(&mut self, by: Duration) -> Reading {
        self.wall -= by;
        self.at()
    }
}

fn started(dir: &std::path::Path, at: Reading) -> ZoneClock {
    ZoneClock::start(dir, at, Reliance::Nothing).0
}

fn signs(clock: &ZoneClock, at: Reading, gate: Clock) -> Result<SystemTime, NoSigning> {
    let time = clock.signing(Sample::Coherent(at), gate.into(), Ask::default());
    time.map(|time| time.wall())
}

fn ends(clock: &ZoneClock, at: Reading, gate: Clock) -> Result<(), WaitBlocked> {
    clock.wait_end(Sample::Coherent(at), gate)
}

fn causes(clock: &ZoneClock) -> Vec<Cause> {
    clock.record.causes.iter().collect()
}

/// A clock that runs on a fresh state root signs under both open gates and no other.
#[test]
fn a_clock_with_no_hold_signs_under_an_open_gate() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let clock = started(dir.path(), host.at());
    assert_eq!(causes(&clock), []);
    for (gate, expected) in [
        (Wrong, Err(NoSigning::Gate(Wrong))),
        (Unconfirmed, Err(NoSigning::Gate(Unconfirmed))),
        (Assumed, Ok(host.wall)),
        (Synchronized, Ok(host.wall)),
    ] {
        assert_eq!(signs(&clock, host.at(), gate), expected, "{gate:?}");
        let sample = Sample::Incoherent(host.at());
        assert_eq!(
            clock.signing(sample, gate.into(), Ask::default()),
            Err(NoSigning::Unsampled)
        );
        assert_eq!(clock.wait_end(sample, gate), Err(WaitBlocked::Unsampled));
    }
}

/// Each cause alone, made as the server makes it, with the gates that it lets sign. No cause lets a
/// wait end.
#[test]
fn each_cause_asks_for_its_gate() {
    type Make = fn(&std::path::Path, &mut Host) -> ZoneClock;
    let cases: [(Cause, bool, bool, Make); 9] = [
        (Cause::Unclean, true, true, |dir, host| {
            write(dir, &Stored::new(host.wall, true, None)).unwrap();
            started(dir, host.pass(MINUTE))
        }),
        (Cause::Forward, false, true, |dir, host| {
            let mut clock = started(dir, host.at());
            clock.tick(host.forward(HOUR), Synchronized);
            clock
        }),
        (Cause::Lost, false, true, |dir, host| {
            ZoneClock::start(dir, host.at(), Reliance::RecordExpiry).0
        }),
        (Cause::Unsampled, false, true, |dir, host| {
            let mut clock = started(dir, host.at());
            clock.tick(Sample::Incoherent(host.pass(MINUTE)), Synchronized);
            clock
        }),
        (Cause::Unwritten, false, true, |dir, host| {
            fail_next_write_for_tests(dir);
            started(dir, host.at())
        }),
        (Cause::Kept, false, true, |dir, host| {
            let hold = Hold::new(host.wall, Duration::ZERO, HoldEnd::Quiet);
            write(dir, &Stored::new(host.wall, false, Some(hold))).unwrap();
            started(dir, host.pass(MINUTE))
        }),
        (Cause::Gap, false, false, |dir, host| {
            write(dir, &Stored::new(host.wall, false, None)).unwrap();
            started(dir, host.back(HOUR))
        }),
        (Cause::Back, false, false, |dir, host| {
            let mut clock = started(dir, host.at());
            clock.tick(host.back(HOUR), Synchronized);
            clock
        }),
        (Cause::Unread, false, false, |dir, host| {
            std::fs::write(dir.join(super::super::FILE), "garbage").unwrap();
            started(dir, host.at())
        }),
    ];
    for (cause, assumed, synchronized, make) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let clock = make(dir.path(), &mut host);
        assert_eq!(causes(&clock), [cause]);
        assert!(clock.hold().is_some(), "{cause:?}");
        for gate in GATES {
            let expected = match gate {
                Wrong | Unconfirmed => Err(NoSigning::Gate(gate)),
                Assumed if assumed => Ok(host.wall),
                Synchronized if synchronized => Ok(host.wall),
                _ => Err(NoSigning::Held(cause)),
            };
            assert_eq!(
                signs(&clock, host.at(), gate),
                expected,
                "{cause:?} {gate:?}"
            );
        }
        assert_eq!(
            ends(&clock, host.at(), Synchronized),
            Err(WaitBlocked::Held(cause))
        );
    }
}

/// Of two causes at once the stricter one decides, whichever came first.
#[test]
fn the_stricter_of_two_causes_decides() {
    // 0 lets both open gates sign, 1 the gate `Synchronized` alone, and 2 none.
    let strict = [
        (Cause::Unclean, 0),
        (Cause::Forward, 1),
        (Cause::Lost, 1),
        (Cause::Unsampled, 1),
        (Cause::Unwritten, 1),
        (Cause::Kept, 1),
        (Cause::Gap, 2),
        (Cause::Back, 2),
        (Cause::Unread, 2),
    ];
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let mut clock = started(dir.path(), host.at());
    for (first, one) in strict {
        for (second, two) in strict {
            clock.record = Record::trusting(host.at(), false);
            clock.record.insert(first);
            clock.record.insert(second);
            let expected = one.max(two);
            let context = format!("{first:?} then {second:?}");
            assert_eq!(
                signs(&clock, host.at(), Assumed).is_ok(),
                expected == 0,
                "{context}"
            );
            assert_eq!(
                signs(&clock, host.at(), Synchronized).is_ok(),
                expected < 2,
                "{context}"
            );
        }
    }
}

/// A crash and a gap back at one start are two causes, though the start names the crash alone.
#[test]
fn a_crash_hides_no_gap_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    write(dir.path(), &Stored::new(host.wall, true, None)).unwrap();
    let (clock, found) = ZoneClock::start(dir.path(), host.back(HOUR), Reliance::Nothing);
    assert_eq!(found.found, super::super::Found::Unclean);
    assert_eq!(causes(&clock), [Cause::Gap, Cause::Unclean]);
    assert_eq!(
        signs(&clock, host.at(), Synchronized),
        Err(NoSigning::Held(Cause::Gap))
    );
}

/// A clean restart in the hold of a step back finds the step again, with no outage and in one, whose
/// start is the time of the file. Once the wall is past the start of the hold, only the kept hold is
/// left.
#[test]
fn a_restart_finds_a_step_back_again() {
    for stopped in [Duration::ZERO, 2 * HOUR] {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        write(dir.path(), &Stored::new(host.wall, false, None)).unwrap();
        let mut clock = started(dir.path(), host.pass(stopped));
        assert_eq!(clock.outage().is_some(), stopped > Duration::ZERO);
        host.pass(MINUTE);
        clock.tick(host.back(HOUR), Synchronized);
        clock.stop(host.pass(MINUTE)).unwrap();

        let clock = started(dir.path(), host.pass(MINUTE));
        assert_eq!(causes(&clock), [Cause::Gap, Cause::Kept], "{stopped:?}");
        assert_eq!(
            signs(&clock, host.at(), Synchronized),
            Err(NoSigning::Held(Cause::Gap)),
            "{stopped:?}"
        );
        clock.stop(host.pass(MINUTE)).unwrap();

        let clock = started(dir.path(), host.pass(2 * HOUR));
        assert_eq!(causes(&clock), [Cause::Kept], "{stopped:?}");
        assert_eq!(signs(&clock, host.at(), Synchronized), Ok(host.wall));
    }
}

/// The controls of a host whose time client can set the clock at any moment.
#[derive(Clone)]
struct Live {
    host: Arc<Mutex<Host>>,
    witness: Arc<AtomicBool>,
    /// The witness was not there at the start.
    absent: bool,
}

impl Live {
    fn new(host: Host, witness: bool) -> Self {
        Self {
            host: Arc::new(Mutex::new(host)),
            witness: Arc::new(AtomicBool::new(witness)),
            absent: !witness,
        }
    }

    /// The gate with the floor at the first wall time of the tests, less a day.
    fn verdict(&self, at: SystemTime) -> SigningGate {
        let there = self.witness.load(Ordering::SeqCst);
        let clock = match there {
            _ if at < wall(Duration::ZERO) - DAY => Wrong,
            true => Synchronized,
            false => Unconfirmed,
        };
        SigningGate {
            clock,
            came: there && self.absent,
        }
    }

    /// The clock started on this host.
    fn shared(&self, dir: &std::path::Path) -> SharedClock {
        let clock = started(dir, self.host.lock().unwrap().at());
        let (host, gate) = (self.clone(), self.clone());
        SharedClock::new(
            clock,
            move || Sample::Coherent(host.host.lock().unwrap().at()),
            |_| Synchronized,
        )
        .with_signing_judge(move |at| gate.verdict(at))
    }

    fn change(&self, change: impl FnOnce(&mut Host) -> Reading) {
        change(&mut self.host.lock().unwrap());
    }
}

fn signing(clock: &SharedClock) -> Result<SystemTime, NoSigning> {
    let moment = clock.with_signing_time(Ask::default(), |moment| moment);
    moment.unwrap().signing.map(|time| time.wall())
}

/// A boot of a host with no battery clock starts behind the file. In a run whose witness came after
/// the start, any correction that brings the wall level with the file closes the gap, and the clock
/// signs at once: here the second one does. Where the witness was there at the start, a correction
/// proves nothing, also where the wall was before the build then, which hides the witness in the
/// verdict of the gate.
#[test]
fn a_correction_closes_a_gap_back_only_where_the_witness_came() {
    for behind in [HOUR, 30 * DAY] {
        for witnessed in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut host = Host::new();
            write(dir.path(), &Stored::new(host.wall, true, None)).unwrap();
            host.back(behind);
            let live = Live::new(host, witnessed);
            let clock = live.shared(dir.path());
            let context = format!("behind {behind:?}, witnessed {witnessed}");
            assert!(signing(&clock).is_err(), "{context}");

            // A correction that leaves the wall behind by more than 5 minutes closes nothing.
            live.witness.store(true, Ordering::SeqCst);
            live.change(|host| host.forward(behind - 6 * MINUTE));
            assert_eq!(
                signing(&clock),
                Err(NoSigning::Held(Cause::Gap)),
                "{context}"
            );
            live.change(|host| host.forward(MINUTE));
            let expected = match witnessed {
                false => Ok(wall(Duration::ZERO) - 5 * MINUTE),
                true => Err(NoSigning::Held(Cause::Gap)),
            };
            assert_eq!(signing(&clock), expected, "{context}");
            clock.tick().unwrap();
            assert_eq!(signing(&clock), expected, "{context}: after the tick");
            // A step back of this run refuses in both.
            live.change(|host| host.back(6 * MINUTE));
            assert!(
                matches!(signing(&clock), Err(NoSigning::Held(_))),
                "{context}"
            );
        }
    }
}

/// The time client sets the clock between any two reads of a look. The look never gives the wall
/// time from before the correction.
#[test]
fn a_look_never_pairs_the_witness_with_the_wall_before_it() {
    let mut signed = 0;
    for correction in 0..8 {
        let dir = tempfile::tempdir().unwrap();
        let live = Live::new(Host::new(), false);
        let reads = Arc::new(AtomicU32::new(0));
        let step = {
            let (live, reads) = (live.clone(), Arc::clone(&reads));
            move || {
                if reads.fetch_add(1, Ordering::SeqCst) == correction {
                    live.change(|host| host.forward(10 * DAY));
                    live.witness.store(true, Ordering::SeqCst);
                }
            }
        };
        let (sampled, judged) = (step.clone(), step);
        let (host, gate) = (live.clone(), live.clone());
        let clock = SharedClock::new(
            started(dir.path(), live.host.lock().unwrap().at()),
            move || {
                sampled();
                Sample::Coherent(host.host.lock().unwrap().at())
            },
            |_| Synchronized,
        )
        .with_signing_judge(move |at| {
            judged();
            gate.verdict(at)
        });
        match signing(&clock) {
            Ok(at) => {
                assert_eq!(at, wall(10 * DAY), "before read {correction}");
                signed += 1;
            }
            Err(refused) => assert_eq!(refused, NoSigning::Gate(Unconfirmed), "{correction}"),
        }
    }
    assert_eq!(signed, 4, "a correction before one of the first four reads");
}

/// A gate that changes at each read gives no sample.
#[test]
fn a_gate_that_never_settles_gives_no_time() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let turns = AtomicU32::new(0);
    let clock = SharedClock::new(
        started(dir.path(), host.at()),
        move || Sample::Coherent(host.at()),
        move |_| match turns.fetch_add(1, Ordering::SeqCst) % 2 {
            0 => Assumed,
            _ => Synchronized,
        },
    );
    assert_eq!(signing(&clock), Err(NoSigning::Unsampled));
}

/// A step since the last tick refuses with no help of the gap: the wall was 4 minutes ahead of the
/// clock and is 2 minutes behind it after the step. The look changes nothing, and the next tick
/// makes the hold.
#[test]
fn a_look_sees_a_step_before_the_tick() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let mut clock = started(dir.path(), host.at());
    host.pass(MINUTE);
    clock.tick(host.forward(4 * MINUTE), Synchronized);
    assert!(clock.hold().is_none());
    host.pass(Duration::from_secs(1));
    let file = std::fs::read(dir.path().join(super::super::FILE)).unwrap();
    let before = format!("{clock:?}");
    host.back(6 * MINUTE);
    assert_eq!(
        signs(&clock, host.at(), Synchronized),
        Err(NoSigning::Held(Cause::Back))
    );
    assert_eq!(
        ends(&clock, host.at(), Synchronized),
        Err(WaitBlocked::Held(Cause::Back))
    );
    assert_eq!(format!("{clock:?}"), before, "a look changes nothing");
    assert_eq!(
        std::fs::read(dir.path().join(super::super::FILE)).unwrap(),
        file
    );
    assert!(clock.tick(host.at(), Synchronized).step.is_some());
    assert_eq!(causes(&clock), [Cause::Back]);
}

/// Corrections of 2 minutes that no tick takes for a step add up to more than 5 in a hold, where the
/// tick does not look at the gap.
#[test]
fn small_corrections_in_a_hold_add_up() {
    for forward in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        write(dir.path(), &Stored::new(host.wall, true, None)).unwrap();
        let mut clock = started(dir.path(), host.at());
        for count in 1..=3 {
            host.pass(MINUTE);
            match forward {
                true => host.forward(2 * MINUTE),
                false => host.back(2 * MINUTE),
            };
            let tick = clock.tick(host.at(), Assumed);
            assert!(tick.step.is_none() && tick.drift.is_none());
            let expected = match (count, forward) {
                (1 | 2, _) => Ok(host.wall),
                (_, true) => Err(NoSigning::Held(Cause::Forward)),
                (_, false) => Err(NoSigning::Held(Cause::Back)),
            };
            assert_eq!(signs(&clock, host.at(), Assumed), expected, "{count}");
        }
    }
}

/// The gate of the server ends the hold and the outage of the sweep, and signatures and waits keep
/// their causes and their outage until their own verdict holds for a quiet hour, or a resume.
#[test]
fn the_end_of_a_hold_ends_nothing_for_a_signature() {
    let forward = |host: &mut Host| host.forward(10 * DAY);
    let back = |host: &mut Host| host.back(HOUR);
    type Change = fn(&mut Host) -> Reading;
    let cases: [(Option<Cause>, Change); 3] = [
        (Some(Cause::Forward), forward),
        (Some(Cause::Back), back),
        (None, |host| host.at()),
    ];
    for (cause, change) in cases {
        for resumes in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let host = Host::new();
            // The time of this file opens an outage of a minute.
            write(dir.path(), &Stored::new(host.wall - MINUTE, false, None)).unwrap();
            let live = Live::new(host, false);
            let (sampler, gate) = (live.clone(), Arc::new(Mutex::new(Assumed)));
            let judge = Arc::clone(&gate);
            let clock = SharedClock::new(
                started(dir.path(), host.at()),
                move || Sample::Coherent(sampler.host.lock().unwrap().at()),
                |_| Synchronized,
            )
            .with_signing_judge(move |_| (*judge.lock().unwrap()).into());
            let pass = |by: Duration| {
                live.change(|host| host.pass(by));
                clock.tick().unwrap()
            };
            let look = || {
                let moment = clock.with_signing_time(Ask::default(), |moment| moment);
                let moment = moment.unwrap();
                (moment.signing.err(), moment.wait.end().err())
            };
            let expected = match cause {
                Some(cause) => (Some(NoSigning::Held(cause)), Some(WaitBlocked::Held(cause))),
                None => (None, Some(WaitBlocked::Outage)),
            };
            live.change(change);
            assert_eq!(clock.tick().unwrap().step.is_some(), cause.is_some());
            assert_eq!(look(), expected);
            assert!(pass(HOUR).outage_ended, "{cause:?}");
            assert_eq!(clock.held(), Some(false));
            assert_eq!(look(), expected, "{cause:?}");
            if resumes {
                clock.resume().unwrap();
                assert_eq!(look(), (None, None), "{cause:?}");
                continue;
            }
            // The quiet hour counts from the first tick that sees the witness, also a late one, and
            // not from the step or from the last tick before the witness.
            *gate.lock().unwrap() = Synchronized;
            let waits = expected.1;
            pass(HOUR);
            assert_eq!(look().1, waits, "{cause:?}");
            pass(59 * MINUTE);
            assert_eq!(look().1, waits, "{cause:?}");
            pass(MINUTE);
            assert_eq!(look(), (None, None), "{cause:?}");
        }
    }
}

/// The wall runs 6 minutes back in the last minutes of a hold, by corrections that no tick takes for
/// a step. The hold ends at its hour, and the cause stays for an hour of its own.
#[test]
fn a_drift_in_a_hold_outlives_the_hold() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    write(dir.path(), &Stored::new(host.wall, true, None)).unwrap();
    let mut clock = started(dir.path(), host.at());
    for minute in 1..=119 {
        host.pass(MINUTE);
        if (57..60).contains(&minute) {
            host.back(2 * MINUTE);
        }
        let tick = clock.tick(host.at(), Synchronized);
        assert!(tick.step.is_none() && tick.drift.is_none());
        assert_eq!(tick.ended, minute == 60);
        let expected = match minute {
            59..119 => Err(NoSigning::Held(Cause::Back)),
            _ => Ok(host.wall),
        };
        let signed = signs(&clock, host.at(), Synchronized);
        assert_eq!(signed, expected, "minute {minute}");
    }
    assert_eq!(ends(&clock, host.at(), Synchronized), Ok(()));
}

/// A wall that begins 4 minutes behind the file is no gap, and the 4 minutes count. Two more, which
/// no tick takes for a step, are a drift back.
#[test]
fn a_small_distance_at_the_start_counts() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    write(dir.path(), &Stored::new(host.wall, true, None)).unwrap();
    let clock = started(dir.path(), host.back(4 * MINUTE));
    assert_eq!(causes(&clock), [Cause::Unclean]);
    assert!(signs(&clock, host.at(), Synchronized).is_ok());
    host.back(2 * MINUTE);
    assert_eq!(
        signs(&clock, host.at(), Synchronized),
        Err(NoSigning::Held(Cause::Back))
    );
}

/// A hold that needs a resume keeps its causes however long the clock is quiet.
#[test]
fn a_hold_of_the_resume_keeps_its_causes() {
    type Make = fn(&std::path::Path);
    let cases: [(Cause, Make, Reliance); 3] = [
        (Cause::Lost, |_| {}, Reliance::RecordExpiry),
        (
            Cause::Unread,
            |dir| std::fs::write(dir.join(super::super::FILE), "garbage").unwrap(),
            Reliance::Nothing,
        ),
        (
            Cause::Unwritten,
            fail_next_write_for_tests,
            Reliance::Nothing,
        ),
    ];
    for (cause, make, reliance) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        make(dir.path());
        let mut clock = ZoneClock::start(dir.path(), host.at(), reliance).0;
        for _ in 0..3 {
            clock.tick(host.pass(HOUR), Synchronized);
            assert_eq!(causes(&clock), [cause]);
        }
        clock.resume(host.pass(MINUTE), Synchronized).unwrap();
        assert_eq!(causes(&clock), []);
    }
}

/// Generated runs of steps, small corrections, pauses, gates that differ, resumes and restarts. A
/// clock that is held always has a cause. A cause ends by a resume, or after an hour with the verdict
/// for signatures `Synchronized` and no step, whatever the gate of the server says. The hour begins
/// at a tick with that verdict.
#[test]
fn a_cause_ends_only_by_its_own_quiet_hour_or_a_resume() {
    use rand::{Rng, SeedableRng};

    // Ends by a quiet hour, by a resume, and holds that ended before their causes.
    let mut seen = [0u32; 3];
    for seed in 0..64u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        let dir = tempfile::tempdir().unwrap();
        let mut host = Host::new();
        let mut clock = started(dir.path(), host.at());
        let mut quiet_from = None;
        for op in 0..400 {
            let context = format!("seed {seed} op {op}");
            host.pass([MINUTE, 7 * MINUTE, 20 * MINUTE][rng.random_range(0..3)]);
            let had = !clock.record.causes.is_empty();
            match rng.random_range(0..40) {
                0 => {
                    clock.stop(host.at()).unwrap();
                    clock = started(dir.path(), host.pass(MINUTE));
                    quiet_from = None;
                }
                1 => {
                    clock.resume(host.at(), Assumed).unwrap();
                    assert!(clock.record.causes.is_empty(), "{context}");
                    seen[1] += u32::from(had);
                }
                other => {
                    let size = MINUTE * rng.random_range(1..12);
                    let moved = match other {
                        2 | 3 => step_of(offset(host.back(size)) - offset(clock.last)),
                        4 | 5 => step_of(offset(host.forward(size)) - offset(clock.last)),
                        _ => None,
                    };
                    let sample = match other {
                        6 => Sample::Incoherent(host.at()),
                        _ => Sample::Coherent(host.at()),
                    };
                    let gate = [Assumed, Synchronized][usize::from(rng.random_bool(0.9))];
                    let signing = [Assumed, Synchronized][usize::from(rng.random_bool(0.95))];
                    let tick = clock.tick_for(sample, gate, signing);
                    if moved.is_some() || other == 6 || signing == Assumed {
                        quiet_from = None;
                    }
                    if other != 6 && signing == Synchronized {
                        quiet_from.get_or_insert(host.boot);
                    }
                    let has = !clock.record.causes.is_empty();
                    if moved.is_some() || other == 6 {
                        assert!(has, "{context}");
                    }
                    if had && !has {
                        let quiet = quiet_from.map(|from| host.boot - from);
                        assert!(quiet >= Some(HOUR), "{context}");
                        seen[0] += 1;
                    }
                    seen[2] += u32::from(tick.ended && has);
                }
            }
            let held = clock.hold().is_some();
            assert!(!held || !clock.record.causes.is_empty(), "{context}");
        }
    }
    assert!(seen.iter().all(|&count| count > 0), "{seen:?}");
}

/// A run asks again before its commit. A step in between refuses, either way and with a gate that
/// would allow a new run, and time that passes on both clocks does not.
#[test]
fn a_step_during_a_run_refuses_its_commit() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let clock = started(dir.path(), host.at());
    let first = clock.signing(host.at().into(), Synchronized.into(), Ask::default());
    let first = first.unwrap();
    let ask = Ask {
        since: &[first],
        ..Ask::default()
    };
    host.pass(3 * HOUR);
    let again = |host: &Host| clock.signing(host.at().into(), Synchronized.into(), ask);
    assert_eq!(again(&host).unwrap().wall(), wall(3 * HOUR));
    host.forward(5 * MINUTE);
    assert_eq!(again(&host).unwrap().wall(), wall(3 * HOUR + 5 * MINUTE));
    host.forward(Duration::from_secs(1));
    let moved = Duration::from_secs(301);
    assert_eq!(
        again(&host),
        Err(NoSigning::Moved(Step::Forward(moved))),
        "a new run would sign here"
    );
    assert!(signs(&clock, host.at(), Synchronized).is_ok());

    // A tick took the step, and a quiet hour ended the hold: the run is still of the old time.
    let mut clock = clock;
    clock.tick(host.at(), Synchronized);
    assert!(clock.tick(host.pass(HOUR), Synchronized).ended);
    assert!(signs(&clock, host.at(), Synchronized).is_ok());
    assert_eq!(
        clock.signing(host.at().into(), Synchronized.into(), ask),
        Err(NoSigning::Moved(Step::Forward(moved)))
    );
}

/// Two runs of one commit that a step of 6 minutes parts: one time says that the first alone has to
/// be made again, and the question for both refuses, whatever their order. A cause to doubt the clock
/// is a refusal for all. Breaks: compare the first one alone; compare the last one alone.
#[test]
fn one_time_says_which_runs_a_step_left_behind() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let clock = started(dir.path(), host.at());
    let ask = |host: &Host, since: &[SigningTime]| {
        let ask = Ask {
            since,
            ..Ask::default()
        };
        clock.signing(host.at().into(), Synchronized.into(), ask)
    };
    let before = ask(&host, &[]).unwrap();
    host.forward(6 * MINUTE);
    let after = ask(&host, &[]).unwrap();
    host.pass(MINUTE);
    let now = ask(&host, &[after]).unwrap();
    let step = Step::Forward(6 * MINUTE);
    let moved = [before, after].map(|since| now.moved_since(&since));
    assert_eq!(moved, [Some(step), None]);
    for since in [[before, after], [after, before]] {
        assert_eq!(ask(&host, &since), Err(NoSigning::Moved(step)));
    }
    host.back(HOUR);
    assert_eq!(ask(&host, &[after]), Err(NoSigning::Held(Cause::Back)));
}

/// With no time client, a wall more than an hour before the newest signature refuses, until a person
/// resumes the clock of the running server. A later hold takes that word back, and a resume with the
/// server stopped never gives it.
#[test]
fn a_wall_before_the_signatures_needs_a_resume() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let mut clock = started(dir.path(), host.at());
    let sign = |clock: &ZoneClock, host: &Host, gate: Clock, ahead| {
        let newest_inception = host.wall + ahead;
        let ask = Ask {
            newest_inception: Some(newest_inception),
            since: &[],
        };
        let refused = Err(NoSigning::BeforeSignatures { newest_inception });
        let signed = clock.signing(host.at().into(), gate.into(), ask);
        assert!(signed.is_ok() || signed == refused, "{signed:?}");
        signed.is_ok()
    };
    let second = Duration::from_secs(1);
    assert!(sign(&clock, &host, Assumed, HOUR));
    assert!(!sign(&clock, &host, Assumed, HOUR + second));
    assert!(sign(&clock, &host, Synchronized, HOUR + second));

    clock.resume(host.pass(MINUTE), Assumed).unwrap();
    assert!(sign(&clock, &host, Assumed, DAY));
    assert_eq!(ends(&clock, host.at(), Assumed), Ok(()));

    // A step holds. A resume that fails keeps its cause, and the next one ends the hold.
    clock.tick(host.forward(HOUR), Assumed);
    assert!(!clock.record.resumed, "a step ends the word of the person");
    fail_next_write_for_tests(dir.path());
    assert!(clock.resume(host.pass(MINUTE), Assumed).is_err());
    assert_eq!(causes(&clock), [Cause::Forward, Cause::Unwritten]);
    assert!(!clock.record.resumed);
    clock.resume(host.pass(MINUTE), Assumed).unwrap();
    assert!(sign(&clock, &host, Assumed, DAY));

    clock.stop(host.pass(MINUTE)).unwrap();
    resume_stopped(dir.path(), host.pass(MINUTE), Assumed).unwrap();
    let clock = started(dir.path(), host.pass(MINUTE));
    assert_eq!(causes(&clock), []);
    assert!(!sign(&clock, &host, Assumed, DAY));
}

/// A wait ends with a clock that runs, no outage and the word of a time client or of a person, on a
/// fresh state root too.
#[test]
fn a_wait_ends_only_with_a_good_clock() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let mut clock = started(dir.path(), host.at());
    host.pass(7 * DAY);
    for (gate, expected) in [
        (Wrong, Err(WaitBlocked::Gate(Wrong))),
        (Unconfirmed, Err(WaitBlocked::Gate(Unconfirmed))),
        (Assumed, Err(WaitBlocked::NoResume)),
        (Synchronized, Ok(())),
    ] {
        assert_eq!(ends(&clock, host.at(), gate), expected, "{gate:?}");
    }
    clock.resume(host.at(), Assumed).unwrap();
    assert_eq!(ends(&clock, host.at(), Assumed), Ok(()));

    // The next start opens an outage, which a signature does not mind.
    clock.stop(host.pass(MINUTE)).unwrap();
    let mut clock = started(dir.path(), host.pass(MINUTE));
    for gate in [Assumed, Synchronized] {
        assert_eq!(ends(&clock, host.at(), gate), Err(WaitBlocked::Outage));
        assert_eq!(signs(&clock, host.at(), gate), Ok(host.wall));
    }
    // The outage of the sweep counts its hour from the start, and that of a wait from the first tick.
    assert!(clock.tick(host.pass(HOUR), Synchronized).outage_ended);
    assert_eq!(
        ends(&clock, host.at(), Synchronized),
        Err(WaitBlocked::Outage)
    );
    clock.tick(host.pass(HOUR), Synchronized);
    assert_eq!(ends(&clock, host.at(), Synchronized), Ok(()));
}

/// The state of the health report: which hosts have no time witness, and where only a resume helps.
/// Before the build no resume works, so none is asked for.
#[test]
fn the_snapshot_says_where_a_resume_is_needed() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = Host::new();
    let gate = Arc::new(Mutex::new(Wrong));
    let judge = Arc::clone(&gate);
    let clock = SharedClock::new(
        started(dir.path(), host.pass(MINUTE)),
        move || Sample::Coherent(host.at()),
        |_| Assumed,
    )
    .with_signing_judge(move |_| (*judge.lock().unwrap()).into());
    let state = || {
        let snapshot = clock.snapshot();
        (snapshot.no_time_witness(), snapshot.needs_resume())
    };
    assert_eq!(state(), (false, false), "before the first tick");
    for (verdict, expected) in [
        (Wrong, (false, false)),
        (Unconfirmed, (false, false)),
        (Assumed, (true, true)),
        (Synchronized, (false, false)),
    ] {
        *gate.lock().unwrap() = verdict;
        clock.tick().unwrap();
        assert_eq!(state(), expected, "{verdict:?}");
    }
    // A failed write holds until a resume, whatever the gate says, but for a wrong date.
    fail_next_write_for_tests(dir.path());
    clock.resume().unwrap_err();
    assert_eq!(state(), (false, true));
    *gate.lock().unwrap() = Wrong;
    clock.tick().unwrap();
    assert_eq!(state(), (false, false));
    *gate.lock().unwrap() = Assumed;
    clock.resume().unwrap();
    assert_eq!(state(), (true, false));
    clock.stop().unwrap().unwrap();
    assert_eq!(state(), (true, false));
}

/// The lock is held while the caller makes its fact durable, and a panic there leaves the clock
/// whole. A panic of the sampler breaks it.
#[test]
fn the_lock_is_held_until_the_caller_is_done() {
    let dir = tempfile::tempdir().unwrap();
    let host = Host::new();
    let panics = Arc::new(AtomicBool::new(false));
    let sampler = Arc::clone(&panics);
    let clock = SharedClock::new(
        started(dir.path(), host.at()),
        move || {
            assert!(!sampler.load(Ordering::SeqCst), "a sampler that panics");
            Sample::Coherent(host.at())
        },
        |_| Synchronized,
    );
    let locked = clock.with_signing_time(Ask::default(), |_| clock.locked());
    assert_eq!(locked, Ok(true));
    assert!(!clock.locked());
    let look = |panic: bool| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = clock.with_signing_time(Ask::default(), |_| assert!(!panic, "the caller"));
        }))
    };
    assert!(look(true).is_err());
    assert!(!clock.snapshot().broken);
    assert_eq!(signing(&clock), Ok(host.wall));
    panics.store(true, Ordering::SeqCst);
    assert!(look(false).is_err());
    assert!(clock.snapshot().broken);
    let broken = clock.with_signing_time(Ask::default(), |_| ());
    assert_eq!(broken, Err(super::super::ClockGone::Poisoned));
}

/// The words that an operator reads.
#[test]
fn the_refusals_say_what_to_do() {
    let resume = "Set the clock of the host, then run `tadoru zone clock resume` with the server \
                  running";
    let newest_inception = wall(Duration::ZERO);
    for (refused, words) in [
        (
            NoSigning::BeforeSignatures { newest_inception }.to_string(),
            format!(
                "no time client set the clock, and it reads earlier than the signatures of the \
                 zone. {resume}"
            ),
        ),
        (
            WaitBlocked::NoResume.to_string(),
            format!("no time client set the clock. {resume}"),
        ),
        (
            NoSigning::Held(Cause::Back).to_string(),
            "the zone clock is in doubt: the wall clock went back".to_owned(),
        ),
        (
            NoSigning::Gate(Wrong).to_string(),
            "the wall clock reads earlier than this build. Set the clock of the host".to_owned(),
        ),
        (
            WaitBlocked::Gate(Unconfirmed).to_string(),
            "no time client has set the clock yet".to_owned(),
        ),
    ] {
        assert_eq!(refused, words);
    }
}
