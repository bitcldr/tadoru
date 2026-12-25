//! The schedule of the expiry sweep, pure, and its task on paused time with a fake host clock and a
//! real manager.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use config::{ExpiryOutcome, PassedOver, SweepCheck, SweepRecorded};
use dns_proto::Serial;
use tokio::time::Instant;
use zone_store::zone_clock::{Limit, Reading, Reliance, Sample, SharedClock, ZoneClock};

use super::schedule::{
    ClockRead, FARTHEST, GIVE_WAY, POLL, Parked, REFUSED, Read, Schedule, Trigger, WARN_EVERY,
    Warnings, ZoneRead,
};
use super::task::{Counts, Sweeper};

mod lifecycle;
mod report;
mod tasks;

/// 2027-03-01T00:00:00Z.
const T: u64 = 1_803_859_200;

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn id(text: &str) -> zone::ZoneId {
    zone::ZoneId::new(text).unwrap()
}

fn expiry(seconds: u64) -> zone::Expiry {
    zone::Expiry::new(seconds).unwrap()
}

/// A limit at `now` with no outage.
fn running(now: u64) -> Limit {
    Limit {
        through: at(now),
        now: at(now),
        outage: None,
    }
}

/// A read of `zones` with their states, the clock at `limit` at `instant`.
fn read_of(limit: Limit, instant: Instant, zones: Vec<ZoneRead>) -> Read {
    Read {
        clock: ClockRead::Runs { limit, at: instant },
        zones,
        states: true,
        wall: at(T),
    }
}

fn zone_at(name: &str, next: Option<u64>, parked: Option<Parked>) -> ZoneRead {
    ZoneRead {
        id: id(name),
        parked,
        next: next.map(expiry),
        serial: 1,
        expiries: 0,
        version: None,
    }
}

fn failed() -> ExpiryOutcome {
    ExpiryOutcome::Failed {
        reason: String::from("a test"),
        recorded: SweepRecorded::Nothing,
    }
}

fn removed(left: usize) -> ExpiryOutcome {
    ExpiryOutcome::Removed {
        removed: 1,
        from: Serial::new(1),
        to: Serial::new(2),
        left,
        bound: 0,
        finished: config::SweepFinished::Activated,
    }
}

/// With no outage, a record due now is due at the read, and one due two seconds after the read is
/// due two seconds after it, with no tick and no publish between. In an outage, a record at or
/// before its limit is due at the read, and one after it gives no timer: the end of the outage is
/// an event of the clock. A record far ahead gives a timer one day ahead at the most. Breaks: no
/// timer for a record ahead; the outage ignored.
#[test]
fn the_deadline_of_a_zone_follows_its_records_and_the_outage() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let timer = |schedule: &mut Schedule, limit: Limit, next: u64| {
        schedule.refresh(
            &read_of(limit, base, vec![zone_at("example-test", Some(next), None)]),
            Trigger::Clock,
            base,
        );
        schedule.next_wake()
    };
    assert_eq!(timer(&mut schedule, running(T), T), Some(base));
    assert_eq!(timer(&mut schedule, running(T), T - 50), Some(base));
    assert_eq!(
        timer(&mut schedule, running(T), T + 2),
        Some(base + Duration::from_secs(2))
    );
    assert_eq!(
        timer(&mut schedule, running(T), T + 10 * 365 * 86_400),
        Some(base + FARTHEST)
    );
    let outage = Limit {
        through: at(T - 600),
        now: at(T),
        outage: Some(at(T - 600)),
    };
    assert_eq!(timer(&mut schedule, outage, T - 601), Some(base));
    assert_eq!(timer(&mut schedule, outage, T - 600), Some(base));
    assert_eq!(timer(&mut schedule, outage, T - 599), None);
    assert_eq!(timer(&mut schedule, outage, T + 5), None);
    assert_eq!(schedule.due(base), Vec::<zone::ZoneId>::new());
}

/// A zone that is parked gives no timer, its retry included, so a retry that passes while the zone
/// is frozen, while the clock holds, or while the outage holds makes no loop of wakes. The control:
/// the same zone unparked is due at the read, its retry past.
#[test]
fn a_parked_zone_gives_neither_its_records_nor_its_retry() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = |parked| vec![zone_at("example-test", Some(T - 10), parked)];
    schedule.refresh(&read_of(running(T), base, zone(None)), Trigger::Start, base);
    schedule.record(&id("example-test"), &failed(), base);
    let retry = base + Duration::from_secs(60);
    assert_eq!(schedule.next_wake(), Some(retry));
    let later = base + Duration::from_secs(120);
    for parked in [
        Parked::Frozen,
        Parked::Off,
        Parked::Stopped,
        Parked::AtFiles,
        Parked::Unsettled,
    ] {
        schedule.refresh(
            &read_of(running(T + 120), later, zone(Some(parked))),
            Trigger::Publish,
            later,
        );
        assert_eq!(schedule.next_wake(), None, "{parked:?}");
        assert!(schedule.due(later).is_empty(), "{parked:?}");
    }
    let held = Read {
        clock: ClockRead::Blocks(zone_store::zone_clock::Blocked::Held(
            zone_store::zone_clock::HoldEnd::Resume,
        )),
        zones: zone(None),
        states: true,
        wall: at(T),
    };
    schedule.refresh(&held, Trigger::Clock, later);
    assert_eq!(schedule.next_wake(), None, "the clock holds");
    let outage = Limit {
        through: at(T - 600),
        now: at(T + 120),
        outage: Some(at(T - 600)),
    };
    schedule.refresh(&read_of(outage, later, zone(None)), Trigger::Clock, later);
    assert_eq!(schedule.next_wake(), None, "the outage holds");
    schedule.refresh(
        &read_of(running(T + 120), later, zone(None)),
        Trigger::Clock,
        later,
    );
    // Its retry passed while it was parked, so it is due at the read.
    assert_eq!(schedule.next_wake(), Some(later));
    assert_eq!(schedule.due(later), [id("example-test")]);
}

/// The due zones go by the time of their records, then by id.
#[test]
fn the_due_zones_go_by_their_time_then_by_id() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    schedule.refresh(
        &read_of(
            running(T),
            base,
            vec![
                zone_at("b-test", Some(T - 5), None),
                zone_at("c-test", Some(T - 9), None),
                zone_at("a-test", Some(T - 5), None),
                zone_at("d-test", Some(T + 5), None),
                zone_at("e-test", None, None),
            ],
        ),
        Trigger::Start,
        base,
    );
    assert_eq!(
        schedule.due(base),
        [id("c-test"), id("a-test"), id("b-test")]
    );
}

/// The waits after failures in a row are 1, 2, 4, 8, 16, 32 and then 60 minutes, and stay at 60. A
/// sweep that removed records clears the count, `left > 0` included. A refusal waits an hour.
/// Breaks: a wait computed past its cap; a count that a removal keeps.
#[test]
fn the_waits_after_failures_double_to_an_hour_and_a_removal_clears_them() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = read_of(
        running(T),
        base,
        vec![zone_at("example-test", Some(T - 1), None)],
    );
    schedule.refresh(&read, Trigger::Start, base);
    for minutes in [1, 2, 4, 8, 16, 32, 60, 60, 60] {
        schedule.record(&zone, &failed(), base);
        assert_eq!(
            schedule.next_wake(),
            Some(base + Duration::from_secs(minutes * 60)),
            "{minutes}"
        );
    }
    schedule.record(&zone, &removed(3), base);
    assert_eq!(schedule.next_wake(), Some(base), "due again at once");
    schedule.record(&zone, &failed(), base);
    assert_eq!(schedule.next_wake(), Some(base + Duration::from_secs(60)));
    schedule.record(
        &zone,
        &ExpiryOutcome::Refused {
            check: SweepCheck::Rule,
            reason: String::from("a test"),
            kept: 1,
        },
        base,
    );
    assert_eq!(schedule.next_wake(), Some(base + REFUSED));
}

/// A sweep that waits for a change of signed zones is no failure: the next try comes after a
/// minute each time, the count of the failures before it stays, and the report names no reason.
/// Break: such a sweep taken as a failure.
#[test]
fn a_deferred_sweep_waits_a_minute_and_counts_no_failure() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = read_of(
        running(T),
        base,
        vec![zone_at("example-test", Some(T - 1), None)],
    );
    schedule.refresh(&read, Trigger::Start, base);
    let wakes = |schedule: &Schedule, minutes: u64| {
        assert_eq!(
            schedule.next_wake(),
            Some(base + Duration::from_secs(minutes * 60))
        );
    };
    schedule.record(&zone, &failed(), base);
    schedule.record(&zone, &failed(), base);
    wakes(&schedule, 2);
    for _ in 0..20 {
        let deferred = ExpiryOutcome::Deferred {
            reason: String::from("a test"),
        };
        schedule.record(&zone, &deferred, base);
        wakes(&schedule, 1);
        let report = schedule.report(tadoru_core::ExpiryTask::Running, base);
        assert_eq!(report.zones["example-test"].blocked, None);
    }
    schedule.record(&zone, &failed(), base);
    wakes(&schedule, 4);
}

/// A due zone gives way to waiting updates, looks at the queue again after a second, and gives way
/// no longer 10 minutes after it first did, whatever the publishes between. With no update waiting
/// it does not give way.
#[test]
fn a_due_zone_gives_way_for_ten_minutes_through_publishes() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = |now: Instant, clock: u64| {
        read_of(
            running(clock),
            now,
            vec![zone_at("example-test", Some(T - 1), None)],
        )
    };
    schedule.refresh(&read(base, T), Trigger::Start, base);
    assert!(!schedule.gives_way(&zone, base, false));
    assert!(schedule.gives_way(&zone, base, true));
    assert_eq!(schedule.next_wake(), Some(base + POLL));
    let mut now = base;
    while now < base + GIVE_WAY - POLL {
        now += POLL;
        schedule.refresh(&read(now, T + 1), Trigger::Publish, now);
        assert!(schedule.gives_way(&zone, now, true), "{:?}", now - base);
    }
    let end = base + GIVE_WAY;
    assert_eq!(schedule.next_wake(), Some(end));
    assert!(!schedule.gives_way(&zone, end, true));
}

/// A state passed over, nothing found, and a block that the read did not see wait for the next
/// publish or event of the clock, not for the next timer, so they make no loop.
#[test]
fn an_outcome_that_waits_ends_at_a_publish_or_a_clock_event() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = read_of(
        running(T),
        base,
        vec![zone_at("example-test", Some(T - 1), None)],
    );
    for outcome in [
        ExpiryOutcome::Nothing,
        ExpiryOutcome::Passed(PassedOver::Received),
        ExpiryOutcome::Blocked(config::ClockBlock::Unsampled),
    ] {
        for (trigger, wakes) in [
            (Trigger::Timer, false),
            (Trigger::Publish, true),
            (Trigger::Clock, true),
        ] {
            schedule.refresh(&read, Trigger::Start, base);
            schedule.record(&zone, &outcome, base);
            assert_eq!(schedule.next_wake(), None, "{outcome:?}");
            schedule.refresh(&read, trigger, base);
            assert_eq!(
                schedule.next_wake().is_some(),
                wakes,
                "{outcome:?} {trigger:?}"
            );
        }
    }
}

/// One warning of a key a day at most, each key apart, and the time of the last warning of a key is
/// kept whatever comes between, so reasons that alternate do not repeat a warning within the day.
#[test]
fn a_warning_goes_once_a_day_for_a_key() {
    let base = Instant::now();
    let mut warnings = Warnings::default();
    let key = |zone: &str, reason: &'static str| (zone.to_owned(), reason);
    assert!(warnings.due(key("example-test", "failed"), base));
    assert!(warnings.due(key("example-test", "rule"), base + POLL));
    // The reason alternates back within the day.
    assert!(!warnings.due(key("example-test", "failed"), base + 2 * POLL));
    assert!(!warnings.due(key("example-test", "failed"), base + WARN_EVERY - POLL));
    assert!(warnings.due(key("other-test", "failed"), base));
    assert!(warnings.due(key("", "clock"), base));
    assert!(!warnings.due(key("", "clock"), base + POLL));
    assert!(warnings.due(key("example-test", "failed"), base + WARN_EVERY));
    assert_eq!(WARN_EVERY, Duration::from_secs(24 * 60 * 60));
}

/// A backlog that the bound of a sweep cuts gives way to the updates for 10 minutes once, and then
/// drains, rather than giving way again after each sweep. The control: a sweep that leaves nothing
/// ends the wait, so the next records give way again.
#[test]
fn a_backlog_gives_way_once_and_then_drains() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = |now: Instant| {
        read_of(
            running(T),
            now,
            vec![zone_at("example-test", Some(T - 1), None)],
        )
    };
    schedule.refresh(&read(base), Trigger::Start, base);
    assert!(schedule.gives_way(&zone, base, true));
    let end = base + GIVE_WAY;
    assert!(!schedule.gives_way(&zone, end, true));
    schedule.record(&zone, &removed(3), end);
    schedule.refresh(&read(end), Trigger::Timer, end);
    assert!(!schedule.gives_way(&zone, end, true), "the backlog drains");
    schedule.record(&zone, &removed(0), end);
    schedule.refresh(&read(end), Trigger::Timer, end);
    assert!(schedule.gives_way(&zone, end, true), "a new wait");
}

/// A refusal waits an hour, unless the zone changes: a new serial, a new due time or new expiry
/// times end the wait, so the fix of an operator goes at the next read. The control: a read of the
/// same zone keeps the wait.
#[test]
fn a_change_of_the_zone_ends_the_wait_of_a_refusal() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let zone = id("example-test");
    let read = |serial: u32, next: u64, expiries: u64| Read {
        clock: ClockRead::Runs {
            limit: running(T),
            at: base,
        },
        zones: vec![ZoneRead {
            id: id("example-test"),
            parked: None,
            next: Some(expiry(next)),
            serial,
            expiries,
            version: None,
        }],
        states: true,
        wall: at(T),
    };
    let refused = ExpiryOutcome::Refused {
        check: SweepCheck::Rule,
        reason: String::from("a test"),
        kept: 1,
    };
    for (serial, next, expiries, ends) in [
        (1, T - 1, 7, false),
        (2, T - 1, 7, true),
        (1, T - 2, 7, true),
        // An expiry time that changes and keeps the serial and the next due time.
        (1, T - 1, 8, true),
    ] {
        schedule.refresh(&read(1, T - 1, 7), Trigger::Start, base);
        schedule.record(&zone, &refused, base);
        assert_eq!(schedule.next_wake(), Some(base + REFUSED));
        schedule.refresh(&read(serial, next, expiries), Trigger::Publish, base);
        let wake = schedule.next_wake();
        assert_eq!(
            wake == Some(base),
            ends,
            "{serial} {next} {expiries}: {wake:?}"
        );
    }
}

/// A read with no states of the manager keeps the state of the read before, but a freeze, which the
/// zone itself says.
#[test]
fn a_read_without_states_keeps_the_states_before() {
    let base = Instant::now();
    let mut schedule = Schedule::default();
    let with = |parked, states| Read {
        clock: ClockRead::Runs {
            limit: running(T),
            at: base,
        },
        zones: vec![zone_at("example-test", Some(T - 1), parked)],
        states,
        wall: at(T),
    };
    schedule.refresh(&with(Some(Parked::Stopped), true), Trigger::Start, base);
    schedule.refresh(&with(None, false), Trigger::Timer, base);
    assert_eq!(schedule.next_wake(), None, "still stopped");
    schedule.refresh(&with(Some(Parked::Frozen), true), Trigger::Publish, base);
    schedule.refresh(&with(None, false), Trigger::Timer, base);
    assert_eq!(
        schedule.next_wake(),
        Some(base),
        "the thaw shows in the zone"
    );
    schedule.refresh(&with(None, true), Trigger::Publish, base);
    assert_eq!(schedule.next_wake(), Some(base));
}

/// A host that a test moves, on both clocks.
#[derive(Clone)]
struct Host(Arc<Mutex<Reading>>);

impl Host {
    fn at(wall: u64) -> Self {
        Self(Arc::new(Mutex::new(Reading::new(
            at(wall),
            Duration::from_secs(1_000),
        ))))
    }

    fn reading(&self) -> Reading {
        *self.0.lock().unwrap()
    }

    /// Time passes on the host, and in the runtime.
    async fn pass(&self, by: Duration) {
        {
            let mut reading = self.0.lock().unwrap();
            *reading = Reading::new(reading.wall() + by, reading.boot() + by);
        }
        tokio::time::advance(by).await;
    }

    /// The wall clock steps by `by`, and the boot clock does not.
    fn step(&self, by: Duration) {
        let mut reading = self.0.lock().unwrap();
        *reading = Reading::new(reading.wall() + by, reading.boot());
    }
}

/// A shared zone clock on `host`, started in `dir` with `reliance`, under the gate
/// `Synchronized`.
fn clock_on(dir: &std::path::Path, host: &Host, reliance: Reliance) -> Arc<SharedClock> {
    let (clock, _) = ZoneClock::start(dir, host.reading(), reliance);
    let sampler = host.clone();
    Arc::new(SharedClock::new(
        clock,
        move || Sample::Coherent(sampler.reading()),
        |_| tadoru_core::Clock::Synchronized,
    ))
}

/// The sweeper of the tests, with `busy` for the queue of updates.
fn sweeper(
    manager: &Arc<config::ConfigManager>,
    live: &Arc<settings::Live>,
    clock: &Arc<SharedClock>,
    busy: Arc<dyn Fn() -> bool + Send + Sync>,
) -> (Sweeper, Arc<Counts>) {
    let sweeper = Sweeper::new(
        Arc::clone(manager),
        Arc::clone(live),
        Arc::clone(clock),
        busy,
        Arc::default(),
    );
    let counts = Arc::clone(&sweeper.counts);
    (sweeper, counts)
}

fn sweeps(counts: &Counts) -> usize {
    counts.sweeps.load(Ordering::SeqCst)
}

fn reads(counts: &Counts) -> usize {
    counts.reads.load(Ordering::SeqCst)
}
