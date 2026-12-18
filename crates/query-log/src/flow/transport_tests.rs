//! The transport of a count that waits when `store_clients` turns off: it goes, also where the
//! switch is on again by the next step, and the question still counts in every other counter. A
//! count that a counts frame holds keeps its transport.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::io::Errno;
use tadoru_core::Transport;

use super::rollup_tests::until_sealed;
use super::testing::{NOW, PATIENCE, Run, frames, free, step_shown, taken, until};
use crate::durable::Step;
use crate::frame::{Counters, Kind};
use crate::rollup::HOUR_MS;
use crate::rollup::bench::in_the_log;
use crate::testing::facts;
use crate::{OFFS_LIMIT, Privacy, QueryCount, Source};

/// The switch of the clients off, and the names on.
const OFF: Privacy = Privacy {
    store_names: true,
    store_clients: false,
};

/// An hour of the clock.
const ONE_HOUR: Duration = Duration::from_secs(3600);

/// The count of a question of `at` over `transport` that the flow of `run` makes now.
fn made(run: &Run, at: i64, transport: Transport) -> QueryCount {
    run.flow()
        .feed()
        .count_of(&question(at, transport), Privacy::STORE_ALL)
}

/// A question of type 28 and code 0, forwarded, of 1 ms, over `transport`.
fn question(at: i64, transport: Transport) -> crate::QueryFacts<'static> {
    let mut facts = facts(at, 28, 0, Source::Forwarded);
    facts.elapsed = Duration::from_millis(1);
    facts.transport = Some(transport);
    facts
}

/// Send `count` to the flow of `run`, and wait until the intake took it.
fn send(run: &Run, count: QueryCount) {
    run.flow().feed().count(count);
    taken(run);
}

/// The transports of the groups that wait in the shared state.
fn waiting(run: &Run) -> u64 {
    run.flow().shared().lock().counts.transports()
}

/// The counters of `hour` that the frames on the disk hold.
fn logged(run: &Run, hour: i64) -> Counters {
    in_the_log(run.root.path())
        .remove(&hour)
        .unwrap_or_default()
}

/// Step the clock a flush at a time until the frames on the disk hold `queries` questions of
/// `hour`, and give their counters.
fn flushed(run: &Run, hour: i64, queries: u64) -> Counters {
    run.flush_until("the counts frame", |_| logged(run, hour).queries >= queries);
    let counters = logged(run, hour);
    assert_eq!(counters.queries, queries, "{counters:?}");
    counters
}

/// The sum of the transports of `counters`.
fn transports(counters: &Counters) -> u64 {
    counters.transports.iter().sum()
}

/// `counters` hold `queries` questions of [`question`] in every counter but the transports.
fn totals(counters: &Counters, queries: u64) {
    assert_eq!(counters.queries, queries, "{counters:?}");
    assert_eq!(counters.source(Source::Forwarded), queries, "{counters:?}");
    assert_eq!(counters.types, [(28, queries)], "{counters:?}");
    assert_eq!(counters.rcodes, [(0, queries)], "{counters:?}");
    assert_eq!(counters.bands.iter().sum::<u64>(), queries, "{counters:?}");
}

/// Close the hour of [`NOW`], and give the counters of its seal.
fn closed(run: &Run) -> Counters {
    step_shown(run, ONE_HOUR);
    until_sealed(run, NOW).counters
}

/// The questions and the questions over TLS of the hour of [`NOW`] that the stats give, once
/// they give `queries` questions.
fn stats_of_now(run: &Run, queries: u64) -> (u64, u64) {
    let read = || {
        run.flow()
            .hourly_of_tests(NOW, NOW)
            .ok()
            .and_then(|hours| hours.into_iter().find(|hour| hour.hourly.hour == NOW))
    };
    run.step_until("the stats of the hour", Duration::from_secs(120), |_| {
        read().is_some_and(|hour| hour.hourly.queries >= queries)
    });
    let hour = read().unwrap();
    (
        hour.hourly.queries,
        hour.hourly.breakdown.unwrap().transports.tls,
    )
}

/// Wait until the writer waits with nothing due at the time of the clock, which stands still.
fn until_idle(run: &Run) {
    let (told, heard) = std::sync::mpsc::channel();
    run.flow().shared().idle.set(move || {
        let _ = told.send(());
    });
    heard
        .recv_timeout(PATIENCE)
        .expect("the writer waits with nothing due");
}

/// Hold the writer where it next waits with nothing due, step the clock by `by` in one step, and
/// let it go: no turn reads the clock across the step.
fn jump_while_idle(run: &Run, by: Duration) {
    let (held, heard) = std::sync::mpsc::channel();
    let (go, waits) = std::sync::mpsc::channel::<()>();
    run.flow().shared().idle.set(move || {
        let _ = held.send(());
        let _ = waits.recv();
    });
    heard
        .recv_timeout(PATIENCE)
        .expect("the writer waits with nothing due");
    run.clock.step(by);
    go.send(()).unwrap();
}

/// The path of the newest segment, below the base of the recorder.
fn newest_segment(run: &Run) -> String {
    let (name, _) = frames(&run.telemetry()).pop().unwrap();
    format!("telemetry/{name}")
}

/// A count made with the switch on, which goes off before the intake takes it: it waits with
/// no transport, and its frame and its seal hold its question and no transport. Break: the intake
/// keeps the transport (the check of what waits fails, though the writer strips again).
#[test]
fn a_switch_off_before_the_intake_drops_the_transport_there() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .in_take
        .set(move || shared.switches.set(OFF));
    send(&run, made(&run, NOW + 1, Transport::Tls));
    assert_eq!(waiting(&run), 0);
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    let sealed = closed(&run);
    totals(&sealed, 1);
    assert_eq!(transports(&sealed), 0, "{sealed:?}");
}

/// A count that the intake took with the switch on, which goes off before the flush: the
/// frame and the seal hold its question and no transport. Break: no check in `write_counts`.
#[test]
fn a_switch_off_after_the_intake_drops_the_transport_at_the_frame() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    assert_eq!(waiting(&run), 1);
    run.flow().set_privacy(OFF);
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    let sealed = closed(&run);
    totals(&sealed, 1);
    assert_eq!(transports(&sealed), 0, "{sealed:?}");
}

/// Counts that a frame holds before the switch goes off keep their transports: in the open
/// hour after the off, in the seal, and after a start with the switch off from its first
/// moment. A count made after the off has none. Break: an off also zeroes the transports of the
/// open hour of the rollups.
#[test]
fn a_count_in_a_frame_before_the_off_keeps_its_transport() {
    let mut run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    send(&run, made(&run, NOW + 2, Transport::Tls));
    assert_eq!(flushed(&run, NOW, 2).transport(Transport::Tls), 2);
    run.flow().set_privacy(OFF);
    send(&run, made(&run, NOW + 3, Transport::Tls));
    let framed = flushed(&run, NOW, 3);
    totals(&framed, 3);
    assert_eq!(framed.transport(Transport::Tls), 2, "{framed:?}");
    assert_eq!(stats_of_now(&run, 3), (3, 2));
    assert!(run.stop());
    run.privacy = OFF;
    run.start(free());
    run.until_started();
    assert_eq!(stats_of_now(&run, 3), (3, 2));
    let sealed = closed(&run);
    totals(&sealed, 3);
    assert_eq!(sealed.transport(Transport::Tls), 2, "{sealed:?}");
}

/// A switch that goes off and on again before the intake takes the count: nothing holds its
/// transport. Break: the intake ignores the stamp, and reads only the switch of the moment.
#[test]
fn an_off_and_on_before_the_intake_drops_the_transport() {
    let run = Run::started();
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_take.set(move || {
        shared.switches.set(OFF);
        shared.switches.set(Privacy::STORE_ALL);
    });
    send(&run, made(&run, NOW + 1, Transport::Tls));
    assert_eq!(waiting(&run), 0);
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
}

/// A switch that goes off and on again after the intake and before the flush: nothing holds
/// the transport. Break: the check of the writer reads only the switch of the moment.
#[test]
fn an_off_and_on_after_the_intake_drops_the_transport() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    assert_eq!(waiting(&run), 1);
    run.flow().set_privacy(OFF);
    run.flow().set_privacy(Privacy::STORE_ALL);
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    let sealed = closed(&run);
    assert_eq!(transports(&sealed), 0, "{sealed:?}");
}

/// A count that the intake adds while the writer is in its turn, after its take, and an off
/// that the check of that turn sees: the switch is on again before the next turn, which writes
/// the count with no transport. Break: the take merges the groups of the shared state with no
/// look at the count of the offs at which they were checked.
#[test]
fn a_count_added_in_the_turn_of_the_writer_loses_its_transport_at_an_off() {
    let run = Run::started();
    let feed = run.flow().feed();
    let count = made(&run, NOW + 1, Transport::Tls);
    let shared = Arc::clone(run.flow().shared());
    let fed = Arc::new(AtomicBool::new(false));
    run.flow().shared().before_drops.set({
        let fed = Arc::clone(&fed);
        move || {
            feed.count(count);
            until("the intake took the count", || {
                shared.handled.load(Ordering::Acquire) == shared.sent.load(Ordering::Acquire)
            });
            shared.switches.set(OFF);
            fed.store(true, Ordering::Release);
        }
    });
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .before_sync
        .set(move || shared.switches.set(Privacy::STORE_ALL));
    run.flush_until("the turn that took the count", |_| {
        fed.load(Ordering::Acquire)
    });
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
}

/// A counts frame whose write fails goes back to the groups of the writer, and the switch goes
/// off before the next turn: that turn writes it with no transport. Break: the check covers only
/// the groups of the take of its turn, not those that the writer held.
#[test]
fn a_group_that_the_writer_holds_after_a_failed_write_loses_its_transport() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    let path = newest_segment(&run);
    run.recorder.fail(Step::Write, &path, Errno::IO);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .before_sync
        .set(move || shared.switches.set(OFF));
    let framed = flushed(&run, NOW, 1);
    totals(&framed, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    let from = 0;
    assert!(
        run.recorder
            .lines(from)
            .contains(&format!("write {path} failed")),
        "the write did not fail"
    );
}

/// A count framed with the switch on, and a count that waits with its transport when the
/// switch goes off, then a clean stop and a start with the switch on: the hour holds one
/// transport, from its start to its seal. Break: the check runs in the turn of the timer alone,
/// not in the drain of a stop.
#[test]
fn a_count_that_the_stop_writes_after_an_off_has_no_transport() {
    let mut run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    flushed(&run, NOW, 1);
    send(&run, made(&run, NOW + 2, Transport::Tls));
    assert_eq!(waiting(&run), 1);
    run.flow().set_privacy(OFF);
    assert!(run.stop());
    let framed = logged(&run, NOW);
    totals(&framed, 2);
    assert_eq!(transports(&framed), 1, "{framed:?}");
    run.start(free());
    run.until_started();
    assert_eq!(stats_of_now(&run, 2), (2, 1));
    let sealed = closed(&run);
    totals(&sealed, 2);
    assert_eq!(transports(&sealed), 1, "{sealed:?}");
}

/// A count that waited through an off and an on loses its transport, and a count of the same
/// hour that the intake took after the on keeps its own. Break: the take does not move the count
/// of the offs of the writer to that of the groups that it merges, so the check zeroes the fresh
/// count too.
#[test]
fn a_fresh_count_after_the_on_keeps_its_transport() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Udp));
    run.flow().set_privacy(OFF);
    run.flow().set_privacy(Privacy::STORE_ALL);
    send(&run, made(&run, NOW + 2, Transport::Tls));
    let framed = flushed(&run, NOW, 2);
    totals(&framed, 2);
    assert_eq!(
        (
            framed.transport(Transport::Udp),
            framed.transport(Transport::Tls)
        ),
        (0, 1),
        "{framed:?}"
    );
    let sealed = closed(&run);
    assert_eq!(
        (
            sealed.transport(Transport::Udp),
            sealed.transport(Transport::Tls)
        ),
        (0, 1),
        "{sealed:?}"
    );
}

/// An off and an on at the second of three counts frames of one flush: the first frame keeps its
/// transports, and the second and the third keep every question and hold no transport. Break: the
/// check of the frame at its encode reads the switch of the moment, not the count of the offs.
#[test]
fn an_off_at_the_second_frame_of_a_flush_drops_the_transports_of_the_rest() {
    let run = Run::started();
    let most = crate::frame::MAX_GROUPS as i64;
    let hours = 2 * most + 1;
    for back in (0..hours).rev() {
        run.flow()
            .feed()
            .count(made(&run, NOW - back * HOUR_MS + 1, Transport::Tls));
    }
    taken(&run);
    let shared = Arc::clone(run.flow().shared());
    let mut frames = 0;
    run.flow().shared().in_counts.every(move || {
        frames += 1;
        if frames == 2 {
            shared.switches.set(OFF);
            shared.switches.set(Privacy::STORE_ALL);
        }
    });
    flushed(&run, NOW, 1);
    run.flow().shared().in_counts.clear();
    let logged = in_the_log(run.root.path());
    // The frames hold the hours rising: the oldest `most` hours in the first.
    let of = |backs: std::ops::RangeInclusive<i64>| {
        backs.fold((0, 0, 0), |(hours, queries, transported), back| {
            let counters = &logged[&(NOW - back * HOUR_MS)];
            (
                hours + 1,
                queries + counters.queries,
                transported + transports(counters),
            )
        })
    };
    let first = of(hours - most..=hours - 1);
    let rest = of(0..=hours - most - 1);
    assert_eq!(first, (most, most as u64, most as u64), "the first frame");
    assert_eq!(
        rest,
        (most + 1, most as u64 + 1, 0),
        "the second and the third frames"
    );
}

/// A roll that a test forces before the counts frame, with the switch off at the first op
/// of the roll: the frame in the next segment holds no transport. Break: the writer checks once
/// before its append, and not at the encode.
#[test]
fn an_off_in_a_forced_roll_before_the_encode_drops_the_transport() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    off_at_the_next_op(&run);
    run.flow()
        .shared()
        .seal_before
        .lock()
        .unwrap()
        .push(Kind::Counts);
    let framed = flushed(&run, NOW, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
}

/// A segment that refuses the counts frame by its size, so the writer rolls and encodes the
/// frame again, with the switch off at the first op of the roll: the frame holds no transport.
/// Break: the encode after a refusal of the segment is not checked.
#[test]
fn an_off_in_a_roll_for_the_size_drops_the_transport() {
    let mut run = Run::new();
    run.size_bound = 1;
    run.start(free());
    run.until_started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    off_at_the_next_op(&run);
    let before = frames(&run.telemetry()).len();
    let framed = flushed(&run, NOW, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    assert!(frames(&run.telemetry()).len() > before, "no roll");
}

/// Arm the counts frame of the next flush: at its turn, the first op of the disk after it turns
/// the switch off, once.
fn off_at_the_next_op(run: &Run) {
    let shared = Arc::clone(run.flow().shared());
    let recorder = Arc::clone(&run.recorder);
    run.flow().shared().in_counts.set(move || {
        let done = AtomicBool::new(false);
        let shared = Arc::clone(&shared);
        recorder.after_each(Some(Arc::new(move || {
            if !done.swap(true, Ordering::AcqRel) {
                shared.switches.set(OFF);
            }
        })));
    });
}

/// The switch goes off right after the encode of the counts frame, before its check: the
/// frame holds no transport. Break: the segment asks for the check before the encode.
#[test]
fn an_off_right_after_the_encode_drops_the_transport() {
    let run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().in_counts.set(move || {
        let off = Arc::clone(&shared);
        shared.after_encode.set(move || off.switches.set(OFF));
    });
    let framed = flushed(&run, NOW, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
}

/// A count of the hour after the next hour waits as a later group in the flush that closes
/// the open hour, beside a count of the open hour, through an off and an on: the frames of both
/// hold no transport. Break: the check runs after the split of the later groups.
#[test]
fn a_later_group_that_waits_through_an_off_loses_its_transport() {
    let run = Run::started();
    step_shown(&run, ONE_HOUR - Duration::from_secs(30));
    // No turn is due while the counts come, so the first take of both is in a flush past the end
    // of the open hour, where the count of the later hour goes to the later groups.
    until_idle(&run);
    let later = NOW + 2 * HOUR_MS + 60_000;
    send(&run, made(&run, later, Transport::Tls));
    send(&run, made(&run, NOW + HOUR_MS - 10_000, Transport::Tls));
    let shared = Arc::clone(run.flow().shared());
    run.flow().shared().before_drops.set(move || {
        assert!(
            shared.clock.wall_ms() >= NOW + HOUR_MS,
            "a take before the end of the hour"
        );
        shared.switches.set(OFF);
        shared.switches.set(Privacy::STORE_ALL);
    });
    jump_while_idle(&run, Duration::from_secs(40));
    let hour_of_later = later.div_euclid(HOUR_MS) * HOUR_MS;
    let framed = flushed(&run, hour_of_later, 1);
    assert_eq!(transports(&framed), 0, "{framed:?}");
    let open = logged(&run, NOW);
    assert_eq!((open.queries, transports(&open)), (1, 0), "{open:?}");
}

/// A counts frame accepted with its transport, then an off, and a sync that fails, so the
/// repair writes the frame again from memory: the frame, the open hour, a start with the hour
/// still open, and the seal each hold its transport once. Break: an off also zeroes the
/// transports of the open hour of the rollups.
#[test]
fn a_frame_that_a_failed_sync_writes_again_keeps_its_transport_once() {
    let mut run = Run::started();
    send(&run, made(&run, NOW + 1, Transport::Tls));
    let path = newest_segment(&run);
    let from = run.recorder.mark();
    run.recorder.fail(Step::SyncData, &path, Errno::IO);
    let shared = Arc::clone(run.flow().shared());
    run.flow()
        .shared()
        .before_sync
        .set(move || shared.switches.set(OFF));
    // The segment is read only once the sync failed, the repair wrote the frame again, and its
    // sync passed: before that, a read can meet the first write, or a cut of the repair.
    let repaired = || {
        let lines = run.recorder.lines(from);
        let failed = lines
            .iter()
            .position(|line| *line == format!("fdatasync {path} failed"));
        failed.is_some_and(|failed| {
            let rest = &lines[failed..];
            rest.iter()
                .position(|line| line.starts_with(&format!("write {path} ")))
                .is_some_and(|wrote| {
                    rest[wrote..]
                        .iter()
                        .any(|line| *line == format!("fdatasync {path}"))
                })
        })
    };
    run.flush_until("the repair of the failed sync", |_| repaired());
    let framed = logged(&run, NOW);
    totals(&framed, 1);
    assert_eq!(framed.transport(Transport::Tls), 1, "{framed:?}");
    send(&run, made(&run, NOW + 2, Transport::Tls));
    flushed(&run, NOW, 2);
    assert_eq!(stats_of_now(&run, 2), (2, 1));
    assert!(run.stop());
    run.privacy = Privacy::STORE_ALL;
    run.start(free());
    run.until_started();
    assert_eq!(stats_of_now(&run, 2), (2, 1));
    let sealed = closed(&run);
    totals(&sealed, 2);
    assert_eq!(sealed.transport(Transport::Tls), 1, "{sealed:?}");
}

/// A count made with the switch on, then an off and an on before its send: nothing holds its
/// transport. Break: the send stamps the count again.
#[test]
fn an_off_and_on_between_the_construction_and_the_send_drops_the_transport() {
    let run = Run::started();
    let count = made(&run, NOW + 1, Transport::Tls);
    assert_eq!(count.transport, Some(Transport::Tls));
    run.flow().set_privacy(OFF);
    run.flow().set_privacy(Privacy::STORE_ALL);
    send(&run, count);
    assert_eq!(waiting(&run), 0);
    assert_eq!(transports(&flushed(&run, NOW, 1)), 0);
}

/// A count made while the flow is off, with the privacy of a caller that says on, and an on
/// before its send: nothing holds its transport. Break: the construction reads only the privacy
/// of its caller.
#[test]
fn a_count_made_while_the_flow_is_off_has_no_transport() {
    let run = Run::started();
    run.flow().set_privacy(OFF);
    let count = made(&run, NOW + 1, Transport::Tls);
    assert_eq!(count.transport, None);
    run.flow().set_privacy(Privacy::STORE_ALL);
    send(&run, count);
    assert_eq!(waiting(&run), 0);
    assert_eq!(transports(&flushed(&run, NOW, 1)), 0);
}

/// A count with no stamp, and a count that another flow made, both with the switch on: each
/// counts, and neither keeps its transport. Break: the intake takes a count with no stamp, or of
/// another flow, as one of its own.
#[test]
fn a_count_with_no_proof_of_the_flow_has_no_transport() {
    let run = Run::started();
    let other = Run::started();
    send(
        &run,
        QueryCount::new(&question(NOW + 1, Transport::Tls), Privacy::STORE_ALL),
    );
    send(&run, made(&other, NOW + 2, Transport::Tls));
    assert_eq!(waiting(&run), 0);
    let framed = flushed(&run, NOW, 2);
    totals(&framed, 2);
    assert_eq!(transports(&framed), 0, "{framed:?}");
}

/// A flow whose count of the offs reaches its limit stays there, and keeps no transport of a
/// count: not at its construction, and not at the intake. Break: the increment wraps, or the
/// construction ignores the limit.
#[test]
fn a_flow_at_the_limit_of_the_offs_keeps_no_transport() {
    let run = Run::started();
    let switches = &run.flow().shared().switches;
    switches.set_offs(OFFS_LIMIT - 1);
    assert!(made(&run, NOW + 1, Transport::Tls).transport.is_some());
    switches.set(OFF);
    switches.set(Privacy::STORE_ALL);
    assert_eq!(switches.read().offs, OFFS_LIMIT);
    switches.set(OFF);
    switches.set(Privacy::STORE_ALL);
    assert_eq!(switches.read().offs, OFFS_LIMIT);
    let count = made(&run, NOW + 1, Transport::Tls);
    assert_eq!(count.transport, None);
    send(
        &run,
        QueryCount {
            transport: Some(Transport::Tls),
            ..count
        },
    );
    assert_eq!(waiting(&run), 0);
    assert_eq!(transports(&flushed(&run, NOW, 1)), 0);
}

/// A count that holds a stamp keeps it when it is stamped again, as the drive of a bench stamps
/// each count: after an off and an on, the old stamp still drops its transport at the intake.
/// Break: a new stamp replaces the old one, and the count keeps its transport.
#[test]
fn a_stamp_again_keeps_the_stamp_of_before() {
    let run = Run::started();
    let count = made(&run, NOW + 1, Transport::Tls);
    run.flow().set_privacy(OFF);
    run.flow().set_privacy(Privacy::STORE_ALL);
    let again = run.flow().feed().stamped(count);
    assert_eq!(again.stamp, count.stamp);
    send(&run, again);
    assert_eq!(waiting(&run), 0);
    assert_eq!(transports(&flushed(&run, NOW, 1)), 0);
}

/// The stamp of a count costs no tag: an `Option` of a stamp takes the room of the stamp. Break:
/// the serial of the flow is a plain `u64`.
#[test]
fn a_stamp_takes_no_more_room_as_an_option() {
    assert_eq!(
        std::mem::size_of::<Option<crate::count::Stamp>>(),
        std::mem::size_of::<crate::count::Stamp>()
    );
}
