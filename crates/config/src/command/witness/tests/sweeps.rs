//! The writer of the expiry sweep against the ledger, the journal and the serial witness.

#[cfg(debug_assertions)]
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use tadoru_core::UnixSeconds;

use dns_proto::Serial;
use tadoru_core::CommandState;

use super::generation::manager_rows;
use super::thaws::frames_of;
use super::*;
use crate::command::journal::expiry_sweep::{
    CRASH, ClockBlock, ExpiryOutcome, PassedOver, SweepCheck, SweepCrash, SweepFinished,
    SweepRecorded,
};
use zone_store::zone_clock::{Reading, Reliance, Sample, SharedClock, ZoneClock};

/// 2027-03-01T00:00:00Z, the time of the zone clock in these tests.
const CLOCK: u64 = 1_803_859_200;
/// 2027-01-15T00:00:00Z, after the time of `old` alone.
#[cfg(debug_assertions)]
const EARLY: u64 = 1_799_971_200;
/// 2027-07-01T00:00:00Z, after every time of the zone.
const LATER: u64 = 1_814_400_000;

/// The `zone.toml` of `example.test` with `record_expiry`, and no rule of an update, so a revision
/// can change its records.
const META: &str = "name = \"example.test\"\nkind = \"primary\"\nrecord_expiry = true\n";

/// The records of `example.test`: `old` due at 2027-01-01, `gone` turned off and due at
/// 2027-02-01, and `new` due at 2027-06-01, after the clock.
fn records() -> String {
    format!(
        "{ZONE_RECORDS}old 60 IN A 192.0.2.10 ;expires=2027-01-01T00:00:00Z\n\
         ;off gone 60 IN A 192.0.2.11 ;expires=2027-02-01T00:00:00Z\n\
         new 60 IN A 192.0.2.12 ;expires=2027-06-01T00:00:00Z\n"
    )
}

/// The records of [`records`] and the 24 hosts of `lists::tests::padded`, whose module builds with
/// debug assertions alone.
#[cfg(debug_assertions)]
fn padded() -> String {
    let hosts = crate::command::witness::lists::tests::padded("example.test", 1);
    let timed = records();
    let extra = timed.strip_prefix(ZONE_RECORDS).unwrap();
    format!("{hosts}{extra}")
}

/// A zone with timed records in `dir`, at serial 1 with its row at 1, after a start.
fn timed() -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    timed_with(&records(), "")
}

/// [`timed`] with the records `records`, and `server` added to `server.toml` where it is not
/// empty.
fn timed_with(records: &str, server: &str) -> (tempfile::TempDir, ConfigManager, Arc<Live>) {
    let (dir, manager) = crate::command::tests::manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    let mut files = vec![file("zone.toml", META), file("records.zone", records)];
    if !server.is_empty() {
        files.push(crate::command::tests::replace("server.toml", server));
    }
    generation(&manager, "timed", Payload::Batch(files), 150);
    drop(manager);
    let (manager, live, _witness, replayed) = started(&dir, NOW, |_| {});
    replayed.unwrap();
    (dir, manager, live)
}

/// A zone clock that reads `wall`, in a directory of its own.
pub(in crate::command) fn clock_at(wall: u64) -> (tempfile::TempDir, SharedClock) {
    clock_with(wall, tadoru_core::Clock::Synchronized)
}

/// [`clock_at`] with the verdict `gate`.
pub(in crate::command) fn clock_with(
    wall: u64,
    gate: tadoru_core::Clock,
) -> (tempfile::TempDir, SharedClock) {
    clock_that(gate, wall, |wall| wall)
}

/// [`clock_with`], where each sample reads what `reads` gives for `wall`.
pub(in crate::command) fn clock_that(
    gate: tadoru_core::Clock,
    wall: u64,
    reads: impl Fn(u64) -> u64 + Send + Sync + 'static,
) -> (tempfile::TempDir, SharedClock) {
    clock_judged(move || gate, wall, reads)
}

/// [`clock_that`], with the gate that `gate` says at each look.
pub(in crate::command) fn clock_judged(
    gate: impl Fn() -> tadoru_core::Clock + Send + Sync + 'static,
    wall: u64,
    reads: impl Fn(u64) -> u64 + Send + Sync + 'static,
) -> (tempfile::TempDir, SharedClock) {
    let dir = tempfile::tempdir().unwrap();
    let reading = |wall| {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(wall);
        Reading::new(wall, Duration::from_secs(1_000))
    };
    let (clock, _) = ZoneClock::start(dir.path(), reading(wall), Reliance::Nothing);
    let sample = move || Sample::Coherent(reading(reads(wall)));
    let shared = SharedClock::new(clock, sample, move |_| gate());
    (dir, shared)
}

/// [`clock_with`] at a synchronized gate, `boot` seconds after the boot of the host.
#[cfg(debug_assertions)]
pub(in crate::command) fn clock_later(wall: u64, boot: u64) -> (tempfile::TempDir, SharedClock) {
    let dir = tempfile::tempdir().unwrap();
    let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(wall);
    let reading = Reading::new(wall, Duration::from_secs(boot));
    let (clock, _) = ZoneClock::start(dir.path(), reading, Reliance::Nothing);
    let gate = move |_| tadoru_core::Clock::Synchronized;
    let shared = SharedClock::new(clock, move || Sample::Coherent(reading), gate);
    (dir, shared)
}

/// The sweep of `example-test` at `CLOCK`.
fn sweep(manager: &ConfigManager, now: i64) -> ExpiryOutcome {
    let (_clock_dir, clock) = clock_at(CLOCK);
    manager
        .zones()
        .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(now))
}

fn example_test() -> zone::ZoneId {
    zone::ZoneId::new("example-test").unwrap()
}

/// Whether `live` serves the A record of `label.example.test`, served or turned off.
fn holds(live: &Live, label: &str) -> bool {
    let name = dns_proto::Name::from_text(&format!("{label}.example.test")).unwrap();
    live.load()
        .zones
        .iter()
        .find(|zone| zone.id().as_str() == "example-test")
        .is_some_and(|zone| {
            zone.holds().any(|record| record.name == name)
                || zone.turned_off().iter().any(|record| record.name == name)
        })
}

/// The changes of `example-test` in its journal, as the serial before and after each.
fn changes(dir: &tempfile::TempDir) -> Vec<(u32, u32)> {
    if !journal(dir).exists() {
        return Vec::new();
    }
    frames_of(dir, "example-test")
        .into_iter()
        .filter(|(kind, ..)| *kind == zone::journal::Kind::Change)
        .map(|(_, before, after)| (before, after))
        .collect()
}

/// The commands of the origin `expiry` in the ledger of `manager`, as their state.
fn sweeps(manager: &ConfigManager) -> Vec<(tadoru_core::CommandId, CommandState, String)> {
    manager
        .control
        .audit(UnixSeconds::new(0), 1_000)
        .unwrap()
        .into_iter()
        .filter(|row| matches!(row.origin, tadoru_core::ChangeOrigin::Expiry { .. }))
        .map(|row| (row.id, row.state, row.summary))
        .collect()
}

/// The serial of the row of `example.test`.
fn row_serial(manager: &ConfigManager) -> Option<u32> {
    row(&manager_rows(manager), "example.test").map(|row| row.serial.value())
}

/// The state of the row of the sweep in `manager`, where it has one row.
fn sweep_state(manager: &ConfigManager) -> Option<CommandState> {
    let rows = sweeps(manager);
    assert!(rows.len() <= 1, "{rows:?}");
    rows.first().map(|(_, state, _)| *state)
}

/// A start of `dir` at `now`, as the next run of the server.
fn restarted(dir: &tempfile::TempDir, now: i64) -> (ConfigManager, Arc<Live>) {
    let (manager, live, _witness, replayed) = started(dir, now, |_| {});
    replayed.unwrap();
    (manager, live)
}

/// A sweep removes each record due at the limit, served or turned off, in one frame that moves
/// the serial once and counts from the row of the witness. Its row in the ledger is `activated`,
/// of the origin `expiry`, with the count and the limit in its summary. A record due after the
/// limit stays. The count leaves the SOA out.
#[test]
fn a_sweep_removes_the_records_due_in_one_frame() {
    let (dir, manager, live) = timed();
    assert!(holds(&live, "old") && holds(&live, "gone") && holds(&live, "new"));
    let outcome = sweep(&manager, NOW + 10);
    assert_eq!(
        outcome,
        ExpiryOutcome::Removed {
            removed: 2,
            from: Serial::new(1),
            to: Serial::new(2),
            left: 0,
            bound: 0,
            finished: SweepFinished::Activated,
        }
    );
    assert!(!holds(&live, "old"));
    assert!(!holds(&live, "gone"));
    assert!(holds(&live, "new"));
    assert_eq!(changes(&dir), [(1, 2)]);
    assert_eq!(row_serial(&manager), Some(2));
    let rows = sweeps(&manager);
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (id, state, summary) = &rows[0];
    assert_eq!(*state, CommandState::Activated);
    assert!(id.as_str().starts_with("expiry:"), "{id}");
    assert_eq!(id.as_str().len(), "expiry:".len() + 32, "{id}");
    assert_eq!(
        summary,
        "remove 2 records of zone example-test whose expiry time is at or before \
         2027-03-01T00:00:00Z"
    );
    assert_eq!(manager.control.places_of(id).unwrap().len(), 1);
    // The next sweep finds nothing due, and writes nothing.
    assert_eq!(sweep(&manager, NOW + 20), ExpiryOutcome::Nothing);
    assert_eq!(changes(&dir), [(1, 2)]);
    assert_eq!(sweeps(&manager).len(), 1);
}

/// A sweep with nothing due writes no row and no frame (the task line). The control: the same
/// zone with the clock past a time removes its record.
#[test]
fn a_sweep_with_nothing_due_writes_nothing() {
    let (dir, manager, live) = timed();
    // 2026-12-01T00:00:00Z, before every time of the zone.
    let (_clock_dir, clock) = clock_at(1_796_083_200);
    assert_eq!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Nothing
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
    assert!(holds(&live, "old"));
    assert!(matches!(
        sweep(&manager, NOW + 20),
        ExpiryOutcome::Removed { removed: 2, .. }
    ));
}

/// The list of differences of the zone takes the sweep, so IXFR sends it. The
/// control: the zone before the sweep has no difference since serial 1. The manager keeps the
/// lists, as the binary does where it answers IXFR, and holds no witness. The zone holds 24 hosts
/// more, so a difference fits its bounds.
#[cfg(debug_assertions)]
#[test]
fn the_list_of_differences_takes_the_sweep() {
    let (_dir, manager) = crate::command::tests::manager();
    let live = Arc::new(Live::starting());
    let manager = manager
        .with_live(Arc::clone(&live))
        .with_difference_lists(crate::command::DifferenceLists::Kept);
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "timed",
        Payload::Batch(vec![
            file("zone.toml", META),
            file("records.zone", &padded()),
        ]),
        150,
    );
    let serials = || crate::command::witness::lists::tests::serials(&live, "example-test");
    assert_eq!(serials(), Some(vec![]));
    assert!(matches!(
        sweep(&manager, NOW + 10),
        ExpiryOutcome::Removed { from, to, .. } if from == 1 && to == 2
    ));
    assert_eq!(serials(), Some(vec![(1, 2)]));
}

/// A sweep that a check across files refuses removes nothing, and writes no row and no frame. The
/// timed cut `iot` and its glue would leave the `[[forward]]` of `iot.example.test` inside the
/// zone. The control: with no forward the cut goes.
#[test]
fn a_sweep_that_a_check_across_files_refuses_writes_nothing() {
    let cut = format!(
        "{ZONE_RECORDS}iot IN NS ns.iot.example.test. ;expires=2027-01-01T00:00:00Z\n\
         ns.iot IN A 192.0.2.53 ;expires=2027-01-01T00:00:00Z\n"
    );
    let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
    for forwarded in [true, false] {
        let (dir, manager, live) = timed_with(&cut, if forwarded { forward } else { "" });
        let outcome = sweep(&manager, NOW + 10);
        match forwarded {
            true => {
                assert!(
                    matches!(
                        &outcome,
                        ExpiryOutcome::Refused {
                            check: SweepCheck::CrossFile,
                            kept: 2,
                            ..
                        }
                    ),
                    "{outcome:?}"
                );
                assert!(holds(&live, "ns.iot"));
                assert_eq!(changes(&dir), []);
                assert!(sweeps(&manager).is_empty());
                assert_eq!(row_serial(&manager), Some(1));
            }
            false => {
                assert!(
                    matches!(outcome, ExpiryOutcome::Removed { removed: 2, .. }),
                    "{outcome:?}"
                );
                assert!(!holds(&live, "ns.iot"));
            }
        }
    }
}

/// A sweep that a rule of the zone refuses removes nothing, and writes no row and no frame: the
/// timed NS of the cut `sec` leaves its DS, which has no time, with no cut.
#[test]
fn a_sweep_that_a_rule_refuses_writes_nothing() {
    let cut = format!(
        "{ZONE_RECORDS}sec IN NS ns.example.test. ;expires=2027-01-01T00:00:00Z\n\
         sec IN DS 12345 13 2 \
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
    );
    let (dir, manager, _live) = timed_with(&cut, "");
    let outcome = sweep(&manager, NOW + 10);
    assert!(
        matches!(
            &outcome,
            ExpiryOutcome::Refused {
                check: SweepCheck::Rule,
                kept: 1,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
}

/// The clock blocks a sweep under the gate `Wrong` and `Unconfirmed`, an incoherent sample, a
/// hold, and a clock that is stopped, with no row and no frame. The control: `Assumed` sweeps.
#[test]
fn the_clock_blocks_a_sweep_with_no_row() {
    use tadoru_core::Clock;
    let (dir, manager, _live) = timed();
    for gate in [Clock::Wrong, Clock::Unconfirmed] {
        let (_clock_dir, clock) = clock_with(CLOCK, gate);
        assert_eq!(
            manager.zones().submit_record_expiry(
                &example_test(),
                &clock,
                UnixSeconds::new(NOW + 10)
            ),
            ExpiryOutcome::Blocked(ClockBlock::Gate(gate))
        );
    }
    let reading = Reading::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(CLOCK),
        Duration::from_secs(1_000),
    );
    let clock_dir = tempfile::tempdir().unwrap();
    let (started, _) = ZoneClock::start(clock_dir.path(), reading, Reliance::Nothing);
    let incoherent = SharedClock::new(
        started,
        move || Sample::Incoherent(reading),
        |_| tadoru_core::Clock::Synchronized,
    );
    assert_eq!(
        manager.zones().submit_record_expiry(
            &example_test(),
            &incoherent,
            UnixSeconds::new(NOW + 10)
        ),
        ExpiryOutcome::Blocked(ClockBlock::Unsampled)
    );
    // A clock whose file is lost while a zone relies on it holds until the resume.
    let lost_dir = tempfile::tempdir().unwrap();
    let (lost, _) = ZoneClock::start(lost_dir.path(), reading, Reliance::RecordExpiry);
    let held = SharedClock::new(
        lost,
        move || Sample::Coherent(reading),
        |_| tadoru_core::Clock::Synchronized,
    );
    assert!(matches!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &held, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Blocked(ClockBlock::Held(_))
    ));
    let (_stopped_dir, stopped) = clock_at(CLOCK);
    stopped.stop().unwrap().unwrap();
    assert_eq!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &stopped, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Blocked(ClockBlock::Gone(zone_store::zone_clock::ClockGone::Stopped))
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
    let (_clock_dir, assumed) = clock_with(CLOCK, Clock::Assumed);
    assert!(matches!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &assumed, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Removed { .. }
    ));
}

/// The sweep holds the lock of the clock from its limit through its publish, so no hold and no stop
/// lands between them. The lock is held at the point before the row of the ledger and at the point
/// after the publish. The control: after the sweep it is free.
#[cfg(debug_assertions)]
#[test]
fn the_sweep_holds_the_lock_of_the_clock_through_its_writes() {
    let (_dir, manager, _live) = timed();
    let (_clock_dir, clock) = clock_at(CLOCK);
    let clock = Arc::new(clock);
    let seen = Arc::new(Mutex::new(Vec::new()));
    for (hook, at) in [
        (
            &crate::command::journal::expiry_sweep::BEFORE_ROW,
            "before the row",
        ),
        (
            &crate::command::journal::expiry_sweep::AFTER_PUBLISH,
            "after the publish",
        ),
    ] {
        let (clock, seen) = (Arc::clone(&clock), Arc::clone(&seen));
        hook.with(|hook| {
            hook.replace(Some(Box::new(move || {
                seen.lock().unwrap().push((at, clock.locked()));
            })));
        });
    }
    assert!(matches!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Removed { .. }
    ));
    assert_eq!(
        *seen.lock().unwrap(),
        [("before the row", true), ("after the publish", true)]
    );
    assert!(!clock.locked());
}

/// A zone that the sweep passes over gets no row and no frame: no zone of that id, a zone without
/// `record_expiry`, a frozen zone. The control of each is the sweep of `timed`.
#[test]
fn a_zone_passed_over_gets_no_row() {
    let (dir, manager, _live) = timed();
    let (_clock_dir, clock) = clock_at(CLOCK);
    assert_eq!(
        manager.zones().submit_record_expiry(
            &zone::ZoneId::new("other-test").unwrap(),
            &clock,
            UnixSeconds::new(NOW + 10)
        ),
        ExpiryOutcome::Passed(PassedOver::NotHeld)
    );
    manager
        .zones()
        .freeze(
            &example_test(),
            crate::command::tests::id("freeze"),
            (
                tadoru_core::ChangeOrigin::Filesystem,
                tadoru_core::rights::Authority::Server,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(NOW + 5),
        )
        .unwrap();
    assert_eq!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Passed(PassedOver::Frozen)
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());

    let (_dir, manager, _live) = timed_with(&records(), "");
    generation(
        &manager,
        "key-off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/records.zone"),
            content: ZONE_RECORDS.into(),
        },
        NOW + 5,
    );
    generation(
        &manager,
        "off",
        Payload::ReplaceFile {
            path: std::path::PathBuf::from("zones/example-test/zone.toml"),
            content: META.replace("record_expiry = true\n", ""),
        },
        NOW + 6,
    );
    assert_eq!(
        manager
            .zones()
            .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(NOW + 10)),
        ExpiryOutcome::Passed(PassedOver::ExpiryOff)
    );
}

/// A crash at each step of a sweep, and what the next start makes of it. Before the row: nothing,
/// and the next sweep removes the records. After the row and before the row of the witness: the
/// start fails the row, and the records stay. After the row of the witness: the disk holds the new
/// row and no frame, the start fails the row, the serve gate moves the serial past the row, and the
/// next sweep counts past it. After the append and after the publish: the start replays the one
/// frame and finishes the row with its place.
#[test]
fn a_crash_at_each_step_of_a_sweep_is_settled_by_the_next_start() {
    for step in [
        SweepCrash::Change,
        SweepCrash::Ledger,
        SweepCrash::Row,
        SweepCrash::Append,
        SweepCrash::Publish,
    ] {
        let (dir, manager, _live) = timed();
        CRASH.with(|crash| crash.set(Some(step)));
        let outcome = sweep(&manager, NOW + 10);
        assert!(
            matches!(outcome, ExpiryOutcome::Failed { .. }),
            "{step:?}: {outcome:?}"
        );
        // What the disk holds before the next start.
        let (state, frames, row) = (sweep_state(&manager), changes(&dir), row_serial(&manager));
        drop(manager);
        match step {
            SweepCrash::Change => assert_eq!((state, frames, row), (None, vec![], Some(1))),
            SweepCrash::Ledger => {
                assert_eq!(
                    (state, frames, row),
                    (Some(CommandState::Received), vec![], Some(1))
                );
            }
            SweepCrash::Row => {
                assert_eq!(
                    (state, frames, row),
                    (Some(CommandState::Received), vec![], Some(2))
                );
            }
            SweepCrash::Append | SweepCrash::Publish => {
                assert_eq!(
                    (state, frames, row),
                    (Some(CommandState::Received), vec![(1, 2)], Some(2))
                );
            }
        }
        let (manager, live) = restarted(&dir, NOW + 100);
        match step {
            SweepCrash::Change => {
                assert_eq!(sweep_state(&manager), None);
                assert!(holds(&live, "old"));
                assert!(matches!(
                    sweep(&manager, NOW + 110),
                    ExpiryOutcome::Removed { from, to, .. } if from == 1 && to == 2
                ));
            }
            SweepCrash::Ledger => {
                assert_eq!(sweep_state(&manager), Some(CommandState::Failed));
                assert!(holds(&live, "old"));
                assert!(matches!(
                    sweep(&manager, NOW + 110),
                    ExpiryOutcome::Removed { from, to, .. } if from == 1 && to == 2
                ));
            }
            SweepCrash::Row => {
                assert_eq!(
                    sweeps(&manager).first().map(|(_, state, _)| *state),
                    Some(CommandState::Failed)
                );
                // The zone waits for the move of its serial past the row, and then serves its
                // records again.
                assert!(stop_in(&live, "example-test").flatten().is_some());
                for (id, outcome) in manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 105))
                {
                    assert!(
                        matches!(outcome, crate::command::MoveOutcome::Moved { .. }),
                        "{id}: {outcome:?}"
                    );
                }
                assert!(holds(&live, "old"));
                let after = sweep(&manager, NOW + 110);
                let ExpiryOutcome::Removed { from, to, .. } = after else {
                    panic!("{after:?}");
                };
                assert!(
                    from.is_ahead_of(Serial::new(2)) && to == from.plus(1),
                    "{from} {to}"
                );
            }
            SweepCrash::Append | SweepCrash::Publish => {
                assert_eq!(
                    sweep_state(&manager),
                    Some(CommandState::Activated),
                    "{step:?}"
                );
                let (id, ..) = sweeps(&manager).remove(0);
                assert_eq!(manager.control.places_of(&id).unwrap().len(), 1);
                assert!(!holds(&live, "old"));
                assert_eq!(changes(&dir), [(1, 2)]);
                assert_eq!(sweep(&manager, NOW + 110), ExpiryOutcome::Nothing);
            }
        }
    }
}

/// A row of the ledger that does not write fails the sweep with nothing written.
#[test]
fn a_row_that_does_not_write_writes_nothing() {
    let (dir, manager, live) = timed();
    crate::command::journal::expiry_sweep::RECORD_FAILS.with(|fails| fails.set(true));
    assert!(matches!(
        sweep(&manager, NOW + 10),
        ExpiryOutcome::Failed {
            recorded: SweepRecorded::Nothing,
            ..
        }
    ));
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
    assert_eq!(row_serial(&manager), Some(1));
    assert!(holds(&live, "old"));
}

/// The first journal of a zone with none, made after the row, fails: the row is `failed`, and no
/// frame. Where the settle of the row fails too, the row stays at `received`, the next sweep passes
/// over the zone, and a start fails the row. The control: the next sweep after a good settle
/// removes the records.
#[cfg(debug_assertions)]
#[test]
fn a_first_journal_that_fails_fails_the_row() {
    for settle_fails in [false, true] {
        let (dir, manager, live) = timed();
        zone_store::journal::fail_next_new_journal_for_tests();
        if settle_fails {
            crate::command::journal::expiry_sweep::SETTLE_FAILS.with(|fails| fails.set(true));
        }
        let outcome = sweep(&manager, NOW + 10);
        let recorded = match settle_fails {
            true => SweepRecorded::Received,
            false => SweepRecorded::Failed,
        };
        assert!(
            matches!(&outcome, ExpiryOutcome::Failed { recorded: got, .. } if *got == recorded),
            "{outcome:?}"
        );
        assert_eq!(changes(&dir), []);
        assert!(holds(&live, "old"));
        match settle_fails {
            false => {
                assert_eq!(sweep_state(&manager), Some(CommandState::Failed));
                assert!(matches!(
                    sweep(&manager, NOW + 20),
                    ExpiryOutcome::Removed { .. }
                ));
            }
            true => {
                assert_eq!(sweep_state(&manager), Some(CommandState::Received));
                assert_eq!(
                    sweep(&manager, NOW + 20),
                    ExpiryOutcome::Passed(PassedOver::Received)
                );
                drop(manager);
                let (manager, _live) = restarted(&dir, NOW + 100);
                assert_eq!(sweep_state(&manager), Some(CommandState::Failed));
            }
        }
    }
}

/// A row of the witness that does not write fails the sweep with no frame, in each way that it can:
/// before its commit the old row stands, and the next sweep takes the serial after it; after its
/// commit the reload reads the new row, and the next sweep counts past it; and where the reload
/// fails too, the zone stops.
#[cfg(debug_assertions)]
#[test]
fn a_row_of_the_witness_that_does_not_write_writes_no_frame() {
    for (committed, reload_fails) in [(false, false), (true, false), (true, true)] {
        let (dir, manager, _live) = timed();
        super::writers::fail_next(&manager, committed);
        if reload_fails {
            let witness = manager.witness_lock();
            witness.as_ref().unwrap().store.fail_next_read();
        }
        let outcome = sweep(&manager, NOW + 10);
        assert!(
            matches!(&outcome, ExpiryOutcome::Failed { recorded: SweepRecorded::Failed, reason } if reason.contains("serial witness")),
            "{outcome:?}"
        );
        assert_eq!(changes(&dir), []);
        assert_eq!(sweep_state(&manager), Some(CommandState::Failed));
        // The next sweep at a later clock, which `new` is due at too, so its content is not the
        // content of a row that the failed write left.
        let (_later_dir, later) = clock_at(LATER);
        let next = manager.zones().submit_record_expiry(
            &example_test(),
            &later,
            UnixSeconds::new(NOW + 20),
        );
        match (committed, reload_fails) {
            (false, _) => {
                assert_eq!(row_serial(&manager), Some(2));
                assert!(
                    matches!(next, ExpiryOutcome::Removed { from, to, .. } if from == 1 && to == 2),
                    "{next:?}"
                );
            }
            (true, false) => {
                assert!(
                    matches!(next, ExpiryOutcome::Removed { from, to, .. } if from == 1 && to == 3),
                    "{next:?}"
                );
                assert_eq!(changes(&dir), [(1, 3)]);
            }
            (true, true) => {
                assert_eq!(next, ExpiryOutcome::Passed(PassedOver::Stopped));
            }
        }
    }
}

/// How an append of a sweep fails at the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(debug_assertions)]
enum Fault {
    /// The write fails before any octet, and the file is cut back.
    Write,
    /// The frame is written whole, its sync fails, and the file is cut back.
    Sync,
    /// Half of the frame reaches the disk, the write fails, and a crash keeps the torn tail.
    Torn,
    /// The frame is written whole, its sync fails, and a crash keeps the whole frame.
    Kept,
}

/// An append that fails at the disk leaves the row at `received` and the zone unsettled: the next
/// sweep passes over it, and a start decides the row by what the journal holds. A failed write and
/// a failed sync cut the file back, so the start finds no frame, fails the row and moves the serial
/// past the row of the witness. A torn tail is cut by the start in the same way. A whole frame that
/// a crash kept is the commit of the sweep: the start replays it and finishes the row.
#[cfg(debug_assertions)]
#[test]
fn an_append_that_fails_waits_for_the_next_start() {
    for fault in [Fault::Write, Fault::Sync, Fault::Torn, Fault::Kept] {
        let (dir, manager, _live) = timed();
        // A first sweep makes the journal, so the faults act on an append to a journal there.
        let (_early_dir, early) = clock_at(EARLY);
        assert!(matches!(
            manager.zones().submit_record_expiry(&example_test(), &early, UnixSeconds::new(NOW + 5)),
            ExpiryOutcome::Removed {
                removed: 1,
                from,
                to,
                ..
            } if from == 1 && to == 2
        ));
        let length = std::fs::metadata(journal(&dir)).unwrap().len();
        match fault {
            Fault::Write => zone_store::journal::FAIL_NEXT_APPEND.with(|fail| fail.set(true)),
            Fault::Sync => zone_store::journal::FAIL_NEXT_SYNC.with(|fail| fail.set(true)),
            Fault::Torn => {
                zone_store::journal::TEAR_NEXT_APPEND.with(|tear| tear.set(true));
                zone_store::journal::KEEP_NEXT_TAIL.with(|keep| keep.set(true));
            }
            Fault::Kept => {
                zone_store::journal::FAIL_NEXT_SYNC.with(|fail| fail.set(true));
                zone_store::journal::KEEP_NEXT_TAIL.with(|keep| keep.set(true));
            }
        }
        let outcome = sweep(&manager, NOW + 10);
        assert!(
            matches!(
                outcome,
                ExpiryOutcome::Failed {
                    recorded: SweepRecorded::Received,
                    ..
                }
            ),
            "{fault:?}: {outcome:?}"
        );
        let row = sweeps(&manager)
            .into_iter()
            .find(|(_, state, _)| *state == CommandState::Received)
            .map(|(id, ..)| id)
            .expect("the row of the second sweep waits");
        assert_eq!(
            sweep(&manager, NOW + 20),
            ExpiryOutcome::Passed(PassedOver::Received),
            "{fault:?}"
        );
        // The tail on the disk before the next start.
        let after = std::fs::metadata(journal(&dir)).unwrap().len();
        match fault {
            Fault::Write | Fault::Sync => assert_eq!(after, length, "{fault:?}"),
            Fault::Torn | Fault::Kept => assert!(after > length, "{fault:?}: {after} {length}"),
        }
        drop(manager);
        let (manager, live) = restarted(&dir, NOW + 100);
        let state = manager.control.get(&row).unwrap().unwrap().state;
        match fault {
            Fault::Kept => {
                assert_eq!(state, CommandState::Activated, "{fault:?}");
                assert_eq!(changes(&dir), [(1, 2), (2, 3)], "{fault:?}");
                assert!(!holds(&live, "gone"));
            }
            Fault::Write | Fault::Sync | Fault::Torn => {
                assert_eq!(state, CommandState::Failed, "{fault:?}");
                assert_eq!(changes(&dir), [(1, 2)], "{fault:?}");
                assert_eq!(
                    std::fs::metadata(journal(&dir)).unwrap().len(),
                    length,
                    "{fault:?}"
                );
                // The zone is behind the row of the witness, waits for the move of its serial,
                // and then serves the record that the sweep did not remove.
                for (id, moved) in manager
                    .witness()
                    .run_serial_moves(UnixSeconds::new(NOW + 105))
                {
                    assert!(
                        matches!(moved, crate::command::MoveOutcome::Moved { .. }),
                        "{id}: {moved:?}"
                    );
                }
                assert!(holds(&live, "gone"));
            }
        }
    }
}

/// A finish that fails twice leaves the sweep served and its row at `received` with its place, and
/// the next sweep passes over the zone until a start finishes the row. Where the place fails too,
/// the sweep is `Unwitnessed`. The control is the first test.
#[test]
fn a_finish_that_fails_holds_the_zone_until_the_next_start() {
    for place_fails in [false, true] {
        let (dir, manager, live) = timed();
        crate::command::journal::expiry_sweep::FINISH_FAILS
            .with(|fails| fails.set(Some(place_fails)));
        let finished = match place_fails {
            false => SweepFinished::Received,
            true => SweepFinished::Unwitnessed,
        };
        assert_eq!(
            sweep(&manager, NOW + 10),
            ExpiryOutcome::Removed {
                removed: 2,
                from: Serial::new(1),
                to: Serial::new(2),
                left: 0,
                bound: 0,
                finished,
            }
        );
        assert!(!holds(&live, "old"));
        assert_eq!(sweep_state(&manager), Some(CommandState::Received));
        assert_eq!(
            sweep(&manager, NOW + 20),
            ExpiryOutcome::Passed(PassedOver::Received)
        );
        assert_eq!(changes(&dir), [(1, 2)]);
        drop(manager);
        let (manager, _live) = restarted(&dir, NOW + 100);
        assert_eq!(sweep_state(&manager), Some(CommandState::Activated));
    }
}

/// A journal that refuses the frame of a sweep, before anything of it is written, sets the row
/// `failed` and leaves no frame. The zone stays settled, so the next sweep removes the records.
/// The row of the witness that the sweep wrote stays, so the next sweep counts past it.
#[test]
fn an_append_that_the_journal_refuses_fails_the_row() {
    let (dir, manager, live) = timed();
    crate::command::journal::expiry_sweep::APPEND_REFUSES.with(|refuses| refuses.set(true));
    let outcome = sweep(&manager, NOW + 10);
    assert!(
        matches!(&outcome, ExpiryOutcome::Failed { recorded: SweepRecorded::Failed, reason } if reason.contains("refuses the frame")),
        "{outcome:?}"
    );
    assert_eq!(sweep_state(&manager), Some(CommandState::Failed));
    assert_eq!(changes(&dir), []);
    assert!(holds(&live, "old"));
    let (_later_dir, later) = clock_at(LATER);
    let next =
        manager
            .zones()
            .submit_record_expiry(&example_test(), &later, UnixSeconds::new(NOW + 20));
    assert!(
        matches!(
            next,
            ExpiryOutcome::Removed {
                removed: 3,
                from,
                to,
                ..
            } if from == 1 && to == 3
        ),
        "{next:?}"
    );
    assert_eq!(changes(&dir), [(1, 3)]);
}

/// A sweep whose id the ledger holds already, from another command, writes nothing and leaves that
/// command as it was (an id of 128 random bits that collides). The control: the next sweep, with
/// a fresh id, removes the records.
#[test]
fn a_sweep_whose_id_is_taken_writes_nothing() {
    let (dir, manager, live) = timed();
    let taken = tadoru_core::CommandId::new("expiry:00000000000000000000000000000000").unwrap();
    manager
        .control
        .record_without_revision(
            &taken,
            &tadoru_core::ChangeOrigin::Expiry {
                zone: "other-test".into(),
            },
            &tadoru_core::Acting::server(),
            "another command",
            &["other-test"],
            UnixSeconds::new(NOW),
        )
        .unwrap();
    manager
        .control
        .set_state(
            &taken,
            CommandState::Activated,
            None,
            UnixSeconds::new(NOW + 1),
        )
        .unwrap();
    crate::command::journal::expiry_sweep::NEXT_ID.with(|next| next.replace(Some(taken.clone())));
    let outcome = sweep(&manager, NOW + 10);
    assert!(
        matches!(&outcome, ExpiryOutcome::Failed { recorded: SweepRecorded::Nothing, reason } if reason.contains("recorded already")),
        "{outcome:?}"
    );
    let row = manager.control.get(&taken).unwrap().unwrap();
    assert_eq!(
        (row.state, row.summary.as_str()),
        (CommandState::Activated, "another command")
    );
    assert_eq!(manager.control.zones_of(&taken).unwrap(), ["other-test"]);
    assert_eq!(changes(&dir), []);
    assert_eq!(row_serial(&manager), Some(1));
    assert!(holds(&live, "old"));
    assert!(matches!(
        sweep(&manager, NOW + 20),
        ExpiryOutcome::Removed { removed: 2, .. }
    ));
}

/// A frame past the bound of the writer is a refusal for the bound before anything is written: no
/// row of the ledger, no row of the witness, no frame, and every record stays. The writer is held
/// to 200 octets, which the frame of the cut passes. The control: the same sweep with the bound of
/// the build removes the cut.
#[cfg(debug_assertions)]
#[test]
fn a_frame_past_the_bound_of_the_writer_writes_nothing() {
    let cut = format!(
        "{ZONE_RECORDS}iot IN NS ns.iot.example.test. ;expires=2027-01-01T00:00:00Z\n\
         ns.iot IN A 192.0.2.53 ;expires=2027-01-01T00:00:00Z\n"
    );
    for bounded in [true, false] {
        let (dir, manager, live) = timed_with(&cut, "");
        let outcome = match bounded {
            true => zone::journal::with_writer_bound(200, || sweep(&manager, NOW + 10)),
            false => sweep(&manager, NOW + 10),
        };
        match bounded {
            true => {
                assert!(
                    matches!(
                        &outcome,
                        ExpiryOutcome::Refused {
                            check: SweepCheck::Bound,
                            kept: 2,
                            ..
                        }
                    ),
                    "{outcome:?}"
                );
                assert!(sweeps(&manager).is_empty());
                assert_eq!(row_serial(&manager), Some(1));
                assert_eq!(changes(&dir), []);
                assert!(holds(&live, "ns.iot"));
            }
            false => {
                assert!(
                    matches!(outcome, ExpiryOutcome::Removed { removed: 2, .. }),
                    "{outcome:?}"
                );
                assert!(!holds(&live, "ns.iot"));
            }
        }
    }
}

/// A panic inside a sweep, here in the zones hook of its publish, leaves the zone clock whole: the
/// lock goes before the panic goes on, so the next tick and the next sweep read the clock. The
/// control is every other test, whose sweep returns.
#[cfg(debug_assertions)]
#[test]
fn a_panic_inside_a_sweep_leaves_the_clock_whole() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (dir, manager, _live) = timed();
    drop(manager);
    let armed = Arc::new(AtomicBool::new(false));
    let hook = Arc::clone(&armed);
    let live = Arc::new(Live::starting());
    let manager = ConfigManager::open(&roots_of(&dir))
        .unwrap()
        .with_live(Arc::clone(&live))
        .with_zones_commit(Box::new(move |_: &std::sync::Arc<zone::Zones>| {
            if hook.swap(false, Ordering::SeqCst) {
                panic!("a zones hook that fails once");
            }
        }));
    manager
        .witness()
        .open_witness(UnixSeconds::new(NOW))
        .unwrap();
    manager.recover(UnixSeconds::new(NOW)).unwrap();
    replay(&manager, &live, true).unwrap();
    let (_clock_dir, clock) = clock_at(CLOCK);
    armed.store(true, Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        manager
            .zones()
            .submit_record_expiry(&example_test(), &clock, UnixSeconds::new(NOW + 10))
    }));
    assert!(panicked.is_err(), "the zones hook panicked");
    assert!(!clock.locked());
    assert!(clock.tick().is_ok());
    assert_eq!(clock.held(), Some(false));
}

/// A zone at its files, a zone whose last append did not settle in this process, and a zone turned
/// off get no row and no frame. The controls: an update binds
/// the journal of a zone at its files and clears the state, and the next sweep removes the
/// records; a settled head and a zone turned on again sweep.
#[test]
fn a_zone_at_its_files_unsettled_or_off_is_passed_over() {
    // A zone that takes updates, so an update can clear the state at its files. Every address may
    // ask it, as every zone let it before the default narrowed, so the sender is inside.
    let dynamic = format!(
        "{META}query_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\nfrom = [\"192.0.2.1\"]\n\
         names = [\"example.test\", \"*.example.test\"]\ntypes = [\"*\"]\n"
    );
    let (dir, manager) = crate::command::tests::manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let file = |name: &str, content: &str| Payload::CreateFile {
        path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
        content: content.into(),
    };
    generation(
        &manager,
        "timed",
        Payload::Batch(vec![
            file("zone.toml", &dynamic),
            file("records.zone", &records()),
        ]),
        150,
    );
    drop(manager);
    let (manager, live) = restarted(&dir, NOW);
    manager.set_at_files(
        &example_test(),
        String::from("a test keeps it at its files"),
    );
    assert_eq!(
        sweep(&manager, NOW + 10),
        ExpiryOutcome::Passed(PassedOver::AtFiles)
    );
    manager
        .zones()
        .submit_update(command("u1", add("x", 9)), UnixSeconds::new(NOW + 20))
        .unwrap();
    assert!(matches!(
        sweep(&manager, NOW + 30),
        ExpiryOutcome::Removed { removed: 2, .. }
    ));
    assert!(!holds(&live, "old"));

    // A head that did not settle, as another writer of this process can leave it.
    let (dir, manager, live) = timed();
    let unsettled = crate::command::journal::updates::Head::Unsettled {
        known: state::JournalPlace {
            journal: [9; 16],
            sequence: 0,
        },
    };
    let before = manager.head(&example_test());
    manager.set_head(&example_test(), unsettled);
    assert_eq!(
        sweep(&manager, NOW + 10),
        ExpiryOutcome::Passed(PassedOver::Unsettled)
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
    match before {
        Some(head) => manager.set_head(&example_test(), head),
        None => {
            manager.heads.lock().unwrap().remove(&example_test());
        }
    }
    assert!(matches!(
        sweep(&manager, NOW + 20),
        ExpiryOutcome::Removed { .. }
    ));
    assert!(!holds(&live, "old"));

    // A zone turned off, then on again.
    let (dir, manager, _live) = timed();
    let meta = |text: &str| crate::command::tests::replace("zones/example-test/zone.toml", text);
    generation(
        &manager,
        "off",
        meta(&format!("enabled = false\n{META}")),
        NOW + 5,
    );
    assert_eq!(
        sweep(&manager, NOW + 10),
        ExpiryOutcome::Passed(PassedOver::Off)
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
    generation(&manager, "on", meta(META), NOW + 15);
    assert!(matches!(
        sweep(&manager, NOW + 20),
        ExpiryOutcome::Removed { .. }
    ));
}

/// 2027-03-01T00:00:05Z, five seconds past midnight, the wall clock of the date test.
#[cfg(debug_assertions)]
fn past_midnight() -> i64 {
    1_803_859_205
}

/// The serial of a zone of the scheme `date` counts at the wall clock read under the lock, so a
/// sweep after midnight takes the serial of the new day; and it counts from the row of the witness,
/// so a row ahead of that serial, with another content, moves it past the row. The control: with
/// the row at the serial of the zone, the sweep takes the first serial of the day.
#[cfg(debug_assertions)]
#[test]
fn the_serial_of_a_date_zone_counts_at_the_clock_and_past_the_row() {
    let records = "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 2027022800 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         ns IN A   192.0.2.1\n\
         old 60 IN A 192.0.2.10 ;expires=2027-01-01T00:00:00Z\n";
    for ahead in [false, true] {
        let (dir, manager) = crate::command::tests::manager();
        let manager = manager.with_live(Arc::new(Live::starting()));
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        let meta = format!("{META}serial = \"date\"\n");
        generation(
            &manager,
            "timed",
            Payload::Batch(vec![
                file("zone.toml", &meta),
                file("records.zone", records),
            ]),
            150,
        );
        drop(manager);
        let (manager, _live) = restarted(&dir, NOW);
        manager.set_wall_clock_for_tests(past_midnight);
        if ahead {
            let mut row = row(&manager_rows(&manager), "example.test")
                .unwrap()
                .clone();
            row.serial = Serial::new(2_027_030_105);
            row.digest = Some([7; 32]);
            let mut witness = manager.witness_lock();
            let held = witness.as_mut().unwrap();
            held.store.write_row_as_is(&row).unwrap();
            held.reload().unwrap();
        }
        let outcome = sweep(&manager, NOW + 10);
        let to = match ahead {
            false => 2_027_030_100,
            true => 2_027_030_106,
        };
        assert!(
            matches!(
                outcome,
                ExpiryOutcome::Removed { from, to: got, .. } if from == 2_027_022_800 && got == to
            ),
            "ahead {ahead}: {outcome:?}"
        );
        assert_eq!(changes(&dir), [(2_027_022_800, to)], "ahead {ahead}");
    }
}

/// A refusal counts every due record that it keeps: those of its change and those that the bound
/// of the sweep left for the next one. The timed cut under the `[[forward]]` goes
/// first, with 998 of 1,000 later hosts, and the bound of 1,000 records leaves the other 2. The
/// check across files refuses the sweep, which keeps all 1,002.
#[test]
fn a_refusal_counts_the_records_that_the_bound_left() {
    let mut cut = format!(
        "{ZONE_RECORDS}iot IN NS ns.iot.example.test. ;expires=2027-01-01T00:00:00Z\n\
         ns.iot IN A 192.0.2.53 ;expires=2027-01-01T00:00:00Z\n"
    );
    for host in 0..1_000_u32 {
        cut.push_str(&format!(
            "h{host} IN A 10.0.{}.{} ;expires=2027-02-01T00:00:00Z\n",
            host / 256,
            host % 256
        ));
    }
    let forward = "[[forward]]\nsuffix = \"iot.example.test\"\nto = [\"192.0.2.53\"]\n";
    let (dir, manager, _live) = timed_with(&cut, forward);
    let outcome = sweep(&manager, NOW + 10);
    assert!(
        matches!(
            &outcome,
            ExpiryOutcome::Refused {
                check: SweepCheck::CrossFile,
                kept: 1_002,
                ..
            }
        ),
        "{outcome:?}"
    );
    assert_eq!(changes(&dir), []);
    assert!(sweeps(&manager).is_empty());
}

/// The sweep passes a secondary zone over as a zone whose expiry is off, by the barrier of its
/// kind, and writes no journal and no row under its id. Break: the arm of the kind in the sweep
/// falling through, where the zone with no copy is then passed over as stopped.
#[test]
fn the_sweep_passes_a_secondary_over() {
    let (dir, manager) = crate::command::tests::manager();
    let manager = manager.with_live(Arc::new(Live::starting()));
    let meta = "name = \"example.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.53\"]\n";
    let create = Payload::CreateFile {
        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
        content: meta.into(),
    };
    generation(&manager, "secondary", create, 150);
    let outcome = sweep(&manager, 200);
    assert!(
        matches!(outcome, ExpiryOutcome::Passed(PassedOver::ExpiryOff)),
        "{outcome:?}"
    );
    let journal = dir
        .path()
        .join("state")
        .join(crate::ZONES_DIR)
        .join("example-test");
    assert!(!journal.exists(), "{} appeared", journal.display());
    assert!(sweeps(&manager).is_empty());
}
