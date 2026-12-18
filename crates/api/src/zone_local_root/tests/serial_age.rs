//! The age of the serial of the local root: `serial_age_days` of the read, and `serial_old` of the
//! health report. Each test but the last reads at noon in UTC of the day of the test, through
//! `one_of` and `health_of`, with serials that it dates from that noon. So no test depends on the
//! hour it runs at. The last goes through the routes, and takes either of two days.

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tadoru_core::ClockGate;

use super::*;
use tadoru_core::serial_date::SERIAL_AGE_WARNING;

use crate::zone_local_root::{LocalRootHealth, SerialOld};

/// The seconds of a day.
const DAY: u64 = 86_400;

/// Noon in UTC of the day of the clock of the test.
fn noon() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(harness::now_seconds() / DAY * DAY + DAY / 2)
}

/// The serial `YYYYMMDD01` of the date `back` days before `at`, ahead of it where `back` is
/// negative.
fn dated(at: SystemTime, back: i64) -> u32 {
    let today = at.duration_since(UNIX_EPOCH).unwrap().as_secs() / DAY;
    let (year, month, day) =
        tadoru_core::retry::civil_from_days(i64::try_from(today).unwrap() - back);
    u32::try_from(year * 1_000_000 + month * 10_000 + day * 100 + 1).unwrap()
}

/// A gate with a witness, which trusts the wall clock.
fn trusted() -> Arc<ClockGate> {
    let gate = ClockGate::new(
        SystemTime::now() - Duration::from_secs(2 * DAY),
        Instant::now(),
        Duration::ZERO,
    );
    gate.witness();
    Arc::new(gate)
}

/// A gate inside its grace window with no witness: `Unconfirmed`.
fn unconfirmed() -> Arc<ClockGate> {
    Arc::new(ClockGate::new(
        SystemTime::now() - Duration::from_secs(2 * DAY),
        Instant::now(),
        Duration::from_secs(3_600),
    ))
}

/// A gate whose floor is ahead of the wall clock: `Wrong`.
fn wrong() -> Arc<ClockGate> {
    Arc::new(ClockGate::new(
        SystemTime::now() + Duration::from_secs(30 * DAY),
        Instant::now(),
        Duration::ZERO,
    ))
}

/// A server under `gate` whose copy of `serial` is in force, as the task and the slot report it.
fn in_force(serial: u32, gate: Option<Arc<ClockGate>>) -> Rooted {
    let mut rooted = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    rooted.state.clock = gate;
    rooted.load(serial);
    rooted.report(following(&rooted, CopyState::Fresh));
    rooted.look(in_use(serial));
    rooted
}

/// The read of the local root and its health report at `at`.
fn read_at(rooted: &Rooted, at: SystemTime) -> (Value, Option<LocalRootHealth>) {
    let view = rooted.manager.zones().zone_view().unwrap();
    let zone = view.snapshot.local_root.as_ref().unwrap();
    let row = super::super::one_of(&rooted.state, &view.snapshot, zone, (at, Instant::now()));
    let health = super::super::health_of(&rooted.state, &view.snapshot, (at, Instant::now()));
    (serde_json::to_value(&row).unwrap(), health)
}

/// The warning of `serial` at `days`.
fn old(serial: u32, days: u32) -> Option<SerialOld> {
    Some(SerialOld {
        serial: dns_proto::Serial::new(serial),
        days,
        words: super::super::serial_old_words(),
    })
}

/// A copy in force whose serial is dated three days back reads `serial_age_days` 3, and the
/// health report warns with its serial and its days, and with no `not_in_use`. Break: no
/// `serial_old` in the health report.
#[tokio::test]
async fn a_serial_three_days_back_warns() {
    let at = noon();
    let serial = dated(at, 3);
    let rooted = in_force(serial, Some(trusted()));
    let (read, health) = read_at(&rooted, at);
    assert_eq!(read["local_root"]["serial_age_days"], 3, "{read}");
    let health = health.unwrap();
    assert_eq!(health.serial_old, old(serial, 3));
    assert_eq!(health.not_in_use, None);
}

/// A serial of today reads 0, and one two days back reads 2: neither warns, so the warning comes
/// only past [`SERIAL_AGE_WARNING`] days. Break: the warning at 2 days.
#[tokio::test]
async fn a_serial_of_today_or_two_days_back_does_not_warn() {
    let at = noon();
    for back in [0, i64::from(SERIAL_AGE_WARNING)] {
        let rooted = in_force(dated(at, back), Some(trusted()));
        let (read, health) = read_at(&rooted, at);
        assert_eq!(read["local_root"]["serial_age_days"], back, "{read}");
        assert_eq!(health.unwrap().serial_old, None, "{back}");
    }
}

/// A serial that names no date, or a date two days ahead, has no `serial_age_days` and gives no
/// warning. Break: a serial with no age taken as an age of 0.
#[tokio::test]
async fn a_serial_that_names_no_date_has_no_age() {
    let at = noon();
    for serial in [2_026_139_901, 7, dated(at, -2)] {
        let rooted = in_force(serial, Some(trusted()));
        let (read, health) = read_at(&rooted, at);
        assert_eq!(read["local_root"]["serial"], serial, "{read}");
        assert!(
            read["local_root"].get("serial_age_days").is_none(),
            "{read}"
        );
        assert_eq!(health.unwrap().serial_old, None, "{serial}");
    }
}

/// A wall clock that the gate does not trust, `Unconfirmed` or `Wrong`, gives no age and no
/// warning for a serial three days back, and neither does a state with no gate. The control
/// under a gate that trusts the clock warns. Break: the gate not read.
#[tokio::test]
async fn a_clock_that_the_gate_does_not_trust_gives_no_age() {
    let at = noon();
    let serial = dated(at, 3);
    for gate in [Some(unconfirmed()), Some(wrong()), None] {
        let rooted = in_force(serial, gate);
        let (read, health) = read_at(&rooted, at);
        assert!(
            read["local_root"].get("serial_age_days").is_none(),
            "{read}"
        );
        assert_eq!(health.unwrap().serial_old, None);
    }
    let control = in_force(serial, Some(trusted()));
    assert_eq!(read_at(&control, at).1.unwrap().serial_old, old(serial, 3));
}

/// The age reads the serial that the read shows. Where the report of the task does not follow the
/// local root yet (`pending`), that is the serial of the copy of the book. Where the walk withdrew
/// the copy, it is the serial of the withdrawn copy. Each warns at three days back. Break: the
/// age of the serial of the slot alone.
#[tokio::test]
async fn the_age_reads_the_serial_that_the_read_shows() {
    let at = noon();
    let serial = dated(at, 3);
    let mut pending = rooted(Role::Viewer, ROOT_META, harness::RECURSE);
    pending.state.clock = Some(trusted());
    pending.load(serial);
    let (read, health) = read_at(&pending, at);
    assert_eq!(read["local_root"]["reason"], "pending", "{read}");
    assert_eq!(read["local_root"]["serial"], serial, "{read}");
    assert_eq!(read["local_root"]["serial_age_days"], 3, "{read}");
    assert_eq!(health.unwrap().serial_old, old(serial, 3));

    let withdrawn = in_force(serial, Some(trusted()));
    withdrawn.look(LocalRootSeen {
        serial: Some(dns_proto::Serial::new(serial)),
        ..withdrawn_an_hour()
    });
    let (read, health) = read_at(&withdrawn, at);
    assert_eq!(read["local_root"]["reason"], "withdrawn", "{read}");
    assert_eq!(read["local_root"]["serial_age_days"], 3, "{read}");
    assert_eq!(health.unwrap().serial_old, old(serial, 3));
}

/// Through the routes, by the clock of the request: the read gives `serial_age_days` and the health
/// report `serial_old`. Near midnight in UTC the day can turn between the serial and the request,
/// so the test takes 3 days or 4. Break: no `serial_age_days` in the read.
#[tokio::test]
async fn the_routes_give_the_age_and_the_warning() {
    let now = SystemTime::now();
    let serial = dated(now, 3);
    let rooted = in_force(serial, Some(trusted()));
    let read = rooted.one().await;
    let days = read["local_root"]["serial_age_days"].as_u64().unwrap();
    assert!((3..=4).contains(&days), "{read}");
    let health = rooted.health().await;
    let warned = &health["local_root"]["serial_old"];
    assert_eq!(warned["serial"], serial, "{health}");
    assert!(
        (3..=4).contains(&warned["days"].as_u64().unwrap()),
        "{health}"
    );
    assert_eq!(
        warned["words"],
        super::super::serial_old_words(),
        "{health}"
    );
}
