//! The line of an old serial of the copy in force, through [`RootFollow::aged`], at a wall clock
//! that each test sets: once for each new pair of the serial and its age, so once a day while the
//! copy stays old.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tadoru_core::Revision;

use dns_proto::Serial;
use tadoru_core::ClockGate;

use super::{Look, RootFollow};
use crate::aname::testing::Kept;

/// The line of an old serial.
const OLD: &str = "the serial of the local root is old";

/// The seconds of a day.
const DAY: u64 = 86_400;

/// Noon in UTC of 2026-12-18.
fn noon() -> SystemTime {
    let days = tadoru_core::retry::days_from_civil(2026, 12, 18).unwrap();
    UNIX_EPOCH + Duration::from_secs(u64::try_from(days).unwrap() * DAY + DAY / 2)
}

/// A follow of the local root `root` at token 1, with an empty slot.
fn following() -> RootFollow {
    let gate = Arc::new(ClockGate::new(UNIX_EPOCH, Instant::now(), Duration::ZERO));
    let anchors = Arc::new(resolver::Anchors::new(resolver::TrustAnchors::built_in(
        UNIX_EPOCH,
    )));
    let mut follow = RootFollow::new(resolver::LocalRoot::new(), anchors, gate);
    follow.at = Some((zone::ZoneId::new("root").unwrap(), Revision::new(1)));
    follow
}

/// The look of a copy of `serial` in force.
fn in_force(serial: u32) -> Look {
    Look {
        unused: None,
        serial: Some(Serial::new(serial)),
    }
}

/// The lines of an old serial that `kept` holds.
fn old_lines(kept: &Kept) -> Vec<String> {
    kept.text()
        .lines()
        .filter(|line| line.contains(OLD))
        .map(String::from)
        .collect()
}

/// A copy in force whose serial is dated three days back warns once, with its serial and its days.
/// A second look the same day writes nothing more, and a look a day later warns again with 4 days.
/// Breaks: no memory of the last pair, so a line at each look; the age not counted from the wall
/// clock of the look.
#[test]
fn an_old_serial_warns_once_a_day() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let mut follow = following();
    follow.aged(in_force(2_026_121_501), noon());
    follow.aged(in_force(2_026_121_501), noon() + Duration::from_secs(3_600));
    let lines = old_lines(&kept);
    assert_eq!(lines.len(), 1, "{}", kept.text());
    assert!(
        lines[0].contains("serial=2026121501 days=3"),
        "{}",
        lines[0]
    );
    assert!(lines[0].contains(" WARN "), "{}", lines[0]);
    follow.aged(in_force(2_026_121_501), noon() + Duration::from_secs(DAY));
    let lines = old_lines(&kept);
    assert_eq!(lines.len(), 2, "{}", kept.text());
    assert!(lines[1].contains("days=4"), "{}", lines[1]);
}

/// A serial of today, one two days back, one that names no date, and no copy in force write no
/// line, and neither does a follow that names no local root. Breaks: the warning at 2 days; a line
/// for a serial with no age.
#[test]
fn a_serial_that_is_not_old_writes_nothing() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    let mut follow = following();
    for look in [
        in_force(2_026_121_801),
        in_force(2_026_121_601),
        in_force(2_026_139_901),
        Look::START,
    ] {
        follow.aged(look, noon());
    }
    follow.at = None;
    follow.aged(in_force(2_026_121_501), noon());
    assert_eq!(old_lines(&kept), Vec::<String>::new(), "{}", kept.text());
}
