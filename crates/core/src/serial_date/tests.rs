//! The age of a serial that names a date.

use std::time::{Duration, UNIX_EPOCH};

use super::*;

/// Noon of 2026-12-18 in UTC, the clock of every test here.
fn noon() -> SystemTime {
    let days = days_from_civil(2026, 12, 18).unwrap();
    UNIX_EPOCH + Duration::from_secs(u64::try_from(days).unwrap() * DAY + DAY / 2)
}

/// A serial of today is 0 days old, at any count of the day, and one three days back is 3.
/// Break: the age counted from the month alone.
#[test]
fn a_serial_of_today_and_one_three_days_back() {
    assert_eq!(serial_age_days(2_026_121_800, noon()), Some(0));
    assert_eq!(serial_age_days(2_026_121_899, noon()), Some(0));
    assert_eq!(serial_age_days(2_026_121_501, noon()), Some(3));
    // Across the end of a month and of a year.
    assert_eq!(serial_age_days(2_026_113_001, noon()), Some(18));
    assert_eq!(serial_age_days(2_025_123_101, noon()), Some(352));
}

/// A serial that names no date has no age: a month of 13, the 31st of February, the 30th of
/// February of a leap year, a serial of 9 digits and a year before 1970. Break: the check of the
/// month dropped, so a month of 13 reads.
#[test]
fn a_serial_that_names_no_date_has_no_age() {
    for serial in [
        2_026_131_801,
        2_026_023_101,
        2_024_023_001,
        202_612_180,
        1_969_123_101,
        7,
    ] {
        assert_eq!(serial_age_days(serial, noon()), None, "{serial}");
    }
    // The 29th of February of a leap year is a date.
    assert!(serial_age_days(2_024_022_901, noon()).is_some());
}

/// A date one day ahead is 0 days old. A date two days ahead, or more, has no age. A clock before
/// 1970 gives none either. Breaks: no limit on a date ahead, so two days ahead gives 0; a date
/// ahead taken as old.
#[test]
fn a_date_ahead_is_current_for_one_day_alone() {
    assert_eq!(serial_age_days(2_026_121_901, noon()), Some(0));
    assert_eq!(serial_age_days(2_026_122_001, noon()), None);
    assert_eq!(serial_age_days(2_027_010_101, noon()), None);
    let before = UNIX_EPOCH - Duration::from_secs(DAY);
    assert_eq!(serial_age_days(2_026_121_801, before), None);
}

/// The day changes at midnight in UTC: a second before it the serial of yesterday is 0 days old, at
/// it 1. Break: the day counted in another time zone, or rounded up.
#[test]
fn the_day_changes_at_midnight_in_utc() {
    let midnight = noon() + Duration::from_secs(DAY / 2);
    assert_eq!(
        serial_age_days(2_026_121_801, midnight - Duration::from_secs(1)),
        Some(0)
    );
    assert_eq!(serial_age_days(2_026_121_801, midnight), Some(1));
}
