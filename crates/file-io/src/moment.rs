//! A TOML date and time as a moment, and a moment back as one.
//!
//! The configuration and the state files write a time the same way: a date, a time of day and an
//! offset, written back in UTC with `Z`. This module is the one conversion that both use.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use toml::value::{Date, Datetime, Offset, Time};

/// The days since 1970 that a moment can fall on, 1970-01-01 to 9999-12-31.
///
/// Inside these bounds a moment writes back as a TOML date and time that reads again. A time before
/// 1970 is not one a clock of this machine reads, and TOML writes no year past 9999.
pub const MOMENTS: std::ops::Range<i64> = 0..2_932_897;

/// Why a TOML date and time is not a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// A date alone, or a time of day alone. A date alone has no time of day to end at.
    Partial,
    /// No offset. The text then names a different moment in every time zone, and each node of a
    /// cluster reads another time.
    NoOffset,
    /// Before 1970 or after 9999.
    OutOfRange,
    /// Inside the range, and past what a `SystemTime` of this machine holds.
    Unheld,
}

impl Unreadable {
    /// The reason, as the end of a sentence that names the text.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Partial => "it needs both a date and a time of day",
            Self::NoOffset => "it has no offset, so it names a different moment in every time zone",
            Self::OutOfRange => "that is before 1970 or after 9999",
            Self::Unheld => "this machine cannot hold that time",
        }
    }
}

/// The moment a TOML date and time names. It needs a date, a time of day and an offset.
pub fn from_datetime(datetime: &Datetime) -> Result<SystemTime, Unreadable> {
    let (Some(date), Some(time)) = (datetime.date, datetime.time) else {
        return Err(Unreadable::Partial);
    };
    let offset = match datetime.offset {
        None => return Err(Unreadable::NoOffset),
        Some(Offset::Z) => 0,
        Some(Offset::Custom { minutes }) => i64::from(minutes),
    };
    let days = days_from_civil(
        i64::from(date.year),
        i64::from(date.month),
        i64::from(date.day),
    );
    // A second of 60 is a leap second, and it reads as the first second of the next minute. TOML
    // 1.1 lets a time of day leave out its seconds, which then read as zero.
    let seconds = days * 86_400
        + i64::from(time.hour) * 3_600
        + i64::from(time.minute) * 60
        + i64::from(time.second.unwrap_or(0))
        - offset * 60;
    if !MOMENTS.contains(&seconds.div_euclid(86_400)) {
        return Err(Unreadable::OutOfRange);
    }
    // The range test above keeps `seconds` at or above zero. The conversion says so again, so a
    // change to `MOMENTS` cannot turn a time before 1970 into one after it.
    let whole = Duration::from_secs(u64::try_from(seconds).map_err(|_| Unreadable::OutOfRange)?);
    UNIX_EPOCH
        .checked_add(whole + Duration::from_nanos(u64::from(time.nanosecond.unwrap_or(0))))
        .ok_or(Unreadable::Unheld)
}

/// A moment as a TOML date and time, in UTC with `Z`.
///
/// The offset that somebody wrote is not kept, because the moment is the fact. So
/// `2026-10-01T20:00:00+02:00` writes back as `2026-10-01T18:00:00Z`, which names the same moment.
/// A moment before 1970 writes as 1970, and one past 9999 as the end of 9999, so a clock that is
/// wrong writes a file that reads again.
pub fn to_datetime(at: SystemTime) -> Datetime {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let last = MOMENTS.end * 86_400 - 1;
    let seconds = i64::try_from(since.as_secs()).unwrap_or(i64::MAX).min(last);
    // A whole second writes no fraction, as `18:00:00Z`, where a fraction of zero would write
    // `18:00:00.0Z`.
    let nanosecond = match seconds == last || since.subsec_nanos() == 0 {
        true => None,
        false => Some(since.subsec_nanos()),
    };
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let left = seconds.rem_euclid(86_400);
    Datetime {
        date: Some(Date {
            year: u16::try_from(year).unwrap_or(u16::MAX),
            month: u8::try_from(month).unwrap_or(1),
            day: u8::try_from(day).unwrap_or(1),
        }),
        time: Some(Time {
            hour: u8::try_from(left / 3_600).unwrap_or(0),
            minute: u8::try_from(left / 60 % 60).unwrap_or(0),
            second: Some(u8::try_from(left % 60).unwrap_or(0)),
            nanosecond,
        }),
        offset: Some(Offset::Z),
    }
}

/// The days since 1970 of a civil date, by the method of Howard Hinnant's `days_from_civil`.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The civil date of a count of days since 1970, by Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_shifted + 2) / 5 + 1;
    let month = if month_shifted < 10 {
        month_shifted + 3
    } else {
        month_shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The two date functions are inverses on every day the file can name, at its ends and at the
    /// turns of the calendar between them.
    #[test]
    fn the_civil_calendar_turns_both_ways() {
        let days = [0, 59, 60, 365, 11_016, 11_017, 20_512, MOMENTS.end - 1];
        for day in days {
            let (year, month, day_of_month) = civil_from_days(day);
            assert_eq!(days_from_civil(year, month, day_of_month), day);
        }
        assert_eq!(
            civil_from_days(11_016),
            (2000, 2, 29),
            "2000 is a leap year"
        );
        assert_eq!(civil_from_days(MOMENTS.end - 1), (9999, 12, 31));
        assert_eq!(days_from_civil(10_000, 1, 1), MOMENTS.end);
    }

    /// A moment outside the range writes as its nearer end, and that end reads again.
    #[test]
    fn a_moment_outside_the_range_writes_as_its_end() {
        let early = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(to_datetime(early).to_string(), "1970-01-01T00:00:00Z");
        let late = UNIX_EPOCH + Duration::from_secs(400_000_000_000);
        let end = to_datetime(late);
        assert_eq!(end.to_string(), "9999-12-31T23:59:59Z");
        assert!(from_datetime(&end).is_ok());
    }

    /// Each refusal has its reason.
    #[test]
    fn a_partial_or_local_time_is_refused() {
        let read = |text: &str| from_datetime(&text.parse().unwrap());
        assert_eq!(read("2026-10-01"), Err(Unreadable::Partial));
        assert_eq!(read("18:00:00"), Err(Unreadable::Partial));
        assert_eq!(read("2026-10-01T18:00:00"), Err(Unreadable::NoOffset));
        assert_eq!(read("1969-12-31T23:59:59Z"), Err(Unreadable::OutOfRange));
        assert_eq!(
            read("2026-10-01T20:00:00+02:00"),
            read("2026-10-01T18:00:00Z")
        );
    }

    /// A time of day without its seconds, as TOML 1.1 allows, reads as second zero. A fraction of a
    /// second writes and reads again, and a whole second writes no fraction.
    #[test]
    fn the_seconds_and_their_fraction_read_and_write() {
        let read = |text: &str| from_datetime(&text.parse().unwrap()).unwrap();
        assert_eq!(read("2026-10-01T18:00Z"), read("2026-10-01T18:00:00Z"));
        let at = read("2026-10-01T18:00:00.25Z");
        assert_eq!(to_datetime(at).to_string(), "2026-10-01T18:00:00.25Z");
        assert_eq!(
            to_datetime(read("2026-10-01T18:00Z")).to_string(),
            "2026-10-01T18:00:00Z"
        );
    }
}
