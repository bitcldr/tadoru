//! The age of a serial that names a date, as the operator of the root zone writes it:
//! `YYYYMMDDnn`, the date in UTC and a count of the changes of that day. The serial of the root
//! moves every day, even where nothing else changes. So a copy of the root whose serial names a
//! date some days back does not refresh. This is a habit of that operator, not a rule of an RFC.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::retry::days_from_civil;

/// The seconds of a day.
const DAY: u64 = 86_400;

/// The most days that the date of the serial of a copy of the root can lie behind the date of the
/// wall clock before the server warns. The operator of the root moves the serial every day.
pub const SERIAL_AGE_WARNING: u32 = 2;

/// The days between the date that `serial` names and the date of `now`, both in UTC.
///
/// A serial names a date where it has 10 digits, its year is from 1970, and its month and day are
/// a real date of that year. Its last two digits can be anything. A date one day after `now` gives
/// 0, because a source in another state of the same day can move a moment before this clock does.
/// A date further ahead names no age, and neither does a serial that names no date, nor a `now`
/// before 1970.
#[must_use]
pub fn serial_age_days(serial: u32, now: SystemTime) -> Option<u32> {
    if serial < 1_000_000_000 {
        return None;
    }
    let year = i64::from(serial / 1_000_000);
    let month = i64::from(serial / 10_000 % 100);
    let day = i64::from(serial / 100 % 100);
    if year < 1970 {
        return None;
    }
    let named = days_from_civil(year, month, day)?;
    let today = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs() / DAY).ok()?;
    match today - named {
        -1 => Some(0),
        age => u32::try_from(age).ok(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
