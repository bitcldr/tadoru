//! When to ask again: the wait that an HTTP answer names in `Retry-After`, the date of HTTP and the
//! calendar under it, and the schedule of the update check.
//!
//! The readers came from `acme`, which calls them, so both clients read one rule. They read text
//! that a server elsewhere wrote, so each field is checked against its grammar and its range, and
//! the arithmetic is checked. A value that does not read is none, and never a panic. The clamp of
//! the update check is in [`Checked::next_wait`], outside the readers, so `acme` keeps the waits
//! that it reads.

use std::num::NonZeroU32;
use std::time::{Duration, SystemTime};

use crate::UnixSeconds;

/// The wait that a `Retry-After` value asks for at `now`: a number of seconds, or an HTTP date
/// (RFC 9110 section 10.2.3). A date in the past is no wait. A value that does not read is none,
/// and so is a date where `now` is before 1970.
///
/// The seconds are ASCII digits alone, as `delay-seconds` is, so a sign is refused. A number past
/// [`u64::MAX`] reads as [`u64::MAX`] seconds, as a cache reads a delta past its bound (RFC 9111
/// section 1.2.2), so a server that names a longer wait never gets a shorter one.
#[must_use]
pub fn retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        // Digits alone fail to parse only past the bound.
        let seconds = value.parse::<u64>().unwrap_or(u64::MAX);
        return Some(Duration::from_secs(seconds));
    }
    now.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    let now = UnixSeconds::of(now);
    let at = http_date(value, now)?;
    let wait = at.value().saturating_sub(now.value());
    Some(Duration::from_secs(u64::try_from(wait).unwrap_or(0)))
}

/// A date of HTTP in seconds since 1970 (RFC 9110 section 5.6.7), from 1970 to the end of 9999.
/// `now` is the present, which the obsolete form with a two-digit year needs. A `now` before 1970
/// reads no date, in any form.
///
/// Three forms read. The preferred one is the IMF-fixdate, such as `Sun, 06 Nov 1994 08:49:37 GMT`.
/// The two obsolete ones, which a recipient must read too, are the RFC 850 form, such as
/// `Sunday, 06-Nov-94 08:49:37 GMT`, and the asctime form, such as `Sun Nov  6 08:49:37 1994`,
/// whose day of one digit has a space before it.
///
/// A two-digit year is the latest year that is not more than 50 years after `now`, as RFC 9110
/// says. Exactly 50 years ahead is not more.
///
/// Each field is of its grammar: a day name, the day, the name of the month, the year, and two
/// digits each of the hour, the minute and the second. So a field with a sign, or of another
/// width, is refused. A field out of its range is refused too, and so is a day past the end of its
/// month. A second of 60, a leap second, reads as the first second of the next minute. The day
/// name is of its form, and is not held to the date.
#[must_use]
pub fn http_date(value: &str, now: UnixSeconds) -> Option<UnixSeconds> {
    let now = u64::try_from(now.value()).ok()?;
    let parts: Vec<&str> = value.split(' ').collect();
    let (month, day, year, clock) = match parts.as_slice() {
        [name, day, month, year, clock, "GMT"] => {
            if !DAY_NAMES.contains(&name.strip_suffix(',')?) {
                return None;
            }
            (*month, fixed(day, 2)?, Year::Full(fixed(year, 4)?), *clock)
        }
        [name, date, clock, "GMT"] => {
            if !LONG_DAY_NAMES.contains(&name.strip_suffix(',')?) {
                return None;
            }
            let mut date = date.split('-');
            let (day, month, year) = (date.next()?, date.next()?, date.next()?);
            if date.next().is_some() {
                return None;
            }
            (month, fixed(day, 2)?, Year::Two(fixed(year, 2)?), *clock)
        }
        // The day of one digit has a space before it, so it splits as an empty part.
        [name, month, "", day, clock, year] if DAY_NAMES.contains(name) => {
            (*month, fixed(day, 1)?, Year::Full(fixed(year, 4)?), *clock)
        }
        [name, month, day, clock, year] if DAY_NAMES.contains(name) => {
            (*month, fixed(day, 2)?, Year::Full(fixed(year, 4)?), *clock)
        }
        _ => return None,
    };
    let month = MONTHS.iter().position(|known| *known == month)?;
    let month = i64::try_from(month).ok()?.checked_add(1)?;
    let mut clock = clock.split(':');
    let (hour, minute, second) = (
        fixed(clock.next()?, 2)?,
        fixed(clock.next()?, 2)?,
        fixed(clock.next()?, 2)?,
    );
    if clock.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let of_day = hour
        .checked_mul(3600)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let year = match year {
        Year::Full(year) => year,
        Year::Two(year) => century_of(year, (month, day, of_day), now)?,
    };
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let seconds = days_from_civil(year, month, day)?
        .checked_mul(86_400)?
        .checked_add(of_day)?;
    (seconds >= 0).then_some(UnixSeconds::new(seconds))
}

/// The year of a date, as its form writes it.
enum Year {
    Full(i64),
    /// The last two digits, which `century_of` completes.
    Two(i64),
}

/// The year that the last two digits `year` mean for a date at `(month, day, of_day)`: the latest
/// one that is not more than 50 years after `now` (RFC 9110 section 5.6.7).
fn century_of(year: i64, date: (i64, i64, i64), now: u64) -> Option<i64> {
    let now = i64::try_from(now).ok()?;
    let (now_year, now_month, now_day) = civil_from_days(now / 86_400);
    let limit_year = now_year.checked_add(50)?;
    let limit = (limit_year, now_month, now_day, now % 86_400);
    // The latest year up to the year of the limit with these two digits.
    let latest = limit_year.checked_sub((limit_year - year).rem_euclid(100))?;
    if (latest, date.0, date.1, date.2) > limit {
        latest.checked_sub(100)
    } else {
        Some(latest)
    }
}

/// The date of a count of days since 1970-01-01 in the proleptic Gregorian calendar, by the
/// algorithm of Howard Hinnant's `civil_from_days`, as the year, the month from 1 and the day from 1.
/// The inverse of [`days_from_civil`].
///
/// Every `i64` count has its date: the steps run in `i128`, which none of them can leave, and the
/// year of an `i64` count of days is far inside an `i64`.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = i128::from(days) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i128::from(month <= 2);
    // The year is at most a 365th of the count, and the month and the day are small, so each fits.
    (
        i64::try_from(year).unwrap_or(i64::MAX),
        i64::try_from(month).unwrap_or(1),
        i64::try_from(day).unwrap_or(1),
    )
}

/// Days since 1970-01-01 of a date of the proleptic Gregorian calendar, by the algorithm of Howard
/// Hinnant's `days_from_civil`.
///
/// A month outside 1 to 12, a day outside 1 to the end of its month, and a date whose count does
/// not fit an `i64` are none. Every other date of an `i64` year has its count.
#[must_use]
pub fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    // In `i128`, which no step can leave: the year is an `i64`, the era is at most a 400th of it,
    // and an era is 146,097 days. Only the count at the end can be past an `i64`.
    let (year, month, day) = (i128::from(year), i128::from(month), i128::from(day));
    // The year of the count starts on 1 March, so that a leap day is the last day of its year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = (month + 9) % 12;
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    i64::try_from(era * 146_097 + day_of_era - 719_468).ok()
}

const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const LONG_DAY_NAMES: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Exactly `width` ASCII digits, as a number.
fn fixed(text: &str, width: usize) -> Option<i64> {
    if text.len() != width || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The first check runs this long after the start of the task, plus a random part of up to
/// [`FIRST_SPREAD`].
const FIRST_AFTER: Duration = Duration::from_secs(60);
const FIRST_SPREAD: Duration = Duration::from_secs(9 * 60);
/// After a good check, the next runs a day later, plus a random part of up to an hour.
const GOOD_AFTER: Duration = Duration::from_secs(24 * 3600);
const GOOD_SPREAD: Duration = Duration::from_secs(3600);
/// The back-off after the first failure in a row. It doubles with each failure after it.
const BACKOFF_FIRST: Duration = Duration::from_secs(3600);
/// The longest back-off, and the clamp of a wait that GitHub names.
const WAIT_MAX: Duration = Duration::from_secs(24 * 3600);

/// What the update check last did, which the wait before its next check follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// The task has started, and no check has run yet.
    Never,
    /// The last check was good.
    Good,
    /// The last `in_a_row` checks failed. `named` is the wait that GitHub named with a failure of
    /// `limit`, from `Retry-After` or `x-ratelimit-reset`. The task gives none for any other
    /// failure.
    Failed {
        in_a_row: NonZeroU32,
        named: Option<Duration>,
    },
}

impl Checked {
    /// The wait before the next check, with `draw` for its random part.
    ///
    /// - [`Checked::Never`]: 1 minute, plus up to 9 minutes.
    /// - [`Checked::Good`]: 24 hours, plus up to 1 hour.
    /// - [`Checked::Failed`]: the back-off, 1 hour after the first failure in a row, then 2, 4, 8,
    ///   16, and 24 at most. Where GitHub named a longer wait, that wait, clamped to 24 hours. A
    ///   random part of up to a quarter of the wait comes on top.
    ///
    /// So the wait is never longer than 30 hours.
    #[must_use]
    pub fn next_wait(self, draw: Draw) -> Duration {
        match self {
            Self::Never => FIRST_AFTER.saturating_add(draw.part_of(FIRST_SPREAD)),
            Self::Good => GOOD_AFTER.saturating_add(draw.part_of(GOOD_SPREAD)),
            Self::Failed { in_a_row, named } => {
                let named = named.unwrap_or_default().min(WAIT_MAX);
                let wait = backoff(in_a_row).max(named);
                wait.saturating_add(draw.part_of(wait / 4))
            }
        }
    }
}

/// 1 hour after the first failure in a row, doubled after each failure, up to 24 hours.
fn backoff(in_a_row: NonZeroU32) -> Duration {
    // The sixth failure doubles past 24 hours, so a shift of 5 or more is the cap.
    match in_a_row.get() - 1 {
        shift @ 0..5 => BACKOFF_FIRST.saturating_mul(1 << shift),
        _ => WAIT_MAX,
    }
}

/// A random draw, which [`Checked::next_wait`] turns into its random part.
///
/// A draw of `bits` takes `bits / 2^64` of a span, so the part is always below the span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Draw(u64);

impl Draw {
    /// A draw from the generator of the operating system, through `rand`.
    #[must_use]
    pub fn random() -> Self {
        Self(rand::random())
    }

    /// The draw of these bits: 0 takes none of a span, and `u64::MAX` all but `2^-64` of it.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The part of `span` that this draw takes, below `span`, to the nanosecond.
    #[must_use]
    pub fn part_of(self, span: Duration) -> Duration {
        let nanos = span.as_nanos().saturating_mul(u128::from(self.0)) >> 64;
        u64::try_from(nanos).map_or(span, Duration::from_nanos)
    }
}

#[cfg(test)]
mod tests;
