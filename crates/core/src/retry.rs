//! When to ask again: the wait that an HTTP answer names in `Retry-After`, the date of HTTP and the
//! calendar under it, and the schedule of the update check (`11-console-parity/09-update-check.md`,
//! "When it runs", ADR-347).
//!
//! The readers came from `acme`, which calls them, so both clients read one rule. They read text
//! that a server elsewhere wrote, so each field is checked against its grammar and its range, and
//! the arithmetic is checked. A value that does not read is none, and never a panic. The clamp of
//! the update check is in [`Checked::next_wait`], outside the readers, so `acme` keeps the waits
//! that it reads.

use std::num::NonZeroU32;
use std::time::{Duration, SystemTime};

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
    let at = http_date(value)?;
    let now = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs();
    Some(Duration::from_secs(at.saturating_sub(now)))
}

/// An IMF-fixdate, such as `Sun, 06 Nov 1994 08:49:37 GMT`, in seconds since 1970 (RFC 9110
/// section 5.6.7), from 1970 to the end of 9999. The two obsolete forms are not read.
///
/// Each field is of its grammar: a day name and its comma, two digits of the day, the name of the
/// month, four digits of the year, and two digits each of the hour, the minute and the second. So
/// a field with a sign, or of another width, is refused. A field out of its range is refused too,
/// and so is a day past the end of its month. A second of 60, a leap second, reads as the first
/// second of the next minute. The day name is not held to the date.
#[must_use]
pub fn http_date(value: &str) -> Option<u64> {
    let parts: Vec<&str> = value.split(' ').collect();
    let [name, day, month, year, clock, "GMT"] = parts.as_slice() else {
        return None;
    };
    let name = name.strip_suffix(',')?;
    if !DAY_NAMES.contains(&name) {
        return None;
    }
    let month = MONTHS.iter().position(|known| known == month)?;
    let month = i64::try_from(month).ok()?.checked_add(1)?;
    let day = fixed(day, 2)?;
    let year = fixed(year, 4)?;
    let mut clock = clock.split(':');
    let (hour, minute, second) = (
        fixed(clock.next()?, 2)?,
        fixed(clock.next()?, 2)?,
        fixed(clock.next()?, 2)?,
    );
    if clock.next().is_some()
        || !(1970..=9999).contains(&year)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let of_day = hour
        .checked_mul(3600)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    let seconds = days_from_civil(year, month, day)?
        .checked_mul(86_400)?
        .checked_add(of_day)?;
    u64::try_from(seconds).ok()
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
    fn part_of(self, span: Duration) -> Duration {
        let nanos = span.as_nanos().saturating_mul(u128::from(self.0)) >> 64;
        u64::try_from(nanos).map_or(span, Duration::from_nanos)
    }
}

#[cfg(test)]
mod tests;
