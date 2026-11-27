//! The clock of an archive: the time that its manifest holds, and the name that it is given.

use tadoru_core::UnixSeconds;

/// A moment as the date and time in an archive's name.
///
/// `YYYYMMDD-HHMMSS` in UTC, worked out here rather than with a date library: a
/// name for a file is the only thing this server formats a date for, and a
/// dependency for it would be a dependency for one string.
///
/// The time is a [`UnixSeconds`], so a bare number is refused:
///
/// ```compile_fail,E0308
/// let _ = state::backup::stamp(0_i64);
/// ```
///
/// The same call with a time builds:
///
/// ```
/// let name = state::backup::stamp(tadoru_core::UnixSeconds::new(0));
/// assert_eq!(name, "19700101-000000");
/// ```
pub fn stamp(seconds: UnixSeconds) -> String {
    let seconds = seconds.value();
    // Days since the epoch, and the time inside the day.
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (rest / 3600, (rest % 3600) / 60, rest % 60);

    // The civil date from the day count, by Howard Hinnant's algorithm, which is
    // the one every date library uses.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// Seconds since the Unix epoch.
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Seconds since the Unix epoch, for a caller that has no clock of its own.
pub fn now() -> UnixSeconds {
    UnixSeconds::new(now_seconds())
}
