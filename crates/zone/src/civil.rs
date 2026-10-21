//! The civil date of a count of days since 1970 and back, by Howard Hinnant's algorithms, and the
//! one text of a moment that a zone file holds. The serial scheme of a date, the time of a refresh
//! of a stub and the `;refreshed=` mark of a record read it. `config` holds the same functions for
//! its moments, and `zone` cannot depend on `config`.

/// The civil date of a count of days since 1970-01-01, of the proleptic Gregorian calendar
/// (Hinnant's `civil_from_days`).
pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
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

/// The days since 1970-01-01 of a civil date, the inverse of [`civil_from_days`] (Hinnant's
/// `days_from_civil`).
pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let shifted_month = if month > 2 { month - 3 } else { month + 9 };
    let of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The seconds since 1970 of a moment written `YYYY-MM-DDTHH:MM:SSZ`, in UTC, from 1970 to 9999,
/// and of nothing else: no offset, no fraction, no lowercase letter and no day that the month
/// lacks. The `stub.zone` of a learned stub and the `;refreshed=` mark of a record write this form.
pub(crate) fn moment_of(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let shape = b"0000-00-00T00:00:00Z";
    let fits = bytes.iter().zip(shape).all(|(byte, form)| match form {
        b'0' => byte.is_ascii_digit(),
        other => byte == other,
    });
    if !fits {
        return None;
    }
    let number = |range: core::ops::Range<usize>| -> Option<i64> { text.get(range)?.parse().ok() };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=days_in(year, month)).contains(&day) {
        return None;
    }
    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
        return None;
    }
    let since = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    u64::try_from(since).ok()
}

/// `seconds` since 1970 as `YYYY-MM-DDTHH:MM:SSZ`, the text that [`moment_of`] reads.
pub(crate) fn moment_text(seconds: u64) -> String {
    let seconds = i64::try_from(seconds).unwrap_or(i64::MAX);
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let rest = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// How many days `month` of `year` has.
fn days_in(year: i64, month: i64) -> i64 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The days of each month of `year`, written out apart from [`days_in`], so the test does not
    /// check the code by itself.
    fn months(year: i64) -> [i64; 12] {
        let leap = year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
        [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ]
    }

    /// Every day 1 to 31 of every month of 1970 to 2100 and of 9990 to 9999 reads where the month
    /// has that day, one day after the day before it, and back as its one text. Day 31 of April,
    /// June, September and November, and day 29 of February outside a leap year, are no moment.
    #[test]
    fn a_moment_reads_where_its_date_exists_and_back_as_its_one_text() {
        for years in [1970..=2100, 9990..=9999] {
            let first = format!("{:04}-01-01T00:00:00Z", years.start());
            let mut expected = moment_of(&first).unwrap();
            for year in years {
                for (month, length) in (1..=12).zip(months(year)) {
                    for day in 1..=31 {
                        let text = format!("{year:04}-{month:02}-{day:02}T00:00:00Z");
                        let read = moment_of(&text);
                        if day > length {
                            assert_eq!(read, None, "{text} is no date");
                            continue;
                        }
                        assert_eq!(read, Some(expected), "{text}");
                        assert_eq!(moment_text(expected), text);
                        expected += 86_400;
                    }
                }
            }
        }
        assert_eq!(moment_of("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(moment_of("9999-12-31T23:59:59Z"), Some(253_402_300_799));
        assert_eq!(moment_text(253_402_300_799), "9999-12-31T23:59:59Z");
        assert_eq!(moment_of("2026-10-21T12:34:56Z"), Some(1_792_586_096));
    }
}
