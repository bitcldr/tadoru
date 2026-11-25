#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// 1994-11-06T08:49:37Z, the example of RFC 9110 section 5.6.7.
const EXAMPLE: u64 = 784_111_777;
/// 9999-12-31T23:59:59Z, the last moment of four digits of a year.
const LATEST: u64 = 253_402_300_799;

/// The present of the tests: 2027-01-15T08:00:00Z.
const NOW: u64 = 1_800_000_000;

const HOUR: u64 = 3600;

/// [`http_date`] on plain numbers of seconds, so the readers of these tests and their reference
/// model keep the type `fn(&str, u64) -> Option<u64>`. Every `now` of the tests is after 1970.
fn read_date(text: &str, now: u64) -> Option<u64> {
    let now = UnixSeconds::new(i64::try_from(now).unwrap());
    http_date(text, now).map(|at| u64::try_from(at.value()).unwrap())
}

/// `http_date` at [`NOW`].
fn date(text: &str) -> Option<u64> {
    read_date(text, NOW)
}

fn hours(count: u64) -> Duration {
    Duration::from_secs(count * HOUR)
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn failed(in_a_row: u32, named: Option<Duration>) -> Checked {
    Checked::Failed {
        in_a_row: NonZeroU32::new(in_a_row).unwrap(),
        named,
    }
}

const NONE: Draw = Draw::from_bits(0);
const HALF: Draw = Draw::from_bits(1 << 63);
const ALL: Draw = Draw::from_bits(u64::MAX);
const NANO: Duration = Duration::from_nanos(1);

#[test]
fn a_date_of_http_reads_as_seconds_since_1970() {
    for (text, seconds) in [
        ("Sun, 06 Nov 1994 08:49:37 GMT", EXAMPLE),
        ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
        ("Thu, 29 Feb 2024 12:00:00 GMT", 1_709_208_000),
        ("Wed, 01 Mar 2000 00:00:00 GMT", 951_868_800),
        ("Fri, 31 Dec 9999 23:59:59 GMT", LATEST),
        // A leap second is the first second of the next minute.
        ("Sun, 06 Nov 1994 08:49:60 GMT", EXAMPLE + 23),
        // The day name is of the set, and not held to the date.
        ("Mon, 06 Nov 1994 08:49:37 GMT", EXAMPLE),
    ] {
        assert_eq!(date(text), Some(seconds), "{text}");
    }
}

/// The inputs that once overflowed. Each is the date `Mon, 01 Jan 2024 00:00:00 GMT`, which reads,
/// with one field changed. The old reader took the first and computed `hour * 3600` past `i64`.
#[test]
fn the_dates_that_once_overflowed_are_refused_with_no_panic() {
    assert_eq!(date("Mon, 01 Jan 2024 00:00:00 GMT"), Some(1_704_067_200));
    for text in [
        "Mon, 01 Jan 2024 -9223372036854775808:00:00 GMT",
        "Mon, 01 Jan 2024 00:-1:00 GMT",
        "Mon, 01 Jan 2024 00:00:-1 GMT",
        "Mon, 01 Jan 2024 -1:00:00 GMT",
        "Mon, +1 Jan 2024 00:00:00 GMT",
        "Mon, 01 Jan +2024 00:00:00 GMT",
        "Mon, 01 Jan 2024 +0:00:00 GMT",
        "Mon, 00 Jan 2024 00:00:00 GMT",
        "Fri, 30 Feb 2024 00:00:00 GMT",
    ] {
        assert_eq!(date(text), None, "{text}");
    }
}

#[test]
fn a_date_outside_the_form_or_its_range_is_refused() {
    for text in [
        "",
        "soon",
        // A field of another width, or a name of another case.
        "Sun, 6 Nov 1994 08:49:37 GMT",
        "Sun, 006 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 94 08:49:37 GMT",
        "Sun, 06 Nov 1994 8:49:37 GMT",
        "Sun, 06 nov 1994 08:49:37 GMT",
        "sun, 06 Nov 1994 08:49:37 GMT",
        "Sun 06 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 gmt",
        "Sun, 06 Nov 1994 08:49:37 UTC",
        "Sun,  06 Nov 1994 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT ",
        "Sun, 06 Nov 1994 08:49 GMT",
        "Sun, 06 Nov 1994 08:49:37:00 GMT",
        // Out of range.
        "Wed, 31 Dec 1969 23:59:59 GMT",
        "Sat, 01 Jan 10000 00:00:00 GMT",
        "Sun, 32 Jan 1994 08:49:37 GMT",
        "Sun, 31 Apr 1994 08:49:37 GMT",
        "Sun, 29 Feb 2023 08:49:37 GMT",
        "Sun, 29 Feb 1900 08:49:37 GMT",
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT",
        "Sun, 06 Nov 1994 08:49:61 GMT",
        // Digits that are not ASCII.
        "Sun, \u{0660}6 Nov 1994 08:49:37 GMT",
    ] {
        assert_eq!(date(text), None, "{text:?}");
    }
}

#[test]
fn a_date_of_the_rfc_850_form_outside_the_form_or_its_range_is_refused() {
    for text in [
        // A short name, no comma, a name of another case or width.
        "Sun, 06-Nov-94 08:49:37 GMT",
        "Sunday 06-Nov-94 08:49:37 GMT",
        "sunday, 06-Nov-94 08:49:37 GMT",
        "Sundays, 06-Nov-94 08:49:37 GMT",
        // A field of another width, or a name of another case.
        "Sunday, 6-Nov-94 08:49:37 GMT",
        "Sunday, 006-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-1994 08:49:37 GMT",
        "Sunday, 06-Nov-4 08:49:37 GMT",
        "Sunday, 06-Nov-094 08:49:37 GMT",
        "Sunday, 06-nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-94 8:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 gmt",
        "Sunday, 06-Nov-94 08:49:37 UTC",
        "Sunday, 06-Nov-94 08:49:37",
        "Sunday, 06-Nov-94 08:49 GMT",
        "Sunday, 06-Nov-94 08:49:37:00 GMT",
        // The wrong separators, a part more or less, spaces and signs.
        "Sunday, 06 Nov 94 08:49:37 GMT",
        "Sunday, 06-Nov 94 08:49:37 GMT",
        "Sunday, 06-Nov-94-01 08:49:37 GMT",
        "Sunday, 06-Nov 08:49:37 GMT",
        "Sunday, 06-Nov- 08:49:37 GMT",
        "Sunday,  06-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT ",
        "Sunday, +6-Nov-94 08:49:37 GMT",
        "Sunday, 06-Nov-+4 08:49:37 GMT",
        "Sunday, 06-Nov--4 08:49:37 GMT",
        "Sunday, 06-Nov-94 +8:49:37 GMT",
        "Sunday, 06-Nov-94 08:-9:37 GMT",
        // Out of range.
        "Sunday, 00-Nov-94 08:49:37 GMT",
        "Sunday, 32-Jan-94 08:49:37 GMT",
        "Sunday, 31-Apr-94 08:49:37 GMT",
        "Sunday, 29-Feb-94 08:49:37 GMT",
        "Sunday, 06-Nov-94 24:00:00 GMT",
        "Sunday, 06-Nov-94 08:60:00 GMT",
        "Sunday, 06-Nov-94 08:49:61 GMT",
        // Digits that are not ASCII.
        "Sunday, 06-Nov-9\u{0664} 08:49:37 GMT",
    ] {
        assert_eq!(date(text), None, "{text:?}");
    }
}

#[test]
fn a_date_of_the_asctime_form_outside_the_form_or_its_range_is_refused() {
    for text in [
        // A name with a comma, a long name, a name of another case.
        "Sun, Nov  6 08:49:37 1994",
        "Sunday Nov  6 08:49:37 1994",
        "sun Nov  6 08:49:37 1994",
        "Xyz Nov  6 08:49:37 1994",
        " Nov  6 08:49:37 1994",
        // The day: no space before one digit, two spaces before two, a zero after the space, a sign.
        "Sun Nov 6 08:49:37 1994",
        "Sun Nov   6 08:49:37 1994",
        "Sun Nov  06 08:49:37 1994",
        "Sun Nov  20 08:49:37 1994",
        "Sun Nov +6 08:49:37 1994",
        "Sun Nov  + 08:49:37 1994",
        "Sun Nov 006 08:49:37 1994",
        // A field of another width, or a name of another case.
        "Sun nov  6 08:49:37 1994",
        "Sun Nov  6 8:49:37 1994",
        "Sun Nov  6 08:49:37 94",
        "Sun Nov  6 08:49:37 01994",
        "Sun Nov  6 08:49 1994",
        "Sun Nov  6 08:49:37:00 1994",
        // The wrong parts: a zone, a space at an end, a part more or less.
        "Sun Nov  6 08:49:37 1994 GMT",
        "Sun Nov  6 08:49:37 GMT 1994",
        "Sun Nov  6 08:49:37 1994 ",
        "Sun Nov  6 08:49:37",
        "Sun Nov  6 1994",
        "Sun  Nov  6 08:49:37 1994",
        // Signs.
        "Sun Nov  6 08:49:37 +994",
        "Sun Nov  6 -8:49:37 1994",
        "Sun Nov  6 08:49:-7 1994",
        // Out of range.
        "Sun Nov  0 08:49:37 1994",
        "Sun Jan 32 08:49:37 1994",
        "Sun Apr 31 08:49:37 1994",
        "Sun Feb 29 08:49:37 1994",
        "Sun Nov  6 24:00:00 1994",
        "Sun Nov  6 08:60:00 1994",
        "Sun Nov  6 08:49:61 1994",
        "Sun Nov  6 08:49:37 1969",
        "Sun Jan  1 00:00:00 10000",
        // Digits that are not ASCII.
        "Sun Nov  \u{0666} 08:49:37 1994",
    ] {
        assert_eq!(date(text), None, "{text:?}");
    }
}

#[test]
fn the_obsolete_forms_read_as_the_example_of_the_rfc() {
    // The three forms of RFC 9110 section 5.6.7 name one moment.
    for text in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(date(text), Some(EXAMPLE), "{text}");
    }
    // A day of two digits has no space, and a zero before the digit is of the grammar too.
    assert_eq!(
        date("Sun Nov 20 08:49:37 1994"),
        Some(EXAMPLE + 14 * 86_400)
    );
    assert_eq!(date("Sun Nov 06 08:49:37 1994"), Some(EXAMPLE));
    // A leap second, and a day name that is not held to the date, as in the first form.
    assert_eq!(date("Monday, 06-Nov-94 08:49:60 GMT"), Some(EXAMPLE + 23));
    assert_eq!(date("Mon Nov  6 08:49:60 1994"), Some(EXAMPLE + 23));
}

/// 2026-11-10T12:00:00Z, the present of the next test.
const DAY_IN_2026: u64 = 1_794_312_000;

/// A date in the RFC 850 form, read at a present, with the year of the century chosen by the rule.
#[test]
fn a_two_digit_year_more_than_50_years_ahead_is_of_the_century_before() {
    let read = |text: &str, now: u64| read_date(text, now);
    for (text, now, seconds) in [
        // Exactly 50 years ahead is not more, and one second more is.
        ("Monday, 10-Nov-76 12:00:00 GMT", DAY_IN_2026, 3_372_235_200),
        ("Monday, 10-Nov-76 12:00:01 GMT", DAY_IN_2026, 216_475_201),
        // The day before is 2076, and the day after is 1976.
        ("Monday, 09-Nov-76 12:00:00 GMT", DAY_IN_2026, 3_372_148_800),
        ("Monday, 11-Nov-76 12:00:00 GMT", DAY_IN_2026, 216_561_600),
        // The present year, the end of the century before, and the start of this one.
        ("Monday, 10-Nov-26 12:00:00 GMT", DAY_IN_2026, DAY_IN_2026),
        ("Monday, 31-Dec-99 23:59:59 GMT", DAY_IN_2026, 946_684_799),
        ("Monday, 01-Jan-00 00:00:00 GMT", DAY_IN_2026, 946_684_800),
        ("Monday, 31-Dec-69 23:59:59 GMT", DAY_IN_2026, 3_155_759_999),
        // At the start of 2100 the same rule gives 2150 and 2050.
        (
            "Monday, 01-Jan-50 00:00:00 GMT",
            4_102_444_800,
            5_680_281_600,
        ),
        (
            "Monday, 02-Jan-50 00:00:00 GMT",
            4_102_444_800,
            2_524_694_400,
        ),
    ] {
        assert_eq!(read(text, now), Some(seconds), "{text}");
    }
    // The century of 2100 is not a leap year, so its 29 February is refused.
    assert_eq!(read("Monday, 29-Feb-00 00:00:00 GMT", 4_102_444_800), None);
    // In 1990 the year 40 is 2040 up to its first moment, and 1940 after it, which is before 1970.
    assert_eq!(
        read("Monday, 01-Jan-40 00:00:00 GMT", 631_152_000),
        Some(2_208_988_800)
    );
    assert_eq!(read("Monday, 02-Jan-40 00:00:00 GMT", 631_152_000), None);
    // A present in the year 3287 reads the year 02 as 3302.
    assert_eq!(
        read("Monday, 01-Jan-02 00:00:00 GMT", 41_560_926_283),
        Some(42_033_859_200)
    );
}

#[test]
fn retry_after_reads_seconds_and_a_date() {
    let now = at(EXAMPLE);
    assert_eq!(retry_after("120", now), Some(Duration::from_secs(120)));
    assert_eq!(retry_after(" 120 ", now), Some(Duration::from_secs(120)));
    assert_eq!(retry_after("0", now), Some(Duration::ZERO));
    // `u64::MAX`, one past it, and 21 digits: a number past the bound is the bound.
    for text in [
        "18446744073709551615",
        "18446744073709551616",
        "123456789012345678901",
    ] {
        assert_eq!(
            retry_after(text, now),
            Some(Duration::from_secs(u64::MAX)),
            "{text}"
        );
    }
    assert_eq!(
        retry_after("Sun, 06 Nov 1994 08:50:37 GMT", now),
        Some(Duration::from_secs(60))
    );
    // A date in the past is no wait.
    assert_eq!(
        retry_after("Sun, 06 Nov 1994 08:48:37 GMT", now),
        Some(Duration::ZERO)
    );
    // The two obsolete forms read as the IMF-fixdate does.
    for text in ["Sunday, 06-Nov-94 08:50:37 GMT", "Sun Nov  6 08:50:37 1994"] {
        assert_eq!(
            retry_after(text, now),
            Some(Duration::from_secs(60)),
            "{text}"
        );
    }
    // A date in the far future is the whole span, for the caller to clamp.
    assert_eq!(
        retry_after("Fri, 31 Dec 9999 23:59:59 GMT", now),
        Some(Duration::from_secs(LATEST - EXAMPLE))
    );
    // With a wall clock before 1970, a date reads as no wait that is known.
    assert_eq!(
        retry_after(
            "Sun, 06 Nov 1994 08:50:37 GMT",
            SystemTime::UNIX_EPOCH - Duration::from_secs(1)
        ),
        None
    );
}

/// A present before 1970 reads no date. The obsolete form with a two-digit year needs the present to
/// find its century, and the other forms read none either, as `retry_after` reads none.
#[test]
fn http_date_reads_nothing_at_a_present_before_1970() {
    let before = UnixSeconds::new(-1);
    assert_eq!(http_date("Sunday, 06-Nov-94 08:49:37 GMT", before), None);
    assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT", before), None);
    assert_eq!(http_date("Sun Nov  6 08:49:37 1994", before), None);
    // The same dates read at the epoch itself.
    let epoch = UnixSeconds::new(0);
    assert_eq!(
        http_date("Sunday, 06-Nov-94 08:49:37 GMT", epoch),
        Some(UnixSeconds::new(784_111_777))
    );
    assert_eq!(
        http_date("Sun Nov  6 08:49:37 1994", epoch),
        Some(UnixSeconds::new(784_111_777))
    );
}

#[test]
fn retry_after_refuses_what_does_not_read() {
    let now = at(EXAMPLE);
    for text in [
        "",
        "soon",
        "+120",
        "-1",
        "1.5",
        "0x10",
        "+18446744073709551616",
        "Sunday, 06-Nov-94 08:49:37",
        "Sun Nov  6 08:49:37 GMT",
        "Mon, 01 Jan 2024 -9223372036854775808:00:00 GMT",
    ] {
        assert_eq!(retry_after(text, now), None, "{text:?}");
    }
}

#[test]
fn days_from_civil_counts_from_1970() {
    for ((year, month, day), days) in [
        ((1970, 1, 1), 0),
        ((1969, 12, 31), -1),
        ((1994, 11, 6), 9075),
        ((2000, 3, 1), 11_017),
        ((2024, 2, 29), 19_782),
        ((1600, 1, 1), -135_140),
        ((9999, 12, 31), 2_932_896),
        // A year far out whose count still fits, with an era past `i64` on the way, and the last
        // and the first count of an `i64`. Written by the ordinal of the date, `365 * (y - 1) + (y
        // - 1) / 4 - (y - 1) / 100 + (y - 1) / 400` and the days of the months, less 719,163, the
        // ordinal of 1970-01-01.
        ((25_252_734_927_768_521, 1, 1), 9_223_372_036_854_774_504),
        ((25_252_734_927_768_524, 7, 27), i64::MAX),
        ((-25_252_734_927_764_585, 6, 7), i64::MIN),
    ] {
        assert_eq!(
            days_from_civil(year, month, day),
            Some(days),
            "{year}-{month}-{day}"
        );
    }
}

#[test]
fn days_from_civil_refuses_a_date_that_is_not_one_or_does_not_fit() {
    for (year, month, day) in [
        (2024, 0, 1),
        (2024, 13, 1),
        (2024, 1, 0),
        (2024, 1, 32),
        (2024, 4, 31),
        (2023, 2, 29),
        (1900, 2, 29),
        (2024, i64::MIN, 1),
        (2024, i64::MAX, 1),
        (2024, 1, i64::MIN),
        (2024, 1, i64::MAX),
        // The year before March of `i64::MIN` is past `i64`, and so is the count of the others.
        (i64::MIN, 1, 1),
        (i64::MIN, 3, 1),
        (i64::MAX, 12, 31),
        (i64::MAX / 365, 6, 1),
        (i64::MIN / 365, 6, 1),
        // The day after the last count of an `i64`, and the day before the first.
        (25_252_734_927_768_524, 7, 28),
        (-25_252_734_927_764_585, 6, 6),
    ] {
        assert_eq!(
            days_from_civil(year, month, day),
            None,
            "{year}-{month}-{day}"
        );
    }
    assert_eq!(days_from_civil(2000, 2, 29), Some(11_016));
}

/// Whether `year` is a leap year, written apart from the code under test.
fn leap(year: i64) -> bool {
    year.rem_euclid(400) == 0 || (year.rem_euclid(4) == 0 && year.rem_euclid(100) != 0)
}

fn month_length(year: i64, month: i64) -> i64 {
    [
        31,
        if leap(year) { 29 } else { 28 },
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
    ][month as usize - 1]
}

/// Every day from the year -1000 to the end of 9999, counted one by one.
#[test]
fn days_from_civil_agrees_with_a_count_of_every_day() {
    let (mut year, mut month, mut day) = (1970, 1, 1);
    let mut count = 0;
    while year <= 9999 {
        assert_eq!(
            days_from_civil(year, month, day),
            Some(count),
            "{year}-{month}-{day}"
        );
        count += 1;
        day += 1;
        if day > month_length(year, month) {
            (day, month) = (1, month + 1);
            if month > 12 {
                (month, year) = (1, year + 1);
            }
        }
    }
    let (mut year, mut month, mut day) = (1969, 12, 31);
    let mut count = -1;
    while year >= -1000 {
        assert_eq!(
            days_from_civil(year, month, day),
            Some(count),
            "{year}-{month}-{day}"
        );
        count -= 1;
        day -= 1;
        if day == 0 {
            month -= 1;
            if month == 0 {
                (month, year) = (12, year - 1);
            }
            day = month_length(year, month);
        }
    }
}

/// The reference: it writes a time as an IMF-fixdate, by a table of the first day of each year
/// and the lengths of the months, apart from the code under test.
struct Calendar {
    /// Days since 1970 of the first day of each year from 1970 to 10000.
    years: Vec<u64>,
}

impl Calendar {
    fn new() -> Self {
        let mut years = vec![0];
        for year in 1970..10_000 {
            let last = *years.last().unwrap();
            years.push(last + if leap(year) { 366 } else { 365 });
        }
        Self { years }
    }

    /// The fields of `seconds` as an IMF-fixdate writes them: the day name with its comma, the
    /// day, the month, the year, the hour, the minute and the second.
    fn fields(&self, seconds: u64) -> [String; 7] {
        let days = seconds / 86_400;
        let index = self.years.partition_point(|&start| start <= days) - 1;
        let year = 1970 + index as i64;
        let mut day = days - self.years[index];
        let mut month = 1;
        while day >= month_length(year, month) as u64 {
            day -= month_length(year, month) as u64;
            month += 1;
        }
        let of_day = seconds % 86_400;
        // 1970-01-01 was a Thursday.
        let name = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days % 7) as usize];
        let month_name = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ][month as usize - 1];
        [
            format!("{name},"),
            format!("{:02}", day + 1),
            month_name.to_owned(),
            format!("{year:04}"),
            format!("{:02}", of_day / 3600),
            format!("{:02}", of_day % 3600 / 60),
            format!("{:02}", of_day % 60),
        ]
    }

    /// A time as the year, the month from 1, the day from 1 and the second of the day. These
    /// compare as the time does.
    fn civil(&self, seconds: u64) -> (i64, i64, i64, u64) {
        let fields = self.fields(seconds);
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|name| *name == fields[2])
        .unwrap() as i64
            + 1;
        let of_day = fields[4].parse::<u64>().unwrap() * 3600
            + fields[5].parse::<u64>().unwrap() * 60
            + fields[6].parse::<u64>().unwrap();
        (
            fields[3].parse().unwrap(),
            month,
            fields[1].parse().unwrap(),
            of_day,
        )
    }

    /// The time of a date, or none where the day is past the end of its month.
    fn at(&self, (year, month, day, of_day): (i64, i64, i64, u64)) -> Option<u64> {
        if day > month_length(year, month) {
            return None;
        }
        let before: i64 = (1..month).map(|m| month_length(year, m)).sum();
        let days = self.years[(year - 1970) as usize] + (before + day - 1) as u64;
        Some(days * 86_400 + of_day)
    }

    /// The fields of `seconds` as `form` writes them, in the order of [`join_as`]. The RFC 850
    /// form has the long day name and the last two digits of the year. The asctime form has no
    /// comma after the day name, and a day of one digit with a space before it.
    fn fields_as(&self, form: Form, seconds: u64) -> [String; 7] {
        let mut fields = self.fields(seconds);
        match form {
            Form::Imf => {}
            Form::Rfc850 => {
                let short = fields[0].trim_end_matches(',');
                let (_, long) = LONG_NAMES.iter().find(|(name, _)| *name == short).unwrap();
                fields[0] = format!("{long},");
                fields[3] = fields[3][2..].to_owned();
            }
            Form::Asctime => {
                fields[0] = fields[0].trim_end_matches(',').to_owned();
                let day: u64 = fields[1].parse().unwrap();
                fields[1] = format!("{day:2}");
            }
        }
        fields
    }

    fn write(&self, seconds: u64) -> String {
        self.write_as(Form::Imf, seconds)
    }

    fn write_as(&self, form: Form, seconds: u64) -> String {
        join_as(form, &self.fields_as(form, seconds))
    }
}

const LONG_NAMES: [(&str, &str); 7] = [
    ("Mon", "Monday"),
    ("Tue", "Tuesday"),
    ("Wed", "Wednesday"),
    ("Thu", "Thursday"),
    ("Fri", "Friday"),
    ("Sat", "Saturday"),
    ("Sun", "Sunday"),
];

/// The three forms of RFC 9110 section 5.6.7.
#[derive(Clone, Copy, Debug)]
enum Form {
    Imf,
    Rfc850,
    Asctime,
}

const FORMS: [Form; 3] = [Form::Imf, Form::Rfc850, Form::Asctime];

impl Form {
    /// The day names that `self` writes, with the comma where it has one.
    fn names(self) -> Vec<String> {
        LONG_NAMES
            .iter()
            .map(|(short, long)| match self {
                Form::Imf => format!("{short},"),
                Form::Rfc850 => format!("{long},"),
                Form::Asctime => (*short).to_owned(),
            })
            .collect()
    }
}

fn join_as(form: Form, fields: &[String; 7]) -> String {
    let [name, day, month, year, hour, minute, second] = fields;
    match form {
        Form::Imf => format!("{name} {day} {month} {year} {hour}:{minute}:{second} GMT"),
        Form::Rfc850 => format!("{name} {day}-{month}-{year} {hour}:{minute}:{second} GMT"),
        Form::Asctime => format!("{name} {month} {day} {hour}:{minute}:{second} {year}"),
    }
}

#[test]
fn the_reference_writes_the_example_of_the_rfc() {
    let calendar = Calendar::new();
    assert_eq!(calendar.write(EXAMPLE), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(calendar.write(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(calendar.write(LATEST), "Fri, 31 Dec 9999 23:59:59 GMT");
    assert_eq!(
        calendar.write_as(Form::Rfc850, EXAMPLE),
        "Sunday, 06-Nov-94 08:49:37 GMT"
    );
    assert_eq!(
        calendar.write_as(Form::Asctime, EXAMPLE),
        "Sun Nov  6 08:49:37 1994"
    );
    assert_eq!(
        calendar.write_as(Form::Asctime, EXAMPLE + 14 * 86_400),
        "Sun Nov 20 08:49:37 1994"
    );
}

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        ((self.next() >> 11) % bound as u64) as usize
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }

    /// A time from 1970 to the end of 9999, often the first or the last second of a day.
    fn time(&mut self) -> u64 {
        let time = self.next() % (LATEST + 1);
        match self.below(3) {
            0 => time,
            1 => time - time % 86_400 + 86_399,
            _ => time - time % 86_400,
        }
    }

    /// A present from 2020 to 50 years before the end of 9999.
    fn now(&mut self) -> u64 {
        1_577_836_800 + self.next() % (LATEST - 50 * YEAR - 1_577_836_800)
    }

    /// A time that a two-digit year reads right at `now`: from 48 years before it to 49 after, or,
    /// one time in four, within a few seconds or a day of an edge of the window of 50 years.
    fn near(&mut self, now: u64, calendar: &Calendar) -> u64 {
        if self.below(4) == 0 {
            let (year, month, day, of_day) = calendar.civil(now);
            // The latest time is the same moment 50 years on. The earliest is a second after the
            // same moment 50 years before, because that moment itself reads 100 years on.
            let edge = if self.below(2) == 0 {
                let back = [0, 1, 2, 86_400][self.below(4)];
                calendar
                    .at((year + 50, month, day, of_day))
                    .map(|edge| edge - back)
            } else {
                let forward = [1, 2, 3, 86_400][self.below(4)];
                calendar
                    .at((year - 50, month, day, of_day))
                    .map(|edge| edge + forward)
            };
            if let Some(edge) = edge {
                return edge;
            }
        }
        let time = now - 48 * YEAR + self.next() % (97 * YEAR);
        match self.below(3) {
            0 => time,
            1 => time - time % 86_400 + 86_399,
            _ => time - time % 86_400,
        }
    }

    /// A time that `form` writes back, at `now`.
    fn time_of(&mut self, form: Form, now: u64, calendar: &Calendar) -> u64 {
        match form {
            Form::Rfc850 => self.near(now, calendar),
            _ => self.time(),
        }
    }
}

/// A Julian year of 365.25 days, in seconds.
const YEAR: u64 = 31_557_600;

const CASES: usize = 20_000;

type Reader = dyn Fn(&str, u64) -> Option<u64>;

/// Text to read: arbitrary bytes, a soup of the parts of the forms, or a written date, in any of the
/// three forms, with a leap second, a byte changed or cut, or the end cut off.
fn draw_text(draws: &mut Draws, calendar: &Calendar, now: u64) -> String {
    let form = FORMS[draws.below(3)];
    let time = draws.time_of(form, now, calendar);
    match draws.below(6) {
        0 => {
            let bytes: Vec<u8> = (0..draws.below(40)).map(|_| draws.next() as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        1 => (0..draws.below(14))
            .map(|_| {
                draws.pick(&[
                    "Sun,", "Mon,", "Sunday,", "Sun", " ", "0", "1", "2", "6", "9", "29", "31",
                    "60", "Feb", "Nov", "GMT", ":", "-", "+", ",", "94", "1994", "2024", "\u{e9}",
                ])
            })
            .collect(),
        2 => {
            // The last second of a minute is the leap second 60 of its minute.
            let written = calendar.write_as(form, time - time % 60 + 59);
            match written.rfind(":59") {
                Some(at) => format!("{}:60{}", &written[..at], &written[at + 3..]),
                None => written,
            }
        }
        3 => {
            let mut text = calendar.write_as(form, time);
            let at = draws.below(text.len());
            text.replace_range(
                at..=at,
                draws.pick(&["", "0", "1", "9", "+", "-", " ", ":", "a", "00", "\u{e9}"]),
            );
            text
        }
        4 => {
            let mut text = calendar.write_as(form, time);
            text.truncate(draws.below(text.len()));
            text
        }
        _ => calendar.write_as(form, time),
    }
}

/// Where `reader` reads `text` as `read`, the reference writes `read` back as `text`, in one of the
/// forms. A leap second is the next minute, and the day name is of the set of its form but not held
/// to the date.
fn writes_back(calendar: &Calendar, text: &str, read: u64, now: u64) -> bool {
    let whole = read;
    let (text, read) = match text.find(":60") {
        Some(at) => (
            format!("{}:59{}", &text[..at], &text[at + 3..]),
            read.checked_sub(1),
        ),
        None => (text.to_owned(), Some(read)),
    };
    let Some(read) = read.filter(|&read| read <= LATEST) else {
        return false;
    };
    let Some((name, rest)) = text.split_once(' ') else {
        return false;
    };
    FORMS.iter().any(|&form| {
        let written = calendar.write_as(form, read);
        // The asctime form may write the day with a zero in place of the space.
        let rest = match form {
            Form::Asctime if rest.get(3..5) == Some(" 0") => {
                format!("{}  {}", &rest[..3], &rest[5..])
            }
            _ => rest.to_owned(),
        };
        // An RFC 850 date is the latest one up to 50 years after `now`: not after that moment, and
        // not before the moment 50 years before it, by the calendar.
        let in_window = || {
            let (year, month, day, of_day) = calendar.civil(whole);
            let (now_year, now_month, now_day, now_of_day) = calendar.civil(now);
            let limit = (now_year + 50, now_month, now_day, now_of_day);
            (year, month, day, of_day) <= limit && (year + 100, month, day, of_day) > limit
        };
        form.names().iter().any(|known| known == name)
            && (!matches!(form, Form::Rfc850) || in_window())
            && written.split_once(' ').map(|(_, rest)| rest) == Some(rest.as_str())
    })
}

/// Reads drawn times and drawn text, and gives the first case where `reader` disagrees with the
/// reference. Each time is written in each form and must read back. The counts are the drawn texts
/// read and refused.
fn agrees_with_the_reference(reader: &Reader, calendar: &Calendar) -> Result<[usize; 2], String> {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let mut counts = [0; 2];
    for case in 0..CASES {
        let now = draws.now();
        for form in FORMS {
            let time = draws.time_of(form, now, calendar);
            let written = calendar.write_as(form, time);
            if reader(&written, now) != Some(time) {
                return Err(format!(
                    "case {case}: {written:?} at {now} does not read as {time}"
                ));
            }
        }
        let text = draw_text(&mut draws, calendar, now);
        match reader(&text, now) {
            Some(read) if writes_back(calendar, &text, read, now) => counts[0] += 1,
            Some(read) => return Err(format!("case {case}: {text:?} reads as {read}")),
            None => counts[1] += 1,
        }
    }
    Ok(counts)
}

#[test]
fn http_date_never_panics_and_agrees_with_the_reference() {
    let [read, refused] = agrees_with_the_reference(&read_date, &Calendar::new()).unwrap();
    assert!(
        read > 3_000 && refused > 6_000,
        "{read} texts read, {refused} refused"
    );
}

/// A valid date of `form` with one field changed: a value out of its range, a sign, `i64::MIN`,
/// `i64::MAX` or 21 digits. The counts are the cases of each field.
fn refuses_each_bad_field(
    reader: &Reader,
    calendar: &Calendar,
    form: Form,
) -> Result<[usize; 7], String> {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut counts = [0; 7];
    let (min, max) = (i64::MIN.to_string(), i64::MAX.to_string());
    for case in 0..CASES {
        let now = draws.now();
        let time = draws.time_of(form, now, calendar);
        let fields = calendar.fields_as(form, time);
        if reader(&join_as(form, &fields), now) != Some(time) {
            return Err(format!(
                "case {case}: {} does not read",
                join_as(form, &fields)
            ));
        }
        let field = draws.below(7);
        let value = &fields[field];
        let mut bad = vec![
            format!("+{value}"),
            format!("-{value}"),
            format!("+{}", &value[1..]),
            format!("-{}", &value[1..]),
            min.clone(),
            max.clone(),
            "123456789012345678901".to_owned(),
        ];
        let long_year = calendar.fields(time);
        let year: i64 = long_year[3].parse().unwrap();
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|name| *name == fields[2])
        .unwrap() as i64
            + 1;
        let out_of_range: &[&str] = match (form, field) {
            (Form::Imf, 0) => &["Sun", "sun,", "Xyz,", ",", "Sunday,"],
            (Form::Rfc850, 0) => &["Sunday", "sunday,", "Sun,", "Xyz,", ",", "Sundays,"],
            (Form::Asctime, 0) => &["Sun,", "sun", "Xyz", "Sunday", "Su"],
            (_, 1) => &["00", "32", "99"],
            (_, 2) => &["Foo", "jan", "JAN", "13", "01", "Sept"],
            (Form::Rfc850, 3) => &["1994", "4", "100", "", "9a"],
            (_, 3) => &["1969", "0000", "10000", "0999", "94"],
            (_, 4) => &["24", "99"],
            (_, 5) => &["60", "99"],
            _ => &["61", "99"],
        };
        bad.extend(out_of_range.iter().map(|value| (*value).to_owned()));
        if field == 1 && month_length(year, month) < 31 {
            bad.push(format!("{}", month_length(year, month) + 1));
        }
        let mut changed = fields.clone();
        changed[field] = bad[draws.below(bad.len())].clone();
        if let Some(read) = reader(&join_as(form, &changed), now) {
            return Err(format!(
                "case {case}: {} reads as {read}",
                join_as(form, &changed)
            ));
        }
        counts[field] += 1;
    }
    Ok(counts)
}

#[test]
fn http_date_refuses_a_valid_date_with_one_bad_field() {
    for form in FORMS {
        let counts = refuses_each_bad_field(&read_date, &Calendar::new(), form).unwrap();
        assert!(
            counts.iter().all(|&count| count > 2_000),
            "{form:?} {counts:?}"
        );
    }
}

fn refuses_in_every_form(reader: &Reader, calendar: &Calendar) -> Result<(), String> {
    for form in FORMS {
        refuses_each_bad_field(reader, calendar, form)?;
    }
    Ok(())
}

#[test]
fn each_property_finds_a_broken_reader() {
    let calendar = Calendar::new();
    // One second late.
    let late = |text: &str, now: u64| read_date(text, now).map(|read| read + 1);
    assert!(agrees_with_the_reference(&late, &calendar).is_err());
    // Any day name of the form.
    let any_name = |text: &str, now: u64| {
        let (name, rest) = text.split_once(' ')?;
        let name = match name {
            known if known.ends_with(',') && known.len() == 4 => "Sun,",
            known if known.ends_with(',') => "Sunday,",
            known if known.len() == 3 => "Sun",
            other => other,
        };
        read_date(&format!("{name} {rest}"), now)
    };
    assert!(agrees_with_the_reference(&any_name, &calendar).is_err());
    // A two-digit year read at the wrong present, so of the wrong century.
    let stale = |text: &str, _now: u64| read_date(text, 1_800_000_000);
    assert!(agrees_with_the_reference(&stale, &calendar).is_err());
    // A present stuck in 2001, so a two-digit year is of the wrong century.
    let stuck = |text: &str, now: u64| read_date(text, now.min(1_000_000_000));
    assert!(agrees_with_the_reference(&stuck, &calendar).is_err());
    // A sign read as a digit.
    let signed = |text: &str, now: u64| read_date(&text.replace(['+', '-'], "0"), now);
    assert!(refuses_in_every_form(&signed, &calendar).is_err());
    // A day past the end of its month read as a day of the next month, as the old reader did.
    let past_the_end = |text: &str, now: u64| {
        read_date(text, now).or_else(|| {
            let day: u64 = text.get(5..7)?.parse().ok()?;
            let first = format!("{}01{}", text.get(..5)?, text.get(7..)?);
            (1..=31)
                .contains(&day)
                .then(|| read_date(&first, now).map(|read| read + (day - 1) * 86_400))?
        })
    };
    assert!(refuses_each_bad_field(&past_the_end, &calendar, Form::Imf).is_err());
}

#[test]
fn the_first_check_runs_one_to_ten_minutes_after_the_start() {
    assert_eq!(Checked::Never.next_wait(NONE), Duration::from_secs(60));
    assert_eq!(Checked::Never.next_wait(HALF), Duration::from_secs(330));
    assert_eq!(
        Checked::Never.next_wait(ALL),
        Duration::from_secs(600) - NANO
    );
}

#[test]
fn a_good_check_waits_a_day_and_up_to_an_hour() {
    assert_eq!(Checked::Good.next_wait(NONE), hours(24));
    assert_eq!(
        Checked::Good.next_wait(HALF),
        hours(24) + Duration::from_secs(1800)
    );
    assert_eq!(Checked::Good.next_wait(ALL), hours(25) - NANO);
}

#[test]
fn the_backoff_doubles_from_an_hour_to_a_day() {
    for (in_a_row, wait) in [
        (1, 1),
        (2, 2),
        (3, 4),
        (4, 8),
        (5, 16),
        (6, 24),
        (7, 24),
        (32, 24),
        (33, 24),
        (u32::MAX, 24),
    ] {
        assert_eq!(
            failed(in_a_row, None).next_wait(NONE),
            hours(wait),
            "{in_a_row}"
        );
    }
}

#[test]
fn the_random_part_of_the_backoff_is_up_to_a_quarter_of_it() {
    assert_eq!(
        failed(1, None).next_wait(HALF),
        Duration::from_secs(3600 + 450)
    );
    assert_eq!(failed(3, None).next_wait(ALL), hours(5) - NANO);
    assert_eq!(failed(9, None).next_wait(HALF), hours(27));
    assert_eq!(failed(9, None).next_wait(ALL), hours(30) - NANO);
}

#[test]
fn a_named_wait_counts_where_it_is_longer_than_the_backoff() {
    for (in_a_row, named, wait) in [
        (1, Duration::from_secs(3 * HOUR), hours(3)),
        (1, Duration::from_secs(1800), hours(1)),
        (1, Duration::ZERO, hours(1)),
        (3, Duration::from_secs(5 * HOUR), hours(5)),
        (3, Duration::from_secs(3 * HOUR), hours(4)),
        // A named wait past a day is a day.
        (1, Duration::from_secs(25 * HOUR), hours(24)),
        (1, Duration::from_secs(u64::MAX), hours(24)),
        (1, Duration::MAX, hours(24)),
    ] {
        assert_eq!(
            failed(in_a_row, Some(named)).next_wait(NONE),
            wait,
            "{in_a_row} {named:?}"
        );
    }
    // The random part is a quarter of the named wait where that is the longer.
    assert_eq!(failed(1, Some(hours(8))).next_wait(HALF), hours(9));
    assert_eq!(
        failed(1, Some(Duration::MAX)).next_wait(ALL),
        hours(30) - NANO
    );
}

/// `Retry-After` as the task reads it, through the schedule: the clamp is the schedule's.
#[test]
fn a_retry_after_of_any_size_waits_at_most_a_day() {
    let now = at(EXAMPLE);
    let wait = |value: &str| failed(1, retry_after(value, now)).next_wait(NONE);
    assert_eq!(wait("18446744073709551615"), hours(24));
    assert_eq!(wait("123456789012345678901"), hours(24));
    assert_eq!(wait("Fri, 31 Dec 9999 23:59:59 GMT"), hours(24));
    assert_eq!(wait("7200"), hours(2));
    assert_eq!(wait("Sun, 06 Nov 1994 11:49:37 GMT"), hours(3));
    // A value that does not read, and a date in the past, leave the back-off.
    assert_eq!(wait("soon"), hours(1));
    assert_eq!(
        wait("Mon, 01 Jan 2024 -9223372036854775808:00:00 GMT"),
        hours(1)
    );
    assert_eq!(wait("Sun, 06 Nov 1994 08:48:37 GMT"), hours(1));
}

/// The date of a count of days, over the whole range of an `i64`, with no overflow, and the inverse
/// of `days_from_civil` where the date has a count. Break: the arithmetic in `i64`, which overflows
/// at the ends of the range.
#[test]
fn the_date_of_each_day() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(-1), (1969, 12, 31));
    assert_eq!(civil_from_days(19_000), (2022, 1, 8));
    let leap = days_from_civil(2000, 2, 29).unwrap();
    assert_eq!(civil_from_days(leap), (2000, 2, 29));
    assert_eq!(civil_from_days(leap + 1), (2000, 3, 1));
    assert_eq!(days_from_civil(2100, 2, 29), None, "2100 is no leap year");
    let march = days_from_civil(2100, 3, 1).unwrap();
    assert_eq!(civil_from_days(march - 1), (2100, 2, 28));
    let last = days_from_civil(9999, 12, 31).unwrap();
    assert_eq!(civil_from_days(last), (9999, 12, 31));
    assert_eq!(civil_from_days(last + 1), (10_000, 1, 1));
    for days in [i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX] {
        let (year, month, day) = civil_from_days(days);
        assert!((1..=12).contains(&month), "{days}: {month}");
        assert!((1..=31).contains(&day), "{days}: {day}");
        assert_eq!((year > 0), (days > 0), "{days}: {year}");
    }
    for days in [-800_000, -1, 0, 1, 59, 60, 365, 11_016, 2_932_896] {
        let (year, month, day) = civil_from_days(days);
        assert_eq!(days_from_civil(year, month, day), Some(days), "{days}");
    }
}
