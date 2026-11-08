#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

/// 1994-11-06T08:49:37Z, the example of RFC 9110 section 5.6.7.
const EXAMPLE: u64 = 784_111_777;
/// 9999-12-31T23:59:59Z, the last moment of four digits of a year.
const LATEST: u64 = 253_402_300_799;

const HOUR: u64 = 3600;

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
        assert_eq!(http_date(text), Some(seconds), "{text}");
    }
}

/// The inputs of review UC-C-002. Each is the date `Mon, 01 Jan 2024 00:00:00 GMT`, which reads,
/// with one field changed. The old reader took the first and computed `hour * 3600` past `i64`.
#[test]
fn the_dates_of_review_uc_c_002_are_refused_with_no_panic() {
    assert_eq!(
        http_date("Mon, 01 Jan 2024 00:00:00 GMT"),
        Some(1_704_067_200)
    );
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
        assert_eq!(http_date(text), None, "{text}");
    }
}

#[test]
fn a_date_outside_the_form_or_its_range_is_refused() {
    for text in [
        "",
        "soon",
        // The two obsolete forms of RFC 9110 section 5.6.7.
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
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
        assert_eq!(http_date(text), None, "{text:?}");
    }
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
        "Sunday, 06-Nov-94 08:49:37 GMT",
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
        // A year far out whose count still fits, with an era past `i64` on the way (review
        // RT-C-001), and the last and the first count of an `i64`. Written by the ordinal of
        // the date, `365 * (y - 1) + (y - 1) / 4 - (y - 1) / 100 + (y - 1) / 400` and the days
        // of the months, less 719,163, the ordinal of 1970-01-01.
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

    fn write(&self, seconds: u64) -> String {
        join(&self.fields(seconds))
    }
}

fn join(fields: &[String; 7]) -> String {
    let [name, day, month, year, hour, minute, second] = fields;
    format!("{name} {day} {month} {year} {hour}:{minute}:{second} GMT")
}

#[test]
fn the_reference_writes_the_example_of_the_rfc() {
    let calendar = Calendar::new();
    assert_eq!(calendar.write(EXAMPLE), "Sun, 06 Nov 1994 08:49:37 GMT");
    assert_eq!(calendar.write(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(calendar.write(LATEST), "Fri, 31 Dec 9999 23:59:59 GMT");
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
}

const CASES: usize = 20_000;

type Reader = dyn Fn(&str) -> Option<u64>;

/// Text to read: arbitrary bytes, a soup of the parts of the form, or a written date with a byte
/// changed or a leap second.
fn draw_text(draws: &mut Draws, calendar: &Calendar) -> String {
    match draws.below(5) {
        0 => {
            let bytes: Vec<u8> = (0..draws.below(40)).map(|_| draws.next() as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        1 => (0..draws.below(14))
            .map(|_| {
                draws.pick(&[
                    "Sun,", "Mon,", " ", "0", "1", "2", "6", "9", "29", "31", "60", "Feb", "Nov",
                    "GMT", ":", "-", "+", ",", "1994", "2024", "\u{e9}",
                ])
            })
            .collect(),
        2 => {
            let written = calendar.write(draws.time());
            match written.strip_suffix(":59 GMT") {
                Some(minute) => format!("{minute}:60 GMT"),
                None => written,
            }
        }
        _ => {
            let mut text = calendar.write(draws.time());
            let at = draws.below(text.len());
            text.replace_range(
                at..=at,
                draws.pick(&["", "0", "1", "9", "+", "-", " ", ":", "a", "00", "\u{e9}"]),
            );
            text
        }
    }
}

/// Where `reader` reads `text` as `read`, the reference writes `read` back as `text`. A leap
/// second is the next minute, and the day name is of the set but not held to the date.
fn writes_back(calendar: &Calendar, text: &str, read: u64) -> bool {
    let (text, read) = match text.strip_suffix(":60 GMT") {
        Some(minute) => (format!("{minute}:59 GMT"), read.checked_sub(1)),
        None => (text.to_owned(), Some(read)),
    };
    let Some(read) = read.filter(|&read| read <= LATEST) else {
        return false;
    };
    let names = ["Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,"];
    text.get(..4).is_some_and(|name| names.contains(&name))
        && calendar.write(read).get(4..) == text.get(4..)
}

/// Reads drawn times and drawn text, and gives the first case where `reader` disagrees with the
/// reference. The counts are the drawn texts read and refused.
fn agrees_with_the_reference(reader: &Reader, calendar: &Calendar) -> Result<[usize; 2], String> {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let mut counts = [0; 2];
    for case in 0..CASES {
        let time = draws.time();
        let written = calendar.write(time);
        if reader(&written) != Some(time) {
            return Err(format!("case {case}: {written:?} does not read as {time}"));
        }
        let text = draw_text(&mut draws, calendar);
        match reader(&text) {
            Some(read) if writes_back(calendar, &text, read) => counts[0] += 1,
            Some(read) => return Err(format!("case {case}: {text:?} reads as {read}")),
            None => counts[1] += 1,
        }
    }
    Ok(counts)
}

#[test]
fn http_date_never_panics_and_agrees_with_the_reference() {
    let [read, refused] = agrees_with_the_reference(&http_date, &Calendar::new()).unwrap();
    assert!(
        read > 3_000 && refused > 6_000,
        "{read} texts read, {refused} refused"
    );
}

/// A valid date with one field changed: a value out of its range, a sign, `i64::MIN`, `i64::MAX`
/// or 21 digits. The counts are the cases of each field.
fn refuses_each_bad_field(reader: &Reader, calendar: &Calendar) -> Result<[usize; 7], String> {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut counts = [0; 7];
    let (min, max) = (i64::MIN.to_string(), i64::MAX.to_string());
    for case in 0..CASES {
        let time = draws.time();
        let fields = calendar.fields(time);
        if reader(&join(&fields)) != Some(time) {
            return Err(format!("case {case}: {} does not read", join(&fields)));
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
        let year: i64 = fields[3].parse().unwrap();
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|name| *name == fields[2])
        .unwrap() as i64
            + 1;
        let out_of_range: &[&str] = match field {
            0 => &["Sun", "sun,", "Xyz,", ",", "Sunday,"],
            1 => &["00", "32", "99"],
            2 => &["Foo", "jan", "JAN", "13", "01", "Sept"],
            3 => &["1969", "0000", "10000", "0999"],
            4 => &["24", "99"],
            5 => &["60", "99"],
            _ => &["61", "99"],
        };
        bad.extend(out_of_range.iter().map(|value| (*value).to_owned()));
        if field == 1 && month_length(year, month) < 31 {
            bad.push(format!("{}", month_length(year, month) + 1));
        }
        let mut changed = fields.clone();
        changed[field] = bad[draws.below(bad.len())].clone();
        if let Some(read) = reader(&join(&changed)) {
            return Err(format!("case {case}: {} reads as {read}", join(&changed)));
        }
        counts[field] += 1;
    }
    Ok(counts)
}

#[test]
fn http_date_refuses_a_valid_date_with_one_bad_field() {
    let counts = refuses_each_bad_field(&http_date, &Calendar::new()).unwrap();
    assert!(counts.iter().all(|&count| count > 2_000), "{counts:?}");
}

#[test]
fn each_property_finds_a_broken_reader() {
    let calendar = Calendar::new();
    // One second late.
    let late = |text: &str| http_date(text).map(|read| read + 1);
    assert!(agrees_with_the_reference(&late, &calendar).is_err());
    // Any day name.
    let any_name = |text: &str| http_date(&format!("Sun,{}", text.get(4..)?));
    assert!(agrees_with_the_reference(&any_name, &calendar).is_err());
    // A sign read as a digit.
    let signed = |text: &str| http_date(&text.replace(['+', '-'], "0"));
    assert!(refuses_each_bad_field(&signed, &calendar).is_err());
    // A day past the end of its month read as a day of the next month, as the old reader did.
    let past_the_end = |text: &str| {
        http_date(text).or_else(|| {
            let day: u64 = text.get(5..7)?.parse().ok()?;
            let first = format!("{}01{}", text.get(..5)?, text.get(7..)?);
            (1..=31)
                .contains(&day)
                .then(|| http_date(&first).map(|read| read + (day - 1) * 86_400))?
        })
    };
    assert!(refuses_each_bad_field(&past_the_end, &calendar).is_err());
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
