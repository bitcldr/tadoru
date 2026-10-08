//! How the server moves the serial of a zone, by the arithmetic of RFC 1982
//! (`docs/09-authoritative-zones/08-zone-defaults.md`).
//!
//! Every change that the server makes to a zone gives it a serial ahead of the old one, so a
//! secondary that holds the old serial takes the new zone. The scheme only chooses how far ahead.

use std::time::{SystemTime, UNIX_EPOCH};

/// How the server moves the serial of a zone. Each scheme gives a serial ahead of the old one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SerialScheme {
    /// The old serial plus 1. The default scheme.
    #[default]
    Increment,
    /// The Unix time in seconds, where it is ahead of the old serial.
    UnixTime,
    /// `YYYYMMDD00` for the day in UTC, where it is ahead of the old serial.
    Date,
}

impl SerialScheme {
    /// The serial after `old`, at `now`. Always ahead of `old` by RFC 1982 arithmetic: the value of
    /// the clock where the scheme reads one and it is ahead of `old`, and `old` plus 1 otherwise. So
    /// the second change of a day under `Date` gives `YYYYMMDD01`, and a clock that runs behind
    /// the serial never moves it back.
    pub fn next(self, old: u32, now: SystemTime) -> u32 {
        let clock = match self {
            Self::Increment => None,
            Self::UnixTime => Some(unix_time(now)),
            Self::Date => Some(date(now)),
        };
        match clock {
            Some(clock) if is_ahead(clock, old) => clock,
            _ => old.wrapping_add(1),
        }
    }
}

/// Whether serial `new` is ahead of serial `old` by RFC 1982 section 3.2: the distance from `old` to
/// `new`, modulo 2^32, is between 1 and 2^31 - 1. A distance of exactly 2^31 is no order, so it is
/// not ahead either.
pub(crate) fn is_ahead(new: u32, old: u32) -> bool {
    new != old && new.wrapping_sub(old) < 1 << 31
}

/// The seconds since 1970 at `now`, or 0 before 1970.
fn seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The seconds since 1970 at `now`, modulo 2^32, the space of a serial. A time before 1970 is 0.
fn unix_time(now: SystemTime) -> u32 {
    // The low 32 bits: the time modulo 2^32, which RFC 1982 compares as any other serial.
    (seconds(now) & u64::from(u32::MAX)) as u32
}

/// `YYYYMMDD00` for the day of `now` in UTC, modulo 2^32. A year past 4294 does not fit, and its
/// value wraps like any serial. A time before 1970 is 1970-01-01.
fn date(now: SystemTime) -> u32 {
    let (year, month, day) = civil_from_days(unix_days(now));
    let value = (year * 10_000 + month * 100 + day) * 100;
    (value.rem_euclid(1 << 32)) as u32
}

/// The whole days since 1970 at `now`, or 0 before 1970. Review found it saturating at `u32::MAX`
/// days.
fn unix_days(now: SystemTime) -> i64 {
    // `u64::MAX / 86_400` is 213503982334601, which an `i64` holds, so the cast keeps every count.
    (seconds(now) / 86_400) as i64
}

/// The civil date of a count of days since 1970, by Howard Hinnant's `civil_from_days`. `config`
/// holds the same function for its moments, and `zone` cannot depend on `config`.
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
    use std::time::Duration;

    const SCHEMES: [SerialScheme; 3] = [
        SerialScheme::Increment,
        SerialScheme::UnixTime,
        SerialScheme::Date,
    ];

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// 2026-10-07 12:00:00 UTC.
    const NOON: u64 = 1_791_374_400;

    #[test]
    fn increment_adds_one_and_wraps() {
        assert_eq!(SerialScheme::Increment.next(5, at(NOON)), 6);
        assert_eq!(SerialScheme::Increment.next(u32::MAX, at(NOON)), 0);
        assert!(is_ahead(0, u32::MAX), "0 is ahead of 4294967295");
    }

    /// The first change of a day gives the day with 00, the second 01. The 101st passes the two digits
    /// of the counter: its serial reads as a later date, which can be no date at all, and it is still
    /// ahead.
    #[test]
    fn date_gives_the_day_and_counts_after_it() {
        let scheme = SerialScheme::Date;
        let first = scheme.next(2_026_100_600, at(NOON));
        assert_eq!(first, 2_026_100_700);
        assert_eq!(scheme.next(first, at(NOON)), 2_026_100_701);
        assert_eq!(scheme.next(2_026_100_799, at(NOON)), 2_026_100_800);
        // 2026-10-31 12:00:00 UTC, where the 101st change gives the 32nd of October.
        assert_eq!(scheme.next(2_026_103_199, at(1_793_448_000)), 2_026_103_200);
    }

    /// The day of `Date` turns at midnight UTC: the last second of a day, a month, a year and a leap day
    /// gives that day, and the next second gives the next. Review found the property test taking its
    /// expected day from the code, which passed a midnight one hour off.
    #[test]
    fn date_turns_at_midnight_utc() {
        let edges = [
            (1_791_417_599, 2_026_100_700),
            (1_791_417_600, 2_026_100_800),
            (1_793_491_199, 2_026_103_100),
            (1_793_491_200, 2_026_110_100),
            (1_798_761_599, 2_026_123_100),
            (1_798_761_600, 2_027_010_100),
            (1_835_395_199, 2_028_022_800),
            (1_835_395_200, 2_028_022_900),
            (1_835_481_599, 2_028_022_900),
            (1_835_481_600, 2_028_030_100),
        ];
        for (seconds, day) in edges {
            assert_eq!(SerialScheme::Date.next(1, at(seconds)), day, "{seconds}");
        }
    }

    /// `Date` at exactly half the space from the old serial is no order, so the serial adds 1, and one
    /// more gives the day.
    #[test]
    fn date_at_half_the_space_is_not_ahead() {
        assert_eq!(
            SerialScheme::Date.next(4_173_584_348, at(NOON)),
            4_173_584_349
        );
        assert_eq!(
            SerialScheme::Date.next(4_173_584_349, at(NOON)),
            2_026_100_700
        );
    }

    /// The values of the clock past the edges: the Unix time past 2^32 seconds wraps, a year past 4294
    /// wraps `YYYYMMDD00`, a year past 9999 counts on, and a day past 2^32 days is a day all the same.
    #[test]
    fn the_clock_wraps_like_a_serial() {
        assert_eq!(
            SerialScheme::UnixTime.next(2_147_483_649, at(4_294_967_296)),
            0
        );
        // 5000-01-01 12:00 UTC: 5000010100 modulo 2^32.
        assert_eq!(
            SerialScheme::Date.next(705_042_794, at(95_617_627_200)),
            705_042_804
        );
        // 12345-06-01 12:00 UTC: 12345060100 modulo 2^32.
        assert_eq!(
            SerialScheme::Date.next(3_755_125_500, at(327_416_472_000)),
            3_755_125_508
        );
        // 2^32 days after 1970, 11761191-01-21.
        assert_eq!(
            SerialScheme::Date.next(1_570_555_552, at(371_085_174_374_400)),
            1_570_555_652
        );
    }

    /// The clock where it is ahead of the old serial, and the old serial plus 1 where the serial
    /// runs ahead of the clock.
    #[test]
    fn unix_time_stays_ahead_of_a_serial_ahead_of_the_clock() {
        let scheme = SerialScheme::UnixTime;
        assert_eq!(scheme.next(1, at(NOON)), 1_791_374_400);
        assert_eq!(scheme.next(1_791_374_410, at(NOON)), 1_791_374_411);
    }

    /// A clock value that is a larger number and more than half the space ahead is behind by RFC
    /// 1982, so it is not used.
    #[test]
    fn a_clock_more_than_half_the_space_ahead_is_not_used() {
        assert_eq!(SerialScheme::UnixTime.next(u32::MAX, at(2_147_483_648)), 0);
        assert!(
            !is_ahead(2_147_483_648, 0),
            "exactly half the space is no order"
        );
        assert!(is_ahead(2_147_483_647, 0));
    }

    /// A day that the civil date reads right: the start of 1970, a leap day, and the day of the noon
    /// above.
    #[test]
    fn the_civil_date_reads_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(unix_days(at(NOON))), (2026, 10, 7));
        assert_eq!(date(at(0)), 1_970_010_100);
    }

    /// A time before 1970 reads as 1970-01-01 at 00:00, and moves the serial all the same.
    #[test]
    fn a_time_before_1970_still_moves_the_serial() {
        let before = UNIX_EPOCH - Duration::from_secs(86_400);
        assert_eq!(SerialScheme::Increment.next(7, before), 8);
        assert_eq!(SerialScheme::UnixTime.next(7, before), 8, "0 is behind 7");
        assert_eq!(
            SerialScheme::UnixTime.next(2_147_483_653, before),
            0,
            "0 is ahead"
        );
        assert_eq!(SerialScheme::Date.next(7, before), 1_970_010_100);
    }

    /// The civil date and its inverse agree on every seventh day from 1970 to past the year 10000, and
    /// on days far past it, so `Date` reads the right day.
    #[test]
    fn the_civil_date_and_its_inverse_agree() {
        let days_from_civil = |year: i64, month: i64, day: i64| {
            let year = if month <= 2 { year - 1 } else { year };
            let era = year.div_euclid(400);
            let of_era = year.rem_euclid(400);
            let shifted_month = if month > 2 { month - 3 } else { month + 9 };
            let of_year = (153 * shifted_month + 2) / 5 + day - 1;
            let day_of_era = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
            era * 146_097 + day_of_era - 719_468
        };
        let check = |days: i64| {
            let (year, month, day) = civil_from_days(days);
            assert!(
                (1..=12).contains(&month) && (1..=31).contains(&day),
                "{days}"
            );
            assert_eq!(
                days_from_civil(year, month, day),
                days,
                "{year}-{month}-{day}"
            );
        };
        (0..3_000_000).step_by(7).for_each(check);
        [4_294_967_296, 100_000_000_000, 213_503_982_334_601]
            .into_iter()
            .for_each(check);
    }

    /// `YYYYMMDD00` modulo 2^32 for a time in seconds, with the day counted here rather than by the
    /// code, and the civil date that [`the_civil_date_and_its_inverse_agree`] holds.
    fn date_of(seconds: u64) -> u32 {
        let days = i64::try_from(seconds / 86_400).expect("days of a u64 of seconds");
        let (year, month, day) = civil_from_days(days);
        ((year * 10_000 + month * 100 + day) * 100).rem_euclid(1 << 32) as u32
    }

    /// Whether `new` is ahead of `old` by RFC 1982 section 3.2, written apart from [`is_ahead`]: the
    /// distance modulo 2^32 is between 1 and 2^31 - 1.
    fn ahead(new: u32, old: u32) -> bool {
        let distance = (i64::from(new) - i64::from(old)).rem_euclid(1 << 32);
        0 < distance && distance < 1 << 31
    }

    /// For every scheme, every old serial and every time, `next` is ahead of the old serial, and it is
    /// the value of its scheme: the clock where the clock is ahead, and `old` plus 1 otherwise. Both
    /// are checked with a comparison written apart from the code. Review found the test asking the
    /// code's own `is_ahead`, which passed a `next` that always added 1.
    ///
    /// The old serials and the times are the edges of the space and a million pairs of a fixed
    /// generator, with times up to 2^50 seconds. A uniform time lands near an edge of the order a few
    /// times in a billion draws, so each pair also tries a time within 3 of the old serial and of the
    /// old serial plus 2^31, and an old serial within 3 of the day that `Date` reads and of that day
    /// plus 2^31.
    #[test]
    fn next_is_always_ahead() {
        let edges: [u32; 11] = [
            0,
            1,
            2_026_100_799,
            // The day of `Date` at noon plus 2^31, no order, and plus 2^31 + 1, behind the day.
            4_173_584_348,
            4_173_584_349,
            2_147_483_646,
            2_147_483_647,
            2_147_483_648,
            2_147_483_649,
            u32::MAX - 1,
            u32::MAX,
        ];
        let times: [u64; 12] = [
            0,
            NOON,
            2_147_483_647,
            2_147_483_648,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            // The last second of the year 4294 and the first of 4295, where `YYYYMMDD00` wraps.
            73_369_929_599,
            73_369_929_600,
            253_402_300_799,
            253_402_300_800,
            371_085_174_374_400,
            i64::MAX as u64,
        ];
        let check = |old: u32, seconds: u64| {
            let now = at(seconds);
            for scheme in SCHEMES {
                let next = scheme.next(old, now);
                assert!(ahead(next, old), "{scheme:?} at {seconds}: {old} to {next}");
                let clock = match scheme {
                    SerialScheme::Increment => None,
                    SerialScheme::UnixTime => Some((seconds % (1 << 32)) as u32),
                    SerialScheme::Date => Some(date_of(seconds)),
                };
                let want = clock
                    .filter(|clock| ahead(*clock, old))
                    .unwrap_or(old.wrapping_add(1));
                assert_eq!(next, want, "{scheme:?} at {seconds} from {old}");
            }
        };
        for old in edges {
            for seconds in times {
                check(old, seconds);
            }
            let before = UNIX_EPOCH - Duration::from_secs(1);
            for scheme in SCHEMES {
                let next = scheme.next(old, before);
                assert!(ahead(next, old), "{scheme:?} before 1970");
                assert_eq!(
                    next,
                    scheme.next(old, at(0)),
                    "{scheme:?} before 1970 reads as 1970"
                );
            }
        }
        // xorshift64, seeded, so a failure names the same pair on every run.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..1_000_000 {
            let old = (draw() >> 32) as u32;
            check(old, draw() % (1 << 50));
            let near = u64::from(old) + (draw() % 2) * (1 << 31) + draw() % 7;
            check(old, near.saturating_sub(3));
            // An old serial near the day that `Date` reads, and near half the space from it.
            let seconds = draw() % (1 << 50);
            let day = date_of(seconds);
            let half = (draw() % 2) as u32 * (1 << 31);
            let k = (draw() % 7) as u32;
            check(
                day.wrapping_add(half).wrapping_add(k).wrapping_sub(3),
                seconds,
            );
        }
    }
}
