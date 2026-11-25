//! Times of the wall clock as whole seconds or whole milliseconds since 1970, each in a type of its
//! own, so that the unit travels with the number.

use core::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A time of the wall clock, in whole seconds since 1970-01-01T00:00:00Z.
///
/// Seconds and milliseconds do not mix, and neither compares with a bare number:
///
/// ```compile_fail
/// use tadoru_core::{UnixMillis, UnixSeconds};
/// fn takes(_: UnixSeconds) {}
/// takes(UnixMillis::new(1_000));
/// ```
///
/// ```compile_fail
/// use tadoru_core::{UnixMillis, UnixSeconds};
/// fn takes(_: UnixMillis) {}
/// takes(UnixSeconds::new(1));
/// ```
///
/// ```compile_fail
/// use tadoru_core::{UnixMillis, UnixSeconds};
/// let _ = UnixSeconds::new(1) < UnixMillis::new(1_000);
/// ```
///
/// ```compile_fail
/// use tadoru_core::UnixSeconds;
/// let _ = UnixSeconds::new(1) == 1_i64;
/// ```
///
/// ```compile_fail
/// use tadoru_core::UnixMillis;
/// let _ = UnixMillis::new(1_000) == 1_000_i64;
/// ```
///
/// The same lines with the right types build:
///
/// ```
/// use tadoru_core::{UnixMillis, UnixSeconds};
/// fn takes(_: UnixSeconds) {}
/// fn takes_millis(_: UnixMillis) {}
/// takes(UnixSeconds::new(1));
/// takes_millis(UnixMillis::new(1_000));
/// assert!(UnixSeconds::new(1) < UnixSeconds::new(2));
/// assert!(UnixMillis::new(1_000) < UnixMillis::new(2_000));
/// assert!(UnixSeconds::new(1).value() == 1_i64);
/// ```
///
/// Serde writes and reads it as a plain number. `Display` and `Debug` both write the plain number.
/// A value can be negative, a time before 1970, through [`UnixSeconds::new`] or serde.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixSeconds(i64);

impl UnixSeconds {
    /// The time with this number of seconds since 1970.
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// The number of seconds since 1970, for a store, a log field or a JSON body.
    pub const fn value(self) -> i64 {
        self.0
    }

    /// The whole seconds of `time` since 1970. A time before 1970 gives 0, as the readers of the
    /// clock of the server do. A time past `i64::MAX` seconds gives `i64::MAX`. This reads no
    /// clock: the caller passes the time.
    pub fn of(time: SystemTime) -> Self {
        Self(time.duration_since(UNIX_EPOCH).map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        }))
    }
}

/// A time of the wall clock, in whole milliseconds since 1970-01-01T00:00:00Z.
///
/// It does not mix with [`UnixSeconds`]: the examples there show it. Serde writes and reads it as a
/// plain number. `Display` and `Debug` both write the plain number. A value can be negative, a time
/// before 1970, through [`UnixMillis::new`] or serde.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(i64);

impl UnixMillis {
    /// The time with this number of milliseconds since 1970.
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    /// The number of milliseconds since 1970, for a store, a log field or a JSON body.
    pub const fn value(self) -> i64 {
        self.0
    }

    /// The whole milliseconds of `time` since 1970. A time before 1970 gives 0, as the readers of
    /// the clock of the server do. A time past `i64::MAX` milliseconds gives `i64::MAX`. This reads
    /// no clock: the caller passes the time.
    pub fn of(time: SystemTime) -> Self {
        Self(time.duration_since(UNIX_EPOCH).map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        }))
    }
}

impl fmt::Display for UnixSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The plain number, as `Display`, so a `{:?}` of a value that holds a time reads as a number.
impl fmt::Debug for UnixSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for UnixMillis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// The plain number, as `Display`, so a `{:?}` of a value that holds a time reads as a number.
impl fmt::Debug for UnixMillis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn serde_writes_and_reads_a_plain_number() {
        assert_eq!(serde_json::to_string(&UnixSeconds::new(7)).unwrap(), "7");
        assert_eq!(serde_json::to_string(&UnixMillis::new(7)).unwrap(), "7");
        assert_eq!(
            serde_json::from_str::<UnixSeconds>("7").unwrap(),
            UnixSeconds::new(7)
        );
        assert_eq!(
            serde_json::from_str::<UnixMillis>("7").unwrap(),
            UnixMillis::new(7)
        );
    }

    #[test]
    fn serde_reads_a_negative_number_and_refuses_text() {
        assert_eq!(
            serde_json::from_str::<UnixSeconds>("-1").unwrap(),
            UnixSeconds::new(-1)
        );
        assert_eq!(
            serde_json::from_str::<UnixMillis>("-1").unwrap(),
            UnixMillis::new(-1)
        );
        assert!(serde_json::from_str::<UnixSeconds>("\"7\"").is_err());
        assert!(serde_json::from_str::<UnixMillis>("\"7\"").is_err());
    }

    #[test]
    fn display_and_debug_write_the_plain_number() {
        assert_eq!(format!("{}", UnixSeconds::new(1_700_000_000)), "1700000000");
        assert_eq!(format!("{:?}", UnixSeconds::new(-5)), "-5");
        assert_eq!(
            format!("{}", UnixMillis::new(1_700_000_000_123)),
            "1700000000123"
        );
        assert_eq!(format!("{:?}", Some(UnixMillis::new(9))), "Some(9)");
    }

    #[test]
    fn of_reads_the_epoch_and_a_second_after_it() {
        assert_eq!(UnixSeconds::of(UNIX_EPOCH).value(), 0);
        assert_eq!(UnixMillis::of(UNIX_EPOCH).value(), 0);
        let later = UNIX_EPOCH + Duration::from_millis(1_500);
        assert_eq!(UnixSeconds::of(later).value(), 1);
        assert_eq!(UnixMillis::of(later).value(), 1_500);
    }

    #[test]
    fn of_a_time_before_the_epoch_gives_zero() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(UnixSeconds::of(before).value(), 0);
        assert_eq!(UnixMillis::of(before).value(), 0);
        let just_before = UNIX_EPOCH - Duration::from_nanos(1);
        assert_eq!(UnixSeconds::of(just_before).value(), 0);
        assert_eq!(UnixMillis::of(just_before).value(), 0);
    }

    /// The latest time that the platform can hold, as whole seconds after the epoch: the largest
    /// count of seconds that `checked_add` takes.
    fn latest_seconds() -> u64 {
        let (mut fits, mut over) = (0_u64, u64::MAX);
        while over - fits > 1 {
            let middle = fits + (over - fits) / 2;
            if UNIX_EPOCH
                .checked_add(Duration::from_secs(middle))
                .is_some()
            {
                fits = middle;
            } else {
                over = middle;
            }
        }
        fits
    }

    #[test]
    fn of_the_latest_time_gives_its_seconds() {
        let seconds = latest_seconds();
        let latest = UNIX_EPOCH + Duration::from_secs(seconds);
        assert_eq!(
            UnixSeconds::of(latest).value(),
            i64::try_from(seconds).unwrap()
        );
    }

    #[test]
    fn of_a_time_past_the_milliseconds_of_an_i64_saturates() {
        let past = UNIX_EPOCH + Duration::from_secs(i64::MAX.unsigned_abs() / 1_000 + 1);
        assert_eq!(UnixMillis::of(past).value(), i64::MAX);
        let last = UNIX_EPOCH + Duration::from_millis(i64::MAX.unsigned_abs());
        assert_eq!(UnixMillis::of(last).value(), i64::MAX);
        let one_before = UNIX_EPOCH + Duration::from_millis(i64::MAX.unsigned_abs() - 1);
        assert_eq!(UnixMillis::of(one_before).value(), i64::MAX - 1);
    }

    #[test]
    fn the_order_is_the_order_of_the_numbers() {
        assert!(UnixSeconds::new(-1) < UnixSeconds::new(0));
        assert!(UnixMillis::new(999) < UnixMillis::new(1_000));
    }
}
