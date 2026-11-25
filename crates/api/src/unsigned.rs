//! A time that a crate below `api` gives as a `u64`, as the typed time of a JSON field.
//!
//! The types of `core` hold an `i64`, as the store columns do. Every `u64` time that reaches a
//! field is a time of the wall clock, far below `i64::MAX`, so each one saturates there.
//! A time that a store gives as an `i64`, for a field that was a `u64`, is held at 0 from below,
//! so a time before 1970 reads as 0, as the field always wrote it.

use tadoru_core::{UnixMillis, UnixSeconds};

/// The time of `seconds` since 1970, saturated at `i64::MAX`.
pub(crate) fn unsigned_seconds(seconds: u64) -> UnixSeconds {
    UnixSeconds::new(i64::try_from(seconds).unwrap_or(i64::MAX))
}

/// The time of `seconds` since 1970 from a store, for a field that was a `u64`: a time before 1970
/// reads as 0, as the field always wrote it.
pub(crate) fn clamped_seconds(seconds: i64) -> UnixSeconds {
    UnixSeconds::new(seconds.max(0))
}

/// The time of `millis` since 1970, saturated at `i64::MAX`.
pub(crate) fn unsigned_millis(millis: u64) -> UnixMillis {
    UnixMillis::new(i64::try_from(millis).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_of_today_and_zero_keep_their_number() {
        assert_eq!(unsigned_seconds(0).value(), 0);
        assert_eq!(unsigned_seconds(1_789_134_000).value(), 1_789_134_000);
        assert_eq!(unsigned_millis(0).value(), 0);
        assert_eq!(
            unsigned_millis(1_789_134_000_123).value(),
            1_789_134_000_123
        );
    }

    #[test]
    fn a_time_of_a_store_before_1970_reads_as_zero() {
        assert_eq!(clamped_seconds(-1).value(), 0);
        assert_eq!(clamped_seconds(i64::MIN).value(), 0);
        assert_eq!(clamped_seconds(0).value(), 0);
        assert_eq!(clamped_seconds(1_789_134_000).value(), 1_789_134_000);
    }

    #[test]
    fn a_time_past_the_end_of_an_i64_saturates() {
        assert_eq!(unsigned_seconds(u64::MAX).value(), i64::MAX);
        assert_eq!(unsigned_seconds(1 << 63).value(), i64::MAX);
        assert_eq!(unsigned_millis(u64::MAX).value(), i64::MAX);
        assert_eq!(unsigned_seconds((1 << 63) - 1).value(), i64::MAX);
    }
}
