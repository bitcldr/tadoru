use std::time::Duration;

use super::*;

/// Break: round the time that is left down, so a wait that runs says 0 hours.
#[test]
fn the_time_left_is_rounded_up_to_hours() {
    for (seconds, expected) in [
        (1, "1 hour"),
        (HOUR + 1, "2 hours"),
        (DAY, "1 day"),
        (DAY + 1, "1 day and 1 hour"),
        (7 * DAY - HOUR, "6 days and 23 hours"),
    ] {
        assert_eq!(words(Duration::from_secs(seconds)), expected);
    }
}
