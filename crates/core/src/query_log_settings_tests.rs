//! The values of the settings of the query log: the text of the reason `Unfit`, the room of a
//! store in memory and the defaults.

use std::time::Duration;

use super::{Retention, Room, Unfit};

const DAY: u64 = 24 * 60 * 60;

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// The reason names the days, the room, the days that fit and the room that the days need. Break:
/// swap two of them in the format.
#[test]
fn unfit_says_the_days_that_fit_and_the_room_needed() {
    let unfit = Unfit::new(1826, room(64), 204, 571);
    assert_eq!(unfit.room(), room(64));
    assert_eq!(
        unfit.to_string(),
        "1826 days of hourly counts do not fit a store in memory of 64 MiB: its data takes three \
         quarters of the room, and the counts a quarter of that, at 60 KiB a day. 204 days fit, \
         and 1826 days need 571 MiB"
    );
}

/// `telemetry_memory_mib` takes 16 to 4096 MiB.
#[test]
fn room_takes_16_to_4096_mib() {
    assert_eq!(Room::new(0), None);
    assert_eq!(Room::new(15), None);
    assert_eq!(Room::new(16).map(Room::mib), Some(16));
    assert_eq!(Room::new(4096).map(Room::mib), Some(4096));
    assert_eq!(Room::new(4097), None);
    assert_eq!(room(16).bytes(), 16_777_216);
}

/// The defaults: `telemetry_memory_mib` of 256 MiB, which is at least the least room of a change on
/// the write path, and a `retention_mib` of 1024 MiB, 30 days of rows and 1826 days of counts.
/// Break: keep the room of 64 MiB, or the size of 512 MiB.
#[test]
fn the_defaults_are_256_mib_of_room_and_1024_mib_of_log() {
    assert_eq!(Room::default(), room(256));
    assert_eq!(Room::DEFAULT.mib(), 256);
    assert!(Room::DEFAULT.mib() >= Room::LEAST_IN_MEMORY);
    let retention = Retention::default();
    assert_eq!(retention.max_bytes, 1_073_741_824);
    assert_eq!(retention.max_age, Duration::from_secs(30 * DAY));
    assert_eq!(retention.stats_max_age, Duration::from_secs(1826 * DAY));
}
