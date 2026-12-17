//! The values of the settings of the query log and the bound of a store in memory. The figures are
//! worked by hand: a MiB of room gives 786,432 octets of data and a share of 196,608 octets for the
//! counts, at 61,440 octets a day.

use std::time::Duration;

use super::{Retention, Room, Storage};

const DAY: u64 = 24 * 60 * 60;

/// The default `retention_mib` of 512, with `days` of counts.
fn retention(days: u64) -> Retention {
    Retention {
        max_age: Duration::from_secs(30 * DAY),
        max_bytes: 512 * 1024 * 1024,
        stats_max_age: Duration::from_secs(days * DAY),
    }
}

fn room(mib: u32) -> Room {
    Room::new(mib).unwrap()
}

/// In memory the bound is the smaller of `retention_mib` and three quarters of the room. On the
/// disk it is `retention_mib`, whatever the room. Break: `max` for `min`, or the quarter left out.
#[test]
fn the_bound_in_memory_is_the_smaller_of_retention_mib_and_three_quarters_of_the_room() {
    for (mib, max_bytes) in [
        (64, 50_331_648),
        (682, 536_346_624),
        (683, 536_870_912),
        (4096, 536_870_912),
    ] {
        let at = retention(30).at(Storage::Memory, room(mib)).unwrap();
        assert_eq!(at.max_bytes, max_bytes, "at {mib} MiB");
        assert_eq!(at.max_age, Duration::from_secs(30 * DAY), "at {mib} MiB");
        assert_eq!(
            at.stats_max_age,
            Duration::from_secs(30 * DAY),
            "at {mib} MiB"
        );
    }
    // The control: on the disk nothing changes, and the counts of 1826 days are not judged here.
    assert_eq!(
        retention(1826).at(Storage::Disk, room(64)),
        Ok(retention(1826))
    );
    assert_eq!(
        retention(30).at(Storage::Disk, room(64)).unwrap().max_bytes,
        536_870_912
    );
}

/// At 64 MiB the share is 12,582,912 octets: 204 days (12,533,760) fit, and 205 (12,595,200) do
/// not. Break: skip the bound of the room.
#[test]
fn at_64_mib_204_days_fit_and_205_do_not() {
    let fits = retention(204).at(Storage::Memory, room(64)).unwrap();
    assert_eq!(fits.max_bytes, 50_331_648);
    let unfit = retention(205).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 205);
    assert_eq!(unfit.room(), room(64));
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 65);
}

/// At 80 MiB the data takes 60 MiB and the share 15 MiB, which 256 days fill to the octet: 256 days
/// fit, and 257 do not. Break: `<` for `<=` in `counts_fit`.
#[test]
fn counts_that_fill_the_share_exactly_fit() {
    let fits = retention(256).at(Storage::Memory, room(80)).unwrap();
    assert_eq!(fits.max_bytes, 62_914_560);
    let unfit = retention(257).at(Storage::Memory, room(80)).unwrap_err();
    assert_eq!(unfit.days_that_fit(), 256);
    assert_eq!(unfit.room_needed_mib(), 81);
}

/// The default of 1826 days needs 571 MiB: the share of 570 MiB is 112,066,560 octets, and the
/// counts take 112,189,440. Break: round the room needed down.
#[test]
fn the_default_1826_days_need_571_mib() {
    let unfit = retention(1826).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 571);
    assert!(retention(1826).at(Storage::Memory, room(571)).is_ok());
    let short = retention(1826).at(Storage::Memory, room(570)).unwrap_err();
    assert_eq!(short.days_that_fit(), 1824);
    assert_eq!(short.room_needed_mib(), 571);
}

/// A part of a day counts as a day, to the nanosecond, in the bytes of the counts and in the days
/// of the reason. Break: read `as_secs` alone, and the nanoseconds are dropped.
#[test]
fn one_nanosecond_past_a_day_counts_a_day_more() {
    let nanosecond = Duration::from_nanos(1);
    let with = |age: Duration| Retention {
        stats_max_age: age,
        ..retention(0)
    };
    assert_eq!(with(Duration::ZERO).counts_bytes(), 0);
    assert_eq!(
        with(Duration::from_secs(DAY) - nanosecond).counts_bytes(),
        61_440
    );
    assert_eq!(with(Duration::from_secs(DAY)).counts_bytes(), 61_440);
    assert_eq!(
        with(Duration::from_secs(DAY) + nanosecond).counts_bytes(),
        122_880
    );
    assert_eq!(with(Duration::from_secs(DAY + 1)).stats_days(), 2);

    let past = |days: u64| with(Duration::from_secs(days * DAY) + nanosecond);
    assert!(retention(204).at(Storage::Memory, room(64)).is_ok());
    let unfit = past(204).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 205);
    assert!(retention(256).at(Storage::Memory, room(80)).is_ok());
    assert_eq!(
        past(256).at(Storage::Memory, room(80)).unwrap_err().days(),
        257
    );
}

/// The room needed of the longest age is not cut short by a product that saturates: the days round
/// up to 213,503,982,334,602, and 5/16 of them, rounded up, is 66,719,994,479,564 MiB. Break: work
/// in `u64` with a saturating product.
#[test]
fn the_room_needed_of_the_longest_age_is_exact() {
    let longest = Retention {
        stats_max_age: Duration::from_secs(u64::MAX),
        ..retention(0)
    };
    let unfit = longest.at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(unfit.days(), 213_503_982_334_602);
    assert_eq!(unfit.days_that_fit(), 204);
    assert_eq!(unfit.room_needed_mib(), 66_719_994_479_564);
}

/// The reason names the days, the room, the days that fit and the room that the days need. Break:
/// swap two of them in the format.
#[test]
fn unfit_says_the_days_that_fit_and_the_room_needed() {
    let unfit = retention(1826).at(Storage::Memory, room(64)).unwrap_err();
    assert_eq!(
        unfit.to_string(),
        "1826 days of hourly counts do not fit a store in memory of 64 MiB: its data takes three \
         quarters of the room, and the counts a quarter of that, at 60 KiB a day. 204 days fit, \
         and 1826 days need 571 MiB"
    );
}

/// The two numbers of a refusal are tight, for every room and every day of the range of the setting: the days that
/// fit are taken and one more is not, and the room needed is taken and one MiB less is not. A
/// larger room never takes fewer days. The `retention_mib` is the largest, 65536, so the room
/// alone bounds the data, as it does where `server.toml` holds the counts in `retention_mib`. The
/// equality at the edge has its own test above too.
#[test]
fn the_days_that_fit_and_the_room_needed_are_tight() {
    let at = |days: u64, mib: u32| {
        Retention {
            max_bytes: 65_536 * 1024 * 1024,
            ..retention(days)
        }
        .at(Storage::Memory, room(mib))
    };
    for mib in Room::LEAST..=Room::MOST {
        for days in 30..=3650 {
            match at(days, mib) {
                Ok(_) => {
                    if mib < Room::MOST {
                        assert!(at(days, mib + 1).is_ok(), "{days} days at {mib} MiB");
                    }
                }
                Err(unfit) => {
                    let fit = unfit.days_that_fit();
                    assert!(at(fit, mib).is_ok(), "{fit} days at {mib} MiB");
                    assert!(at(fit + 1, mib).is_err(), "{} days at {mib} MiB", fit + 1);
                    let needed = u32::try_from(unfit.room_needed_mib()).unwrap();
                    assert!(at(days, needed).is_ok(), "{days} days at {needed} MiB");
                    if needed > Room::LEAST {
                        assert!(at(days, needed - 1).is_err(), "{days} days below {needed}");
                    }
                }
            }
        }
    }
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
    assert_eq!(room(16).data_bytes(), 12_582_912);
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
