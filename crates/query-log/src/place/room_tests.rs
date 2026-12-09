//! The halves of a room in memory for the segment log, and its least room.

use super::{MIB, Room};
use crate::segment::segment_bytes;

fn room(mib: u32) -> Room {
    Room::new(mib).expect("a room this test names")
}

/// The rollups take half of the room, and the log the other half, or `retention_mib` where that
/// is less. An odd room gives the log the larger half. Break: give the log the whole room, or
/// leave `retention_mib` out.
#[test]
fn the_log_and_the_rollups_take_a_half_each() {
    assert_eq!(room(256).rollups_bytes(), 128 * MIB);
    assert_eq!(room(256).log_bytes(1024), 128 * MIB);
    assert_eq!(room(256).log_bytes(64), 64 * MIB);
    assert_eq!(room(4096).log_bytes(1024), 1024 * MIB);
    assert_eq!(room(4096).log_bytes(262_144), 2048 * MIB);
    let odd = room(129);
    assert_eq!(odd.rollups_bytes() + odd.log_bytes(u64::MAX), odd.bytes());
    assert!(odd.log_bytes(u64::MAX) >= odd.rollups_bytes());
}

/// At the least room in memory, 128 MiB, the log takes 64 MiB in segments of 8 MiB: a reserve of
/// five segments and three segments of rows, more than the two that the rule asks. At 96 MiB the
/// log holds less than seven segments. Break: a least room of 96, which the const assertion of
/// `place.rs` refuses too.
#[test]
fn the_least_room_holds_the_reserve_of_the_log_and_two_segments_of_rows() {
    let least = room(Room::LEAST_IN_MEMORY);
    let log = least.log_bytes(1024);
    assert_eq!(log, 64 * MIB);
    let segment = segment_bytes(log / MIB);
    assert_eq!(segment, 8 * MIB);
    assert!(log >= 7 * segment);
    let below = room(96);
    assert!(below.log_bytes(1024) < 7 * segment_bytes(below.log_bytes(1024) / MIB));
}
