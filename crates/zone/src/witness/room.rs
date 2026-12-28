//! The serials that a signed zone keeps before the bound of its history.

use std::time::SystemTime;

use dns_proto::Serial;

use super::Witnessed;
use crate::SerialScheme;

/// The serials that a signed zone keeps before the bound for its later versions, because a renewal of its
/// signatures takes one too. At one change in each second they last for more than a year. A serial of the
/// form `YYYYMMDDnn` leaves as many through the year 2113, where the history began at 1.
pub const SIGNED_ROOM: u32 = 1 << 25;

impl Witnessed {
    /// How many serials lie past `serial` inside the bound from F.
    pub fn room_after(&self, serial: Serial) -> u32 {
        ((1 << 31) - 1_u32).saturating_sub(serial.distance_from(self.first))
    }

    /// Whether a signed zone that serves `serial` has serials enough for its later versions.
    pub fn has_signed_room(&self, serial: Serial) -> bool {
        self.room_after(serial) >= SIGNED_ROOM
    }

    /// Whether a new version of a signed zone with the serial `asked` leaves too few serials, and takes
    /// more than a version with no serial of its own. A serial outside the bound is never taken, so it
    /// uses up nothing.
    pub fn takes_room(&self, asked: Serial, scheme: SerialScheme, now: SystemTime) -> bool {
        let next = self.next(scheme, now);
        self.signed_as(asked, scheme, now) == Some(asked)
            && !self.has_signed_room(asked)
            && next.is_none_or(|next| asked.is_ahead_of(next))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::super::tests::{HALF, at, served};
    use super::*;

    /// The serial that a client asks for in a signed zone, by hand. The last one with the room after it is
    /// taken, and the next one is refused, also across the wrap. Inside the room, the serial that the
    /// zone takes by itself passes, and one past it does not. A serial that is not taken is not refused.
    /// Breaks: the room is none. The limit is one off. The own step of the zone is not asked.
    #[test]
    fn a_serial_of_a_client_leaves_the_room_of_the_signatures() {
        let takes = |first: u32, serial: u32, asked: u32| {
            let row = served(first, serial);
            row.takes_room(Serial::new(asked), SerialScheme::Increment, at(0))
        };
        assert_eq!(SIGNED_ROOM, 33_554_432);
        // 2^31 - 1 - 2^25 from the first serial.
        const LAST: u32 = 2_113_929_215;
        for first in [0_u32, 1, 4_294_967_290, 3_000_000_000] {
            let from = |distance: u32| first.wrapping_add(distance);
            assert!(!takes(first, from(5), from(LAST)), "{first}");
            assert!(takes(first, from(5), from(LAST + 1)), "{first}");
            assert!(takes(first, from(5), from(HALF - 1)), "{first}");
            // Out of the bound, at the row and behind it.
            for asked in [HALF, HALF + 7, 5, 4] {
                assert!(!takes(first, from(5), from(asked)), "{first}: {asked}");
            }
            for serial in [LAST, LAST + 1, HALF - 3] {
                assert!(!takes(first, from(serial), from(serial + 1)), "{first}");
                assert!(takes(first, from(serial), from(serial + 2)), "{first}");
            }
            assert!(!takes(first, from(HALF - 1), from(HALF)), "{first}");
        }
        // Dates and times of a zone that began at 1.
        for asked in [2_026_122_700, 2_112_123_199, 1_800_000_000] {
            assert!(!takes(1, 1, asked), "{asked}");
        }
        let time = |asked| {
            served(0, 5).takes_room(
                Serial::new(asked),
                SerialScheme::UnixTime,
                at(2_130_000_000),
            )
        };
        assert_eq!([2_130_000_000, 2_130_000_001].map(time), [false, true]);
    }
}
