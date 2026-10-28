//! The judgment of the serial of a zone against the witness of its apex (ADR-194 Decision 4,
//! `docs/12-zone-replication/01-serial-witness.md`).
//!
//! The witness keeps, per apex, F, the first serial that the apex served, W, the last one, and the
//! digest of what it served with W. Every serial that the apex serves lies less than 2^31 ahead of
//! F. On that arc the order of RFC 1982 is total, so F, W and the digest are enough to hold two
//! rules: a served serial never goes behind one that the apex served, and one serial never names
//! two contents. The rule is pure, so it lives here, beside [`SerialScheme`] and [`is_ahead`].
//! `state` keeps the rows, and `config` acts on the judgment.

use std::time::SystemTime;

use crate::{ContentDigest, SerialScheme, is_ahead};

/// What the witness holds for one apex. Its serial always lies inside the bound from its first
/// serial ([`is_inside_bound`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Witnessed {
    first: u32,
    serial: u32,
    digest: Option<ContentDigest>,
    digest_version: u16,
    state: RowState,
}

/// Whether a row says what this node served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowState {
    /// The row says what this node served.
    Served,
    /// The row came from an archive onto a node with no witness of its own. The zone stops until
    /// `accept`, `raise` or `reset` names it.
    Fenced,
}

/// What a zone does with its candidate serial before it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judgment {
    /// The serial and the records are the ones served last. Serve, and write nothing.
    Same,
    /// The serial is ahead of the row and inside the bound, or no row exists. Serve, and the row
    /// takes it. A new row takes it as its first serial too.
    Ahead,
    /// The zone moves to `to` before it serves. `to` is `scheme.next(W, now)` where that lies
    /// inside the bound, and W plus 1 otherwise. It is always ahead of W.
    MovePast { to: u32, reason: MoveReason },
    /// The zone serves nothing until a person acts.
    Stop(WitnessStop),
}

/// Why a zone moves its serial past the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveReason {
    /// The candidate is behind W.
    Behind,
    /// The candidate equals W, and its records differ from the digest, or the row has none.
    SameSerialOtherRecords,
    /// The candidate is exactly 2^31 from W, which RFC 1982 leaves without an order.
    Undefined,
    /// The candidate equals W, and the row holds a digest of another version of the rules. Two
    /// versions do not compare, so the serial moves once.
    DigestVersion,
}

/// Why a zone serves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessStop {
    /// The serial, or the serial of a move, reaches 2^31 past the first serial.
    Bound,
    /// The row is fenced by a restore onto a node with no witness. `accept`, `raise` or `reset`
    /// lifts it.
    Fenced,
    /// The witness was lost, and this apex has no row.
    HistoryLost,
}

/// Why a stored row is no witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// W lies at or past the bound from F. No writer makes such a row, so a row that reads as one
    /// is damaged. It is no absent row either: an absent row lets the candidate start a new
    /// history, and this one holds a history that the server cannot trust.
    #[error("the witness holds serial {serial}, at or past 2^31 from its first serial {first}")]
    PastBound { first: u32, serial: u32 },
}

/// Whether `serial` lies inside the bound from `first`: the distance from `first` to `serial`,
/// modulo 2^32, is less than 2^31 (ADR-194 Decision 1). `first` itself is inside.
pub fn is_inside_bound(serial: u32, first: u32) -> bool {
    serial.wrapping_sub(first) < 1 << 31
}

impl Witnessed {
    /// A row with the first serial `first` and the last serial `serial`. A `serial` at or past the
    /// bound from `first` is [`WitnessError::PastBound`].
    ///
    /// # Errors
    ///
    /// [`WitnessError::PastBound`] where `serial` lies at or past the bound from `first`.
    pub fn new(
        first: u32,
        serial: u32,
        digest: Option<ContentDigest>,
        digest_version: u16,
        state: RowState,
    ) -> Result<Self, WitnessError> {
        if !is_inside_bound(serial, first) {
            return Err(WitnessError::PastBound { first, serial });
        }
        Ok(Self {
            first,
            serial,
            digest,
            digest_version,
            state,
        })
    }

    /// F, the first serial of the history of the apex.
    pub fn first(&self) -> u32 {
        self.first
    }

    /// W, the last serial that the apex served.
    pub fn serial(&self) -> u32 {
        self.serial
    }

    /// The digest of the records served with W, or `None` for a row that `raise` wrote.
    pub fn digest(&self) -> Option<ContentDigest> {
        self.digest
    }

    /// The version of the rules of [`Self::digest`].
    pub fn digest_version(&self) -> u16 {
        self.digest_version
    }

    pub fn state(&self) -> RowState {
        self.state
    }

    /// Judge the candidate serial C and its digest against `row`, the witness of the apex.
    /// `history_lost` says that the witness was lost, so an apex with no row has no history to
    /// count from. `scheme` and `now` give the serial of a move. The digest of the candidate is of
    /// [`ContentDigest::VERSION`].
    ///
    /// | Row                 | C against W                        | Judgment                       |
    /// | ------------------- | ---------------------------------- | ------------------------------ |
    /// | none, history known | any                                | `Ahead`                        |
    /// | none, history lost  | any                                | `Stop(HistoryLost)`            |
    /// | `Fenced`            | any                                | `Stop(Fenced)`                 |
    /// | `Served`            | equal, the same digest and version | `Same`                         |
    /// | `Served`            | equal, a digest of another version | `MovePast`, `DigestVersion`    |
    /// | `Served`            | equal, another digest or none      | `MovePast`, `SameSerialOtherRecords` |
    /// | `Served`            | ahead, inside the bound            | `Ahead`                        |
    /// | `Served`            | ahead, at or past the bound        | `Stop(Bound)`                  |
    /// | `Served`            | behind                             | `MovePast`, `Behind`           |
    /// | `Served`            | exactly 2^31 away                  | `MovePast`, `Undefined`        |
    ///
    /// A move that has no room inside the bound is `Stop(Bound)`.
    pub fn judge(
        row: Option<&Witnessed>,
        history_lost: bool,
        candidate: (u32, ContentDigest),
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Judgment {
        let (serial, digest) = candidate;
        let Some(row) = row else {
            return if history_lost {
                Judgment::Stop(WitnessStop::HistoryLost)
            } else {
                Judgment::Ahead
            };
        };
        if row.state == RowState::Fenced {
            return Judgment::Stop(WitnessStop::Fenced);
        }
        if serial == row.serial {
            let reason = match row.digest {
                None => MoveReason::SameSerialOtherRecords,
                Some(_) if row.digest_version != ContentDigest::VERSION => {
                    MoveReason::DigestVersion
                }
                Some(held) if held == digest => return Judgment::Same,
                Some(_) => MoveReason::SameSerialOtherRecords,
            };
            return row.move_past(reason, scheme, now);
        }
        if is_ahead(serial, row.serial) {
            return if is_inside_bound(serial, row.first) {
                Judgment::Ahead
            } else {
                Judgment::Stop(WitnessStop::Bound)
            };
        }
        let reason = if is_ahead(row.serial, serial) {
            MoveReason::Behind
        } else {
            MoveReason::Undefined
        };
        row.move_past(reason, scheme, now)
    }

    /// The move past W: `scheme.next(W, now)` where it lies inside the bound, else W plus 1 where
    /// that does, else `Stop(Bound)`. A clock of `unixtime` or `date` can jump past the bound, and
    /// W plus 1 is then the step with the most room left.
    fn move_past(&self, reason: MoveReason, scheme: SerialScheme, now: SystemTime) -> Judgment {
        let next = scheme.next(self.serial, now);
        let to = if is_inside_bound(next, self.first) {
            next
        } else {
            self.serial.wrapping_add(1)
        };
        if is_inside_bound(to, self.first) {
            Judgment::MovePast { to, reason }
        } else {
            Judgment::Stop(WitnessStop::Bound)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    const HALF: u32 = 1 << 31;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn digest(octet: u8) -> ContentDigest {
        ContentDigest::new([octet; 32])
    }

    fn served(first: u32, serial: u32) -> Witnessed {
        Witnessed::new(first, serial, Some(digest(1)), 1, RowState::Served).unwrap()
    }

    /// The judgment of candidate `serial` with digest 1 against `row`, by `increment`.
    fn judged(row: &Witnessed, serial: u32) -> Judgment {
        Witnessed::judge(
            Some(row),
            false,
            (serial, digest(1)),
            SerialScheme::Increment,
            at(0),
        )
    }

    fn moved(to: u32, reason: MoveReason) -> Judgment {
        Judgment::MovePast { to, reason }
    }

    #[test]
    fn a_row_past_the_bound_from_its_first_serial_is_no_witness() {
        let row = |first, serial| Witnessed::new(first, serial, None, 1, RowState::Served);
        assert_eq!(row(0, HALF - 1).map(|row| row.serial()), Ok(HALF - 1));
        let past = |first, serial| Err(WitnessError::PastBound { first, serial });
        assert_eq!(row(0, HALF), past(0, HALF));
        assert_eq!(row(0, u32::MAX), past(0, u32::MAX));
        assert_eq!(
            row(4_294_967_286, 5).map(|row| row.first()),
            Ok(4_294_967_286)
        );
        assert_eq!(
            row(4_294_967_286, 2_147_483_638),
            past(4_294_967_286, 2_147_483_638)
        );
    }

    /// No row: a known history serves the candidate, and a lost one stops, whatever the serial.
    #[test]
    fn an_apex_with_no_row_serves_unless_the_history_is_lost() {
        for serial in [0, 1, HALF, u32::MAX] {
            let judge = |lost| {
                Witnessed::judge(
                    None,
                    lost,
                    (serial, digest(1)),
                    SerialScheme::Increment,
                    at(0),
                )
            };
            assert_eq!(judge(false), Judgment::Ahead, "{serial}");
            assert_eq!(
                judge(true),
                Judgment::Stop(WitnessStop::HistoryLost),
                "{serial}"
            );
        }
    }

    /// A fenced row stops each candidate. The control: a served row of the same serials does not.
    #[test]
    fn a_fenced_row_stops_every_candidate() {
        let fenced = Witnessed::new(100, 200, Some(digest(1)), 1, RowState::Fenced).unwrap();
        for serial in [200, 201, 150] {
            assert_eq!(judged(&fenced, serial), Judgment::Stop(WitnessStop::Fenced));
            assert!(!matches!(
                judged(&served(100, 200), serial),
                Judgment::Stop(_)
            ));
        }
        let lost = Witnessed::judge(
            Some(&fenced),
            true,
            (200, digest(1)),
            SerialScheme::Increment,
            at(0),
        );
        assert_eq!(lost, Judgment::Stop(WitnessStop::Fenced));
    }

    /// At C equal to W: the same digest of the same version serves as it is. Another digest, no
    /// digest, or a digest of another version moves to W plus 1.
    #[test]
    fn an_equal_serial_serves_only_with_the_same_digest_of_the_same_version() {
        let row = served(100, 200);
        assert_eq!(judged(&row, 200), Judgment::Same);
        let other = Witnessed::judge(
            Some(&row),
            false,
            (200, digest(2)),
            SerialScheme::Increment,
            at(0),
        );
        assert_eq!(other, moved(201, MoveReason::SameSerialOtherRecords));
        let raised = Witnessed::new(100, 200, None, 1, RowState::Served).unwrap();
        assert_eq!(
            judged(&raised, 200),
            moved(201, MoveReason::SameSerialOtherRecords)
        );
        // An older and a newer version, each with an equal and with another digest: two versions
        // do not compare, so each moves with the reason of the version.
        for version in [0, 2] {
            for octet in [1, 2] {
                let row = Witnessed::new(100, 200, Some(digest(octet)), version, RowState::Served)
                    .unwrap();
                assert_eq!(
                    judged(&row, 200),
                    moved(201, MoveReason::DigestVersion),
                    "version {version}, digest {octet}"
                );
            }
        }
    }

    /// A candidate ahead of W serves where it lies inside the bound from F, and stops at the bound.
    #[test]
    fn a_serial_ahead_serves_inside_the_bound_and_stops_at_it() {
        let row = served(1_000, 1_005);
        assert_eq!(judged(&row, 1_006), Judgment::Ahead);
        assert_eq!(judged(&row, 1_000 + HALF - 1), Judgment::Ahead);
        assert_eq!(
            judged(&row, 1_000 + HALF),
            Judgment::Stop(WitnessStop::Bound)
        );
        assert_eq!(
            judged(&row, 1_000 + HALF + 4),
            Judgment::Stop(WitnessStop::Bound)
        );
    }

    /// A candidate behind W moves to W plus 1, the wrap of the circle included.
    #[test]
    fn a_serial_behind_moves_past_the_row() {
        assert_eq!(
            judged(&served(100, 500), 100),
            moved(501, MoveReason::Behind)
        );
        assert_eq!(
            judged(&served(100, 500), 499),
            moved(501, MoveReason::Behind)
        );
        let wrapped = served(4_294_967_000, 3);
        assert_eq!(
            judged(&wrapped, 4_294_967_200),
            moved(4, MoveReason::Behind)
        );
    }

    /// Exactly 2^31 between C and W has no order, whichever of the two is the larger number.
    #[test]
    fn a_distance_of_exactly_half_the_space_moves_from_both_sides() {
        assert_eq!(
            judged(&served(5, 10), 10 + HALF),
            moved(11, MoveReason::Undefined)
        );
        let high = served(HALF, 10 + HALF);
        assert_eq!(judged(&high, 10), moved(11 + HALF, MoveReason::Undefined));
    }

    /// A move whose next serial reaches the bound stops. The control: one serial before, the move
    /// takes the last serial inside.
    #[test]
    fn a_move_with_no_room_inside_the_bound_stops() {
        assert_eq!(
            judged(&served(0, HALF - 2), 5),
            moved(HALF - 1, MoveReason::Behind)
        );
        assert_eq!(
            judged(&served(0, HALF - 1), 5),
            Judgment::Stop(WitnessStop::Bound)
        );
        let other = served(0, HALF - 1);
        let same = Witnessed::judge(
            Some(&other),
            false,
            (HALF - 1, digest(2)),
            SerialScheme::Increment,
            at(0),
        );
        assert_eq!(same, Judgment::Stop(WitnessStop::Bound));
    }

    /// A clock of `unixtime` that jumps past the bound gives W plus 1. The control: a clock inside
    /// the bound gives the clock.
    #[test]
    fn a_clock_past_the_bound_falls_back_to_one_past_the_row() {
        let first = 1_000_000_000;
        let row = served(first, first + 100);
        let judge = |seconds| {
            Witnessed::judge(
                Some(&row),
                false,
                (first, digest(1)),
                SerialScheme::UnixTime,
                at(seconds),
            )
        };
        let past = u64::from(first) + u64::from(HALF) + 50;
        assert!(
            is_ahead(past as u32, first + 100),
            "the clock is ahead of W"
        );
        assert_eq!(judge(past), moved(first + 101, MoveReason::Behind));
        assert_eq!(
            judge(u64::from(first) + 1_000),
            moved(first + 1_000, MoveReason::Behind)
        );
    }

    /// Over a seeded sample of rows and candidates, near W, near half the space from W and near the
    /// bound: a `MovePast` leads to a serial ahead of W and inside the bound, `Ahead` takes a serial
    /// ahead of W inside the bound, and `Same` takes W. Each reason of a move turns up.
    #[test]
    fn a_move_always_lands_ahead_of_the_row_and_inside_the_bound() {
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let schemes = [
            SerialScheme::Increment,
            SerialScheme::UnixTime,
            SerialScheme::Date,
        ];
        let mut reasons = [0usize; 4];
        for _ in 0..300_000 {
            let first = (draw() >> 32) as u32;
            let offset = match draw() % 3 {
                0 => (draw() >> 33) as u32,
                1 => HALF - 1 - (draw() % 4) as u32,
                _ => (draw() % 4) as u32,
            };
            let row_serial = first.wrapping_add(offset);
            let version = (draw() % 2) as u16 + 1;
            let row = Witnessed::new(
                first,
                row_serial,
                Some(digest(1)),
                version,
                RowState::Served,
            )
            .unwrap();
            let near = (draw() % 7) as u32;
            let serial = match draw() % 5 {
                0 => (draw() >> 32) as u32,
                1 => row_serial.wrapping_add(near).wrapping_sub(3),
                2 => row_serial
                    .wrapping_add(HALF)
                    .wrapping_add(near)
                    .wrapping_sub(3),
                3 => first.wrapping_add(HALF).wrapping_add(near).wrapping_sub(3),
                _ => row_serial,
            };
            let candidate = (serial, digest((draw() % 2) as u8 + 1));
            let seconds = match draw() % 2 {
                0 => draw() % (1 << 40),
                _ => u64::from(first) + u64::from(HALF) + draw() % 8 - 4,
            };
            let scheme = schemes[(draw() % 3) as usize];
            match Witnessed::judge(Some(&row), false, candidate, scheme, at(seconds)) {
                Judgment::MovePast { to, reason } => {
                    assert!(is_ahead(to, row_serial), "{row:?} {serial} to {to}");
                    assert!(is_inside_bound(to, first), "{row:?} {serial} to {to}");
                    reasons[reason as usize] += 1;
                }
                Judgment::Ahead => {
                    assert!(is_ahead(serial, row_serial) && is_inside_bound(serial, first));
                }
                Judgment::Same => assert_eq!(serial, row_serial),
                Judgment::Stop(stop) => {
                    // A stop of the bound only where the candidate passes it, or where W plus 1
                    // does: never where a move had room.
                    assert_eq!(stop, WitnessStop::Bound);
                    let past = is_ahead(serial, row_serial) && !is_inside_bound(serial, first);
                    assert!(
                        past || !is_inside_bound(row_serial.wrapping_add(1), first),
                        "{row:?} {serial} stops"
                    );
                }
            }
        }
        assert!(reasons.iter().all(|count| *count > 0), "{reasons:?}");
    }
}
