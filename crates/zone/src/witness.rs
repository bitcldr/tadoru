//! The judgment of the serial of a zone against the witness of its apex.
//!
//! The witness keeps, per apex, F, the first serial that the apex served, W, the last one, and the
//! digest of what it served with W. Every serial that the apex serves lies less than 2^31 ahead of
//! F. On that arc the order of RFC 1982 is total, so F, W and the digest are enough to hold two
//! rules: a served serial never goes behind one that the apex served, and one serial never names
//! two contents. The rule is pure, so it lives here, beside [`SerialScheme`] and
//! [`Serial::is_ahead_of`]. `state` keeps the rows, and `config` acts on the judgment.

use std::time::SystemTime;

use dns_proto::Serial;

use crate::{ContentDigest, SerialScheme};

mod room;

pub use room::SIGNED_ROOM;

/// What the witness holds for one apex. Its serial always lies inside the bound from its first
/// serial ([`is_inside_bound`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Witnessed {
    first: Serial,
    serial: Serial,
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
    MovePast { to: Serial, reason: MoveReason },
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

/// Why no thaw from a frozen head moves past a row in its one frame ([`Witnessed::thaw_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThawStop {
    /// No serial ahead of W lies inside the bound from F: the history of the apex has no room for
    /// any move. Only `tadoru zone witness reset` makes room.
    Exhausted,
    /// A serial ahead of W has room, and none of them lies one step ahead of the head: no thaw
    /// frame from the head reaches past the row. A cut or a remake of the journal does not drop a
    /// standing freeze, and a reset keeps W. Where [`thaw_reaches`] holds, the bound from F is the
    /// cause and a reset is the way out. Else the way out is a thaw with the server stopped and the
    /// move of the next start, in more than one frame.
    OutOfReach,
}

/// The steps of a move of the serial of a journal from C to a target N ([`Witnessed::plan`]). The
/// replay of a journal takes a change transaction only where its serial is ahead of the one before
/// it (`ReplayError::SerialNotAhead`). So a move whose N is not ahead of C goes in more than one
/// transaction, and only N serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MovePlan {
    steps: [Serial; 3],
    /// How many of `steps` the plan holds: 1, 2 or 3.
    len: usize,
}

impl MovePlan {
    /// The steps of a journal move from the serial `c` to the target `to`, or `None` where `c` is
    /// `to` and nothing moves. With D the distance from `c` to `to` along the circle, and L the
    /// longest step, 2^31 - 1:
    ///
    /// - one step, `to`, where D is at most L, so `to` is ahead of `c`;
    /// - two steps, `c` + L and `to`, where D is at most 2L;
    /// - else three, `to` + 2^31, `to` - 1 and `to`. That is D = 2^32 - 1 alone, where `c` is
    ///   `to` + 1.
    ///
    /// The steps append in one write, but a crash can leave a whole prefix of them, which the next
    /// start judges before it serves. A move writes its row only after its append, so that judgment
    /// is against the row before the move, and each prefix is a move past that row or a serial
    /// ahead of it inside the bound. Each step before the last lies behind `to`, or exactly 2^31
    /// from it, so a prefix is never a serial ahead of `to`. A middle step can name a serial that
    /// the apex served. No incremental answer reads one, because every move empties the list of
    /// differences of its zone.
    pub fn new(c: Serial, to: Serial) -> Option<Self> {
        let distance = u64::from(to.distance_from(c));
        let (steps, len) = if distance == 0 {
            return None;
        } else if distance <= LONGEST_STEP {
            ([to, to, to], 1)
        } else if distance <= 2 * LONGEST_STEP {
            // Below 2^32, so the low 32 bits are the step along the circle.
            ([c.plus(LONGEST_STEP as u32), to, to], 2)
        } else {
            ([to.plus(1 << 31), to.minus(1), to], 3)
        };
        Some(Self { steps, len })
    }

    /// The serial after each step, in order. Each is ahead of the one before it, the first ahead
    /// of C, and the last is N.
    pub fn steps(&self) -> &[Serial] {
        self.steps.get(..self.len).unwrap_or_default()
    }
}

/// One step of a journal move: the serial before it, the serial after it, and its change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveStep {
    pub before: Serial,
    pub after: Serial,
    pub change: crate::Change,
}

impl crate::Zone {
    /// The change of each step of `plan` from the serial of this zone, in order: the SOA at the
    /// apex removed at the serial before the step and added at the serial after it, with its
    /// lifetime and every other field kept. Nothing else of the zone changes, so a replay of the
    /// steps moves the serial alone.
    pub fn serial_steps(&self, plan: &MovePlan) -> Vec<MoveStep> {
        let soa_at = |serial: Serial| {
            dns_proto::Record::new(
                self.apex.clone(),
                dns_proto::Class::IN,
                self.soa_ttl,
                dns_proto::RData::Soa(dns_proto::Soa {
                    serial,
                    ..self.soa.clone()
                }),
            )
        };
        let mut before = self.soa.serial;
        plan.steps()
            .iter()
            .map(|&after| {
                let step = MoveStep {
                    before,
                    after,
                    change: crate::Change {
                        removed: vec![soa_at(before)],
                        added: vec![soa_at(after)],
                        ..crate::Change::default()
                    },
                };
                before = after;
                step
            })
            .collect()
    }
}

impl crate::Applied {
    /// This change of the zone `before`, with the serial after it at `serial`: the serial that the
    /// serial witness gives a journal writer, which counts from the row of its apex rather than
    /// from the serial of the zone before.
    ///
    /// The change removes the SOA of `before`, and adds the SOA that it adds, with its fields and
    /// its lifetime as the change wrote them, at `serial`. A change that held no SOA gets both,
    /// with the fields of `before`. Every other record, the records turned off and the times stay.
    /// The zone after is the change replayed onto `before`, as the start replays its frame. A
    /// `serial` equal to the serial after the change gives the change as it is.
    ///
    /// # Errors
    ///
    /// [`crate::UpdateError::Unreplayable`] at the SOA of the apex, where `serial` is not ahead of
    /// the serial of `before`, or where the moved change does not replay onto `before`. The start
    /// could not replay such a frame.
    pub fn with_serial(
        self,
        before: &crate::Zone,
        serial: Serial,
    ) -> Result<Self, crate::UpdateError> {
        if serial == self.zone.soa.serial {
            return Ok(self);
        }
        let refused = || crate::UpdateError::Unreplayable {
            name: before.apex.clone(),
            rtype: dns_proto::RecordType::SOA,
        };
        if !serial.is_ahead_of(before.soa.serial) {
            return Err(refused());
        }
        let soa_of = |zone: &crate::Zone, serial: Serial| {
            dns_proto::Record::new(
                zone.apex.clone(),
                dns_proto::Class::IN,
                zone.soa_ttl,
                dns_proto::RData::Soa(dns_proto::Soa {
                    serial,
                    ..zone.soa.clone()
                }),
            )
        };
        let is_soa = |record: &dns_proto::Record<'static>| {
            record.record_type() == dns_proto::RecordType::SOA
        };
        let crate::Applied { zone, mut change } = self;
        if !change.removed.iter().any(is_soa) {
            change.removed.insert(0, soa_of(before, before.soa.serial));
        }
        let moved_soa = soa_of(&zone, serial);
        match change.added.iter_mut().find(|record| is_soa(record)) {
            Some(held) => *held = moved_soa,
            None => change.added.insert(0, moved_soa),
        }
        let transaction = crate::journal::Transaction::change(
            1,
            (before.soa.serial, serial),
            0,
            [0; 16],
            &change,
        )
        .map_err(|_| refused())?;
        let zone = before.replay(&transaction).map_err(|_| refused())?;
        Ok(Self { zone, change })
    }
}

/// The longest step of a journal move: the largest distance that RFC 1982 reads as ahead.
const LONGEST_STEP: u64 = (1 << 31) - 1;

/// Why a stored row is no witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WitnessError {
    /// W lies at or past the bound from F. No writer makes such a row, so a row that reads as one
    /// is damaged. It is no absent row either: an absent row lets the candidate start a new
    /// history, and this one holds a history that the server cannot trust.
    #[error("the witness holds serial {serial}, at or past 2^31 from its first serial {first}")]
    PastBound { first: Serial, serial: Serial },
}

/// Whether `serial` lies inside the bound from `first`: the distance from `first` to `serial`,
/// modulo 2^32, is less than 2^31. `first` itself is inside.
pub fn is_inside_bound(serial: Serial, first: Serial) -> bool {
    serial.distance_from(first) < 1 << 31
}

/// Whether a thaw from the frozen head `head` moves past the serial `witness` of the row in one
/// step: `witness` plus 1 lies ahead of `head` by RFC 1982 order, which holds where `witness` lies
/// less than 2^31 - 1 ahead of `head`, modulo 2^32. A `witness` behind `head` fails it too, because
/// a thaw from `head` cannot reach `witness` plus 1.
pub fn thaws_past(head: Serial, witness: Serial) -> bool {
    witness.distance_from(head) < (1 << 31) - 1
}

/// Whether some serial lies one frame ahead of the frozen head `head` and ahead of the serial
/// `witness` of the row, so that a thaw reaches past the row in one frame once a reset gives the
/// row room. By RFC 1982 order it holds unless `witness` minus `head`, modulo 2^32, is
/// 2^31 - 1, 2^31 or 2^31 + 1: below, W plus 1 is one step from H, and above, H plus 1 is one step
/// past W. Where it does not hold, only a move of more than one frame reaches past the row: a thaw
/// with the server stopped, and the `SerialMove` of the next start.
pub fn thaw_reaches(head: Serial, witness: Serial) -> bool {
    !matches!(witness.distance_from(head), 0x7fff_ffff..=0x8000_0001)
}

impl Witnessed {
    /// A row with the first serial `first` and the last serial `serial`. A `serial` at or past the
    /// bound from `first` is [`WitnessError::PastBound`].
    ///
    /// # Errors
    ///
    /// [`WitnessError::PastBound`] where `serial` lies at or past the bound from `first`.
    pub fn new(
        first: Serial,
        serial: Serial,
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
    pub fn first(&self) -> Serial {
        self.first
    }

    /// W, the last serial that the apex served.
    pub fn serial(&self) -> Serial {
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
        candidate: (Serial, ContentDigest),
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
        if serial.is_ahead_of(row.serial) {
            return if is_inside_bound(serial, row.first) {
                Judgment::Ahead
            } else {
                Judgment::Stop(WitnessStop::Bound)
            };
        }
        let reason = if row.serial.is_ahead_of(serial) {
            MoveReason::Behind
        } else {
            MoveReason::Undefined
        };
        row.move_past(reason, scheme, now)
    }

    /// The serial that a thaw from the frozen head `head` writes in its one frame, past this row:
    /// the first of `wanted`, W plus 1 and `head` plus 1 that lies ahead of `head`, ahead of W and
    /// inside the bound from F. A thaw frame goes from `head` to its serial, so that serial must be
    /// ahead of `head` by RFC 1982, and the witness needs it ahead of W inside the bound. W plus 1
    /// is the serial with the most room left, and it reaches past the row wherever W lies less than
    /// 2^31 - 1 ahead of `head` ([`thaws_past`]). `head` plus 1 serves a row that lies behind the
    /// head.
    ///
    /// # Errors
    ///
    /// [`ThawStop::Exhausted`] where W plus 1 passes the bound, so no serial has room, and
    /// [`ThawStop::OutOfReach`] where serials have room and none of the three is one step ahead of
    /// `head`.
    pub fn thaw_to(&self, head: Serial, wanted: Serial) -> Result<Serial, ThawStop> {
        let next = self.serial.plus(1);
        if !is_inside_bound(next, self.first) {
            return Err(ThawStop::Exhausted);
        }
        [wanted, next, head.plus(1)]
            .into_iter()
            .find(|&serial| {
                serial.is_ahead_of(head)
                    && serial.is_ahead_of(self.serial)
                    && is_inside_bound(serial, self.first)
            })
            .ok_or(ThawStop::OutOfReach)
    }

    /// The move past W: [`Self::next`], else `Stop(Bound)`. A clock of `unixtime` or `date` can jump past the bound, and
    /// W plus 1 is then the step with the most room left.
    fn move_past(&self, reason: MoveReason, scheme: SerialScheme, now: SystemTime) -> Judgment {
        match self.next(scheme, now) {
            Some(to) => Judgment::MovePast { to, reason },
            None => Judgment::Stop(WitnessStop::Bound),
        }
    }

    /// The serial of a new version of the zone, past this row: `scheme.next(W, now)` where it lies
    /// inside the bound, else W plus 1. `None` where that one does not either.
    pub fn next(&self, scheme: SerialScheme, now: SystemTime) -> Option<Serial> {
        [scheme.next(self.serial, now), self.serial.plus(1)]
            .into_iter()
            .find(|next| is_inside_bound(*next, self.first))
    }

    /// Whether a version of a source keeps its serial `source`: it is ahead of the row and inside the
    /// bound.
    pub fn keeps(&self, source: Serial) -> bool {
        source.is_ahead_of(self.serial) && is_inside_bound(source, self.first)
    }

    /// The serial with which a source of the serial `source` is signed on this row. The first
    /// version of a source keeps its serial, where that is ahead of the row and inside the bound.
    /// Any other version takes [`Self::next`].
    pub fn signed_as(
        &self,
        source: Serial,
        scheme: SerialScheme,
        now: SystemTime,
    ) -> Option<Serial> {
        match self.keeps(source) {
            true => Some(source),
            false => self.next(scheme, now),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    pub(super) const HALF: u32 = 1 << 31;

    pub(super) fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn digest(octet: u8) -> ContentDigest {
        ContentDigest::new([octet; 32])
    }

    pub(super) fn served(first: u32, serial: u32) -> Witnessed {
        Witnessed::new(
            Serial::new(first),
            Serial::new(serial),
            Some(digest(1)),
            1,
            RowState::Served,
        )
        .unwrap()
    }

    /// The serial of a new version, by hand. A source ahead of the row keeps its serial, and one
    /// at or behind it does not. The scheme gives the next one, and W + 1 does where that passes the
    /// bound from F. A row at the end of the bound has none.
    /// Breaks: a source at the serial of the row keeps it. The bound is not asked.
    #[test]
    fn a_new_version_moves_past_its_row_or_has_no_serial() {
        let signed = |first: u32, serial: u32, source: u32, scheme, now| {
            served(first, serial)
                .signed_as(Serial::new(source), scheme, at(now))
                .map(Serial::value)
        };
        let step = SerialScheme::Increment;
        assert_eq!(signed(10, 20, 25, step, 0), Some(25));
        for source in [20, 19, 20 + HALF] {
            assert_eq!(signed(10, 20, source, step, 0), Some(21), "{source}");
        }
        let time = SerialScheme::UnixTime;
        assert_eq!(signed(10, 20, 20, time, 1_800_000_000), Some(1_800_000_000));
        assert_eq!(signed(10, 20, 20, time, 2_200_000_000), Some(21));
        let last = 10 + HALF - 1;
        assert_eq!(signed(10, last - 1, 1, step, 0), Some(last));
        assert_eq!(signed(10, last, 1, step, 0), None);
        assert_eq!(signed(10, 20, 10 + HALF, step, 0), Some(21));
    }

    /// The serial of a thaw past a row, written by hand. With F = H = 1000: a wanted serial ahead
    /// of both is taken, and where the row lies H + 2^31 - 2 ahead, a wanted serial that passes one
    /// step from H gives way to W + 1 = H + 2^31 - 1. A row at H + 2^31 - 1 from F = H leaves no
    /// room, and so does F = 0 with H = W = 2^31 - 1: the history is spent. With F = H + 100 and
    /// W = H + 2^31 - 1 a serial has room, and none lies one step ahead of H. A row behind H takes
    /// H + 1. Across the wrap of 2^32, the wanted serial 3 is one step ahead of H = 2^32 - 6.
    #[test]
    fn a_thaw_moves_one_frame_past_its_row_or_says_why_not() {
        let thaw = |first: u32, serial: u32, head: u32, wanted: u32| {
            served(first, serial)
                .thaw_to(Serial::new(head), Serial::new(wanted))
                .map(Serial::value)
        };
        assert_eq!(thaw(1000, 1000, 1000, 1005), Ok(1005));
        assert_eq!(
            thaw(1000, 2_147_484_646, 1000, 2_147_484_653),
            Ok(2_147_484_647)
        );
        assert_eq!(
            thaw(1000, 2_147_484_647, 1000, 2_147_484_648),
            Err(ThawStop::Exhausted)
        );
        assert_eq!(
            thaw(0, 2_147_483_647, 2_147_483_647, 2_147_483_648),
            Err(ThawStop::Exhausted)
        );
        assert_eq!(
            thaw(1100, 2_147_484_647, 1000, 2_147_484_652),
            Err(ThawStop::OutOfReach)
        );
        assert_eq!(thaw(1000, 1000, 1005, 1001), Ok(1006));
        assert_eq!(thaw(4_294_967_290, 4_294_967_290, 4_294_967_290, 3), Ok(3));
    }

    /// Over a seeded sample of rows, heads and wanted serials, near the row, near the bound and
    /// near one step from the head: a serial that a thaw takes is ahead of the head, ahead of W and
    /// inside the bound; `Exhausted` comes exactly where W + 1 passes the bound; and a row less
    /// than 2^31 - 1 ahead of the head with room always gives a serial. Each outcome turns up.
    #[test]
    fn a_thaw_lands_ahead_of_its_head_and_its_row() {
        let mut state: u64 = 0x5851_f42d_4c95_7f2d;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut counts = [0usize; 3];
        for _ in 0..300_000 {
            let first = (draw() >> 32) as u32;
            let offset = match draw() % 3 {
                0 => (draw() >> 33) as u32,
                1 => HALF - 1 - (draw() % 4) as u32,
                _ => (draw() % 4) as u32,
            };
            let row_serial = first.wrapping_add(offset);
            let row = served(first, row_serial);
            let near = (draw() % 7) as u32;
            let head = match draw() % 5 {
                0 => (draw() >> 32) as u32,
                1 => row_serial.wrapping_sub(near),
                2 => row_serial.wrapping_sub(HALF - 4).wrapping_sub(near),
                3 => first.wrapping_sub(near),
                _ => row_serial.wrapping_add(near),
            };
            let wanted = match draw() % 3 {
                0 => (draw() >> 32) as u32,
                1 => row_serial.wrapping_add(near).wrapping_sub(2),
                _ => head.wrapping_add(HALF).wrapping_add(near).wrapping_sub(3),
            };
            let room = is_inside_bound(Serial::new(row_serial.wrapping_add(1)), Serial::new(first));
            match row.thaw_to(Serial::new(head), Serial::new(wanted)) {
                Ok(serial) => {
                    assert!(
                        serial.is_ahead_of(Serial::new(head)),
                        "{row:?} {head} {wanted} {serial}"
                    );
                    assert!(
                        serial.is_ahead_of(Serial::new(row_serial)),
                        "{row:?} {head} {wanted}"
                    );
                    assert!(
                        is_inside_bound(serial, Serial::new(first)),
                        "{row:?} {head} {wanted}"
                    );
                    counts[0] += 1;
                }
                Err(ThawStop::Exhausted) => {
                    assert!(!room, "{row:?} {head} {wanted}");
                    counts[1] += 1;
                }
                Err(ThawStop::OutOfReach) => {
                    assert!(
                        room && !thaws_past(Serial::new(head), Serial::new(row_serial)),
                        "{row:?} {head}"
                    );
                    counts[2] += 1;
                }
            }
        }
        assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
    }

    /// A thaw from the head H moves past the row in one step up to H + 2^31 - 2, and not at
    /// H + 2^31 - 1, H + 2^31, H + 2^31 + 1 or H - 1, across the wrap of 2^32 too. Each serial is
    /// written by hand.
    #[test]
    fn a_thaw_moves_past_a_row_less_than_2_pow_31_minus_1_ahead_of_its_head() {
        for head in [0_u32, 5, 4_294_967_290] {
            assert!(thaws_past(Serial::new(head), Serial::new(head)), "{head}");
            assert!(
                thaws_past(
                    Serial::new(head),
                    Serial::new(head.wrapping_add(2_147_483_646))
                ),
                "{head}"
            );
            for refused in [
                2_147_483_647_u32,
                2_147_483_648,
                2_147_483_649,
                4_294_967_295,
            ] {
                assert!(
                    !thaws_past(Serial::new(head), Serial::new(head.wrapping_add(refused))),
                    "{head} + {refused}"
                );
            }
        }
        assert!(
            thaws_past(Serial::new(4_294_967_290), Serial::new(3)),
            "across the wrap"
        );
    }

    /// The judgment of candidate `serial` with digest 1 against `row`, by `increment`.
    fn judged(row: &Witnessed, serial: u32) -> Judgment {
        Witnessed::judge(
            Some(row),
            false,
            (Serial::new(serial), digest(1)),
            SerialScheme::Increment,
            at(0),
        )
    }

    fn moved(to: u32, reason: MoveReason) -> Judgment {
        Judgment::MovePast {
            to: Serial::new(to),
            reason,
        }
    }

    #[test]
    fn a_row_past_the_bound_from_its_first_serial_is_no_witness() {
        let row = |first, serial| Witnessed::new(first, serial, None, 1, RowState::Served);
        assert_eq!(
            row(Serial::new(0), Serial::new(HALF - 1)).map(|row| row.serial().value()),
            Ok(HALF - 1)
        );
        let past = |first, serial| Err(WitnessError::PastBound { first, serial });
        assert_eq!(
            row(Serial::new(0), Serial::new(HALF)),
            past(Serial::new(0), Serial::new(HALF))
        );
        assert_eq!(
            row(Serial::new(0), Serial::new(u32::MAX)),
            past(Serial::new(0), Serial::new(u32::MAX))
        );
        assert_eq!(
            row(Serial::new(4_294_967_286), Serial::new(5)).map(|row| row.first().value()),
            Ok(4_294_967_286)
        );
        assert_eq!(
            row(Serial::new(4_294_967_286), Serial::new(2_147_483_638)),
            past(Serial::new(4_294_967_286), Serial::new(2_147_483_638))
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
                    (Serial::new(serial), digest(1)),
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
        let fenced = Witnessed::new(
            Serial::new(100),
            Serial::new(200),
            Some(digest(1)),
            1,
            RowState::Fenced,
        )
        .unwrap();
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
            (Serial::new(200), digest(1)),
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
            (Serial::new(200), digest(2)),
            SerialScheme::Increment,
            at(0),
        );
        assert_eq!(other, moved(201, MoveReason::SameSerialOtherRecords));
        let raised = Witnessed::new(
            Serial::new(100),
            Serial::new(200),
            None,
            1,
            RowState::Served,
        )
        .unwrap();
        assert_eq!(
            judged(&raised, 200),
            moved(201, MoveReason::SameSerialOtherRecords)
        );
        // An older and a newer version, each with an equal and with another digest: two versions
        // do not compare, so each moves with the reason of the version.
        for version in [0, 2] {
            for octet in [1, 2] {
                let row = Witnessed::new(
                    Serial::new(100),
                    Serial::new(200),
                    Some(digest(octet)),
                    version,
                    RowState::Served,
                )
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
            (Serial::new(HALF - 1), digest(2)),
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
                (Serial::new(first), digest(1)),
                SerialScheme::UnixTime,
                at(seconds),
            )
        };
        let past = u64::from(first) + u64::from(HALF) + 50;
        assert!(
            Serial::new(past as u32).is_ahead_of(Serial::new(first + 100)),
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
                Serial::new(first),
                Serial::new(row_serial),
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
            let candidate = (Serial::new(serial), digest((draw() % 2) as u8 + 1));
            let seconds = match draw() % 2 {
                0 => draw() % (1 << 40),
                _ => u64::from(first) + u64::from(HALF) + draw() % 8 - 4,
            };
            let scheme = schemes[(draw() % 3) as usize];
            match Witnessed::judge(Some(&row), false, candidate, scheme, at(seconds)) {
                Judgment::MovePast { to, reason } => {
                    assert!(
                        to.is_ahead_of(Serial::new(row_serial)),
                        "{row:?} {serial} to {to}"
                    );
                    assert!(
                        is_inside_bound(to, Serial::new(first)),
                        "{row:?} {serial} to {to}"
                    );
                    reasons[reason as usize] += 1;
                }
                Judgment::Ahead => {
                    let serial = Serial::new(serial);
                    assert!(
                        serial.is_ahead_of(Serial::new(row_serial))
                            && is_inside_bound(serial, Serial::new(first))
                    );
                }
                Judgment::Same => assert_eq!(serial, row_serial),
                Judgment::Stop(stop) => {
                    // A stop of the bound only where the candidate passes it, or where W plus 1
                    // does: never where a move had room.
                    assert_eq!(stop, WitnessStop::Bound);
                    let serial = Serial::new(serial);
                    let past = serial.is_ahead_of(Serial::new(row_serial))
                        && !is_inside_bound(serial, Serial::new(first));
                    assert!(
                        past || !is_inside_bound(
                            Serial::new(row_serial.wrapping_add(1)),
                            Serial::new(first)
                        ),
                        "{row:?} {serial} stops"
                    );
                }
            }
        }
        assert!(reasons.iter().all(|count| *count > 0), "{reasons:?}");
    }

    /// Whether `steps` move a journal from `c` to `n`: at least one step, each ahead of the one
    /// before it, the first ahead of `c`, and the last at `n`.
    fn replays(c: u32, n: u32, steps: &[Serial]) -> bool {
        let mut before = Serial::new(c);
        for step in steps {
            if !step.is_ahead_of(before) {
                return false;
            }
            before = *step;
        }
        !steps.is_empty() && before == n
    }

    fn planned(c: u32, to: u32) -> Vec<u32> {
        let plan = MovePlan::new(Serial::new(c), Serial::new(to)).unwrap();
        plan.steps().iter().map(|step| step.value()).collect()
    }

    /// The steps of a plan, written by hand. One step where N is ahead of C, the wrap and a step of
    /// 2^31 - 1 included, and no plan where C is N. Two steps from one past the longest step to two
    /// longest steps, the first of them the longest. Three steps for one less than the circle: N +
    /// 2^31, N - 1 and N. The case F = W = 0, C = 2^31 and N = 2^31 - 1.
    #[test]
    fn a_plan_takes_one_two_or_three_steps() {
        assert_eq!(planned(10, 20), [20]);
        assert_eq!(planned(u32::MAX, 5), [5]);
        assert_eq!(MovePlan::new(Serial::new(7), Serial::new(7)), None);
        assert_eq!(planned(0, 2_147_483_647), [2_147_483_647]);
        assert_eq!(planned(0, 2_147_483_648), [2_147_483_647, 2_147_483_648]);
        assert_eq!(planned(0, 4_294_967_294), [2_147_483_647, 4_294_967_294]);
        assert_eq!(planned(5, 4), [2_147_483_652, 3, 4]);
        assert_eq!(
            planned(2_147_483_648, 2_147_483_647),
            [4_294_967_295, 2_147_483_646, 2_147_483_647]
        );
    }

    /// What the next start judges where a crash left a whole prefix of a move: the zone serves the
    /// last whole step, and the row is the row before the move, because a move writes its row after
    /// its append. The expected judgments are written by hand. Two steps, from C = 2^31 + 1000 past
    /// F = W = 1000 to N = 1001: C and the first step 999 move past the row, and the whole group is
    /// ahead of it. Three steps need W = F and N = F + 2^31 - 1, with C = N + 1: from F = 2^31, C =
    /// 0 and the first step F - 1 move past the row, and the second step N - 1 and the whole group
    /// are ahead of it inside the bound. No state of a crash stops at the bound.
    #[test]
    fn a_prefix_of_a_move_judges_against_the_row_before_it() {
        assert_eq!(planned(2_147_484_648, 1001), [999, 1001]);
        let row = served(1000, 1000);
        assert_eq!(
            judged(&row, 2_147_484_648),
            moved(1001, MoveReason::Undefined)
        );
        assert_eq!(judged(&row, 999), moved(1001, MoveReason::Behind));
        assert_eq!(judged(&row, 1001), Judgment::Ahead);

        assert_eq!(
            planned(0, 4_294_967_295),
            [2_147_483_647, 4_294_967_294, 4_294_967_295]
        );
        let row = served(HALF, HALF);
        assert_eq!(judged(&row, 0), moved(2_147_483_649, MoveReason::Undefined));
        assert_eq!(
            judged(&row, 2_147_483_647),
            moved(2_147_483_649, MoveReason::Behind)
        );
        assert_eq!(judged(&row, 4_294_967_294), Judgment::Ahead);
        assert_eq!(judged(&row, 4_294_967_295), Judgment::Ahead);
    }

    /// The zone of `home.arpa` at `serial`, with a lifetime of the SOA of its own.
    fn home(serial: u32) -> crate::Zone {
        crate::Zone::read(
            crate::ZoneId::new("home-arpa").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            &format!(
                "$TTL 300\n@ 900 IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
                 ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\n"
            ),
        )
        .unwrap()
    }

    /// The steps of a move of three steps, from 1 to 0, each a change of the SOA alone, and their
    /// replay gives the zone that its file gives at 0, with the same digest: only the serial
    /// moved, the lifetime of the SOA and every other record kept. The control: the replay of the
    /// first step alone gives another digest, that of the file at 2^31.
    #[test]
    fn the_steps_of_a_move_change_the_serial_of_the_zone_alone() {
        let zone = home(1);
        let plan = MovePlan::new(Serial::new(1), Serial::new(0)).unwrap();
        let steps = zone.serial_steps(&plan);
        let serials: Vec<(u32, u32)> = steps
            .iter()
            .map(|step| (step.before.value(), step.after.value()))
            .collect();
        assert_eq!(
            serials,
            [
                (1, 2_147_483_648),
                (2_147_483_648, 4_294_967_295),
                (4_294_967_295, 0)
            ]
        );
        let replay = |steps: &[MoveStep]| {
            steps
                .iter()
                .enumerate()
                .try_fold(zone.clone(), |zone, (at, step)| {
                    let transaction = crate::journal::Transaction::change(
                        u64::try_from(at).unwrap() + 1,
                        (step.before, step.after),
                        1_791_374_400,
                        [7; 16],
                        &step.change,
                    )
                    .unwrap();
                    zone.replay(&transaction)
                })
                .unwrap()
        };
        let moved = replay(&steps);
        assert_eq!(moved.soa().serial, 0);
        assert_eq!(moved.digest(), home(0).digest());
        let first = replay(&steps[..1]);
        assert_eq!(first.digest(), home(2_147_483_648).digest());
        assert_ne!(first.digest(), moved.digest());
    }

    /// Over seeded pairs of C and N, the edges of the circle included: every plan replays, takes one
    /// step exactly where one step replays, and leaves each step before the last behind N or
    /// exactly 2^31 from it. The control: a plan of the first step past C, `c + 1`, fails that rule
    /// in cases of two steps, so the rule is no property of every plan that replays.
    #[test]
    fn every_plan_replays_and_each_prefix_lies_behind_its_target() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let behind = |step: u32, n: u32| {
            let gap = n.wrapping_sub(step);
            gap != 0 && gap <= HALF
        };
        let (mut counts, mut short_fails) = ([0usize; 3], 0usize);
        for _ in 0..300_000 {
            let c = (draw() >> 32) as u32;
            let near = (draw() % 5) as u32;
            let n = match draw() % 6 {
                0 => (draw() >> 32) as u32,
                1 => c.wrapping_add(HALF).wrapping_add(near).wrapping_sub(2),
                2 => c.wrapping_sub(1 + near),
                3 => c.wrapping_add(near),
                4 => c.wrapping_add(HALF - 1 - near),
                _ => c.wrapping_sub(HALF - 1 - near),
            };
            let Some(plan) = MovePlan::new(Serial::new(c), Serial::new(n)) else {
                assert_eq!(c, n);
                continue;
            };
            let steps = plan.steps();
            assert!(replays(c, n, steps), "{c} to {n}: {steps:?}");
            assert_eq!(
                steps.len() == 1,
                Serial::new(n).is_ahead_of(Serial::new(c)),
                "{c} to {n}: {steps:?}"
            );
            counts[steps.len() - 1] += 1;
            for step in &steps[..steps.len() - 1] {
                assert!(behind(step.value(), n), "{c} to {n}: {steps:?}");
            }
            if steps.len() == 2 {
                short_fails += usize::from(!behind(c.wrapping_add(1), n));
            }
        }
        assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
        assert!(
            short_fails > 1_000,
            "a first step of one fails: {short_fails}"
        );
    }

    /// The SOA record of `home(serial)` with other fields: a lifetime of `ttl` and a refresh of
    /// `refresh`.
    fn soa_record(serial: u32, ttl: u32, refresh: u32) -> dns_proto::Record<'static> {
        dns_proto::Record::new(
            dns_proto::Name::from_text("home.arpa").unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(ttl).unwrap(),
            dns_proto::RData::Soa(dns_proto::Soa {
                serial: Serial::new(serial),
                refresh,
                ..home(serial).soa().clone()
            }),
        )
    }

    /// The A record of `owner` in `home.arpa` with a lifetime of 60.
    fn a_record(owner: &str, last: u8) -> dns_proto::Record<'static> {
        dns_proto::Record::new(
            dns_proto::Name::from_text(&format!("{owner}.home.arpa")).unwrap(),
            dns_proto::Class::IN,
            dns_proto::Ttl::new(60).unwrap(),
            dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    /// The change `change` of `before`, as a writer of the journal holds it: the zone after is its
    /// replay. The serial after is that of the SOA it adds, or the serial of `before`.
    fn applied(before: &crate::Zone, change: crate::Change) -> crate::Applied {
        let after = change
            .added
            .iter()
            .find_map(|record| match &record.rdata {
                dns_proto::RData::Soa(soa) => Some(soa.serial),
                _ => None,
            })
            .unwrap_or(before.soa().serial);
        let transaction = crate::journal::Transaction::change(
            1,
            (before.soa().serial, after),
            0,
            [0; 16],
            &change,
        )
        .unwrap();
        crate::Applied {
            zone: before.replay(&transaction).unwrap(),
            change,
        }
    }

    /// The zone that the frame of `moved` gives where the start replays it onto `before`.
    fn replayed(before: &crate::Zone, moved: &crate::Applied) -> crate::Zone {
        let transaction = crate::journal::Transaction::change(
            9,
            (before.soa().serial, moved.zone.soa().serial),
            1_791_374_400,
            [7; 16],
            &moved.change,
        )
        .unwrap();
        before.replay(&transaction).unwrap()
    }

    /// An update of `home.arpa` at 10 adds `nas` and moves the serial to 11. Moved to 15, it
    /// serves 15 with `nas`, as the file at 15 with `nas` does, and the frame of its change
    /// replays to the same zone. The change removes the SOA at 10 and adds it at 15. The control:
    /// a move to its own serial, 11, gives the change as it was.
    #[test]
    fn a_change_takes_the_serial_of_its_move_and_replays() {
        let before = home(10);
        let change = crate::Change {
            removed: vec![soa_record(10, 900, 3600)],
            added: vec![soa_record(11, 900, 3600), a_record("nas", 5)],
            ..crate::Change::default()
        };
        let moved = applied(&before, change.clone())
            .with_serial(&before, Serial::new(15))
            .unwrap();
        assert_eq!(moved.zone.soa().serial, 15);
        let file = crate::Zone::read(
            crate::ZoneId::new("home-arpa").unwrap(),
            dns_proto::Name::from_text("home.arpa").unwrap(),
            "$TTL 300\n@ 900 IN SOA ns admin 15 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\nwww 60 IN A 192.0.2.80\nnas 60 IN A 192.0.2.5\n",
        )
        .unwrap();
        assert_eq!(moved.zone.digest(), file.digest());
        assert_eq!(moved.change.removed, [soa_record(10, 900, 3600)]);
        assert_eq!(
            moved.change.added,
            [soa_record(15, 900, 3600), a_record("nas", 5)]
        );
        assert_eq!(replayed(&before, &moved).digest(), moved.zone.digest());
        let update = applied(&before, change.clone());
        let digest = update.zone.digest();
        let unmoved = update.with_serial(&before, Serial::new(11)).unwrap();
        assert_eq!(unmoved.change, change);
        assert_eq!(unmoved.zone.digest(), digest);
    }

    /// An update that sends its own SOA, with a refresh of 7200 and a lifetime of 1200 at serial 12,
    /// keeps both under a move to 20. The control: the zone before holds a refresh of 3600 and a
    /// lifetime of 900, so a move that took the fields of the zone before would serve those.
    #[test]
    fn a_sent_soa_keeps_its_fields_under_a_moved_serial() {
        let before = home(10);
        let update = applied(
            &before,
            crate::Change {
                removed: vec![soa_record(10, 900, 3600)],
                added: vec![soa_record(12, 1200, 7200)],
                ..crate::Change::default()
            },
        );
        let moved = update.with_serial(&before, Serial::new(20)).unwrap();
        assert_eq!(moved.change.added, [soa_record(20, 1200, 7200)]);
        assert_eq!(moved.zone.soa().refresh, 7200);
        assert_eq!(before.soa().refresh, 3600);
        assert_eq!(replayed(&before, &moved).digest(), moved.zone.digest());
    }

    /// A change that holds no SOA gains the SOA of the zone before in its removals and the moved
    /// SOA in its adds, and serves the file at the moved serial. The control: a change that holds
    /// the SOA keeps one removal of it (`a_change_takes_the_serial_of_its_move_and_replays`).
    #[test]
    fn a_change_with_no_soa_gains_one_when_its_serial_moves() {
        let before = home(10);
        let unchanged = crate::Applied {
            zone: before.clone(),
            change: crate::Change::default(),
        };
        let moved = unchanged.with_serial(&before, Serial::new(11)).unwrap();
        assert_eq!(moved.change.removed, [soa_record(10, 900, 3600)]);
        assert_eq!(moved.change.added, [soa_record(11, 900, 3600)]);
        assert_eq!(moved.zone.digest(), home(11).digest());
        assert_eq!(replayed(&before, &moved).digest(), moved.zone.digest());
    }

    /// A serial that is not ahead of the zone before cannot replay: 9, and 10 + 2^31, are
    /// `Unreplayable` at the SOA of the apex. The control: 10 + 2^31 - 1 is ahead, and is taken.
    #[test]
    fn a_move_that_is_not_ahead_of_the_zone_before_is_unreplayable() {
        let before = home(10);
        let update = || {
            applied(
                &before,
                crate::Change {
                    removed: vec![soa_record(10, 900, 3600)],
                    added: vec![soa_record(11, 900, 3600)],
                    ..crate::Change::default()
                },
            )
        };
        for serial in [9, 10 + HALF] {
            match update().with_serial(&before, Serial::new(serial)) {
                Err(crate::UpdateError::Unreplayable { name, rtype }) => {
                    assert_eq!(name, dns_proto::Name::from_text("home.arpa").unwrap());
                    assert_eq!(rtype, dns_proto::RecordType::SOA);
                }
                other => panic!("{serial}: {other:?}"),
            }
        }
        let last = update()
            .with_serial(&before, Serial::new(10 + HALF - 1))
            .unwrap();
        assert_eq!(last.zone.soa().serial, 10 + HALF - 1);
    }

    /// A change that turns `www` off keeps it in its records turned off through a move. The
    /// control: the same change unmoved turns it off too, at its own serial.
    #[test]
    fn a_record_turned_off_stays_off_through_a_move() {
        let before = home(10);
        let update = applied(
            &before,
            crate::Change {
                removed: vec![soa_record(10, 900, 3600), a_record("www", 80)],
                added: vec![soa_record(11, 900, 3600)],
                off_added: vec![a_record("www", 80)],
                ..crate::Change::default()
            },
        );
        assert_eq!(update.zone.turned_off(), [a_record("www", 80)]);
        let moved = update.with_serial(&before, Serial::new(13)).unwrap();
        assert_eq!(moved.change.off_added, [a_record("www", 80)]);
        assert_eq!(moved.zone.turned_off(), [a_record("www", 80)]);
        assert_eq!(moved.zone.soa().serial, 13);
        assert_eq!(replayed(&before, &moved).digest(), moved.zone.digest());
    }

    /// Over a seeded sample of targets, near the zone before and near one step from it, for an
    /// add, a delete and a sent SOA: a target ahead of the zone before is served by the moved zone,
    /// and the frame of the moved change replays to it; any other target is refused. Each side
    /// turns up.
    #[test]
    fn every_move_of_a_change_replays_to_the_moved_zone() {
        let before = home(4_294_967_290);
        let c = before.soa().serial;
        let soa = |serial| soa_record(serial, 900, 3600);
        let changes = [
            crate::Change {
                removed: vec![soa(c.value())],
                added: vec![soa(c.plus(1).value()), a_record("nas", 5)],
                ..crate::Change::default()
            },
            crate::Change {
                removed: vec![soa(c.value()), a_record("www", 80)],
                added: vec![soa(c.plus(1).value())],
                ..crate::Change::default()
            },
            crate::Change {
                removed: vec![soa(c.value())],
                added: vec![soa_record(c.plus(3).value(), 1200, 7200)],
                ..crate::Change::default()
            },
        ];
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut counts = [0usize; 2];
        for _ in 0..600 {
            let near = (draw() % 4) as u32;
            let target = match draw() % 4 {
                0 => Serial::new((draw() >> 32) as u32),
                1 => c.plus(near),
                2 => c.plus(HALF - 2).plus(near),
                _ => c.minus(near),
            };
            for change in &changes {
                match applied(&before, change.clone()).with_serial(&before, target) {
                    Ok(moved) => {
                        assert!(target.is_ahead_of(c), "{target}");
                        assert_eq!(moved.zone.soa().serial, target);
                        assert_eq!(replayed(&before, &moved).digest(), moved.zone.digest());
                        counts[0] += 1;
                    }
                    Err(_) => {
                        assert!(!target.is_ahead_of(c), "{target}");
                        counts[1] += 1;
                    }
                }
            }
        }
        assert!(counts.iter().all(|count| *count > 0), "{counts:?}");
    }

    /// `thaw_reaches` holds exactly where a thaw from H reaches past the row in one frame once a
    /// reset makes F the serial of the row: `thaw_to` after the reset gives a serial. Over the hand
    /// edges of W - H, the three values with no such serial and their neighbours, across the wrap of
    /// 2^32, and over a seeded sample. Break: leave 2^31 + 1 out of the three, and its edge fails.
    #[test]
    fn a_thaw_reaches_past_the_row_in_one_frame_after_a_reset_exactly_where_it_says() {
        let after_reset = |head: u32, witness: u32| {
            served(witness, witness)
                .thaw_to(Serial::new(head), Serial::new(witness.wrapping_add(1)))
                .is_ok()
        };
        for head in [0_u32, 7, HALF, 4_294_967_290] {
            for (distance, reaches) in [
                (0_u32, true),
                (HALF - 2, true),
                (HALF - 1, false),
                (HALF, false),
                (HALF + 1, false),
                (HALF + 2, true),
                (u32::MAX, true),
            ] {
                let witness = head.wrapping_add(distance);
                assert_eq!(
                    thaw_reaches(Serial::new(head), Serial::new(witness)),
                    reaches,
                    "{head} {distance}"
                );
                assert_eq!(after_reset(head, witness), reaches, "{head} {distance}");
            }
        }
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut draw = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..100_000 {
            let head = (draw() >> 32) as u32;
            let distance = match draw() % 2 {
                0 => (draw() >> 32) as u32,
                _ => HALF.wrapping_add((draw() % 7) as u32).wrapping_sub(3),
            };
            let witness = head.wrapping_add(distance);
            assert_eq!(
                thaw_reaches(Serial::new(head), Serial::new(witness)),
                after_reset(head, witness),
                "{head} {witness}"
            );
        }
    }
}
