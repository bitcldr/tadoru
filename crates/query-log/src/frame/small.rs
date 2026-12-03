//! The kinds of one stream: the head of a segment, a gap, a run of sampling, a mark, and the start
//! of a run of the process.

use super::wire::{In, Out};
use super::{Fault, Refusal};
use crate::OneIn;

/// The milliseconds of an hour.
pub(super) const HOUR_MS: i64 = 3_600_000;

/// The first frame of a segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    /// The id of the store: 16 random bytes, made once.
    pub store: [u8; 16],
    /// The number of the segment, which rises by one with each segment that the store opens.
    pub segment: u64,
    /// When the writer opened the segment, in milliseconds since the Unix epoch.
    pub opened_at: i64,
}

/// Why rows of a range of time are not in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapCause {
    /// A start cut a torn tail of the newest segment.
    Torn,
    /// A power cut lost a segment that its folder no longer names.
    Lost,
    /// Items dropped and were counted.
    Dropped,
}

/// A range of time whose rows are not in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gap {
    pub from_at: i64,
    pub to_at: i64,
    /// The rows that the range lost, or none where their count is not known.
    pub rows: Option<u64>,
    pub cause: GapCause,
}

/// A run of sampling: from `first_id` on, each row was kept as one question in `one_in`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    pub first_id: u64,
    pub one_in: OneIn,
}

/// A period of a month file that is not exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The UTC day that starts at this time, in milliseconds since the Unix epoch: a late question
    /// counted into it, or dropped.
    Day(i64),
    /// The whole month of the file, as a rewrite that left out a frame writes it.
    Month { year: i32, month: u8 },
}

pub(super) fn encode_head(head: &Head) -> Out {
    let mut out = Out::default();
    out.bytes(&head.store);
    out.varint(head.segment);
    out.signed(head.opened_at);
    out
}

pub(super) fn decode_head(mut stream: In<'_>) -> Result<Head, Refusal> {
    let head = Head {
        store: stream.array()?,
        segment: stream.varint()?,
        opened_at: stream.signed()?,
    };
    stream.end()?;
    Ok(head)
}

impl GapCause {
    const fn code(self) -> u8 {
        match self {
            Self::Torn => 1,
            Self::Lost => 2,
            Self::Dropped => 3,
        }
    }

    const fn of_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Torn),
            2 => Some(Self::Lost),
            3 => Some(Self::Dropped),
            _ => None,
        }
    }
}

pub(super) fn encode_gap(gap: &Gap) -> Out {
    let mut out = Out::default();
    out.signed(gap.from_at);
    out.signed(gap.to_at);
    out.some(gap.rows);
    out.byte(gap.cause.code());
    out
}

pub(super) fn decode_gap(mut stream: In<'_>) -> Result<Gap, Refusal> {
    let from_at = stream.signed()?;
    let to_at = stream.signed()?;
    if to_at < from_at {
        return Err(stream.fault(Fault::Order));
    }
    let rows = stream.some(u64::MAX - 1)?;
    let code = stream.byte()?;
    let cause = GapCause::of_code(code).ok_or_else(|| stream.fault(Fault::Code))?;
    stream.end()?;
    Ok(Gap {
        from_at,
        to_at,
        rows,
        cause,
    })
}

pub(super) fn encode_run(run: &Run) -> Out {
    let mut out = Out::default();
    out.varint(run.first_id);
    out.varint(run.one_in.get().into());
    out
}

pub(super) fn decode_run(mut stream: In<'_>) -> Result<Run, Refusal> {
    let first_id = stream.varint()?;
    let one_in = match stream.bounded(u32::MAX.into())? {
        0 => return Err(stream.fault(Fault::Bound)),
        n => OneIn::of(n as u32),
    };
    stream.end()?;
    Ok(Run { first_id, one_in })
}

/// The start of a run of the process: the first id that the run can give, and when it started.
/// The writer puts it on the disk before the run gives any id, so a start that finds it knows that
/// the ids from `first_id` on may have been given, also where no row of them reached the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Begin {
    pub first_id: u64,
    /// In milliseconds since the Unix epoch.
    pub at: i64,
}

pub(super) fn encode_begin(begin: &Begin) -> Out {
    let mut out = Out::default();
    out.varint(begin.first_id);
    out.signed(begin.at);
    out
}

/// The start of a run, whose first id is an id that a row can take: 1 or more, and below 2^53.
pub(super) fn decode_begin(mut stream: In<'_>) -> Result<Begin, Refusal> {
    let first_id = stream.varint()?;
    if first_id == 0 || first_id >= super::rows::MAX_ID {
        return Err(stream.fault(Fault::Bound));
    }
    let at = stream.signed()?;
    stream.end()?;
    Ok(Begin { first_id, at })
}

pub(super) fn encode_mark(mark: &Mark) -> Out {
    let mut out = Out::default();
    match *mark {
        Mark::Day(day) => {
            out.byte(1);
            out.signed(day);
        }
        Mark::Month { year, month } => {
            out.byte(2);
            out.signed(year.into());
            out.byte(month);
        }
    }
    out
}

pub(super) fn decode_mark(mut stream: In<'_>) -> Result<Mark, Refusal> {
    let mark = match stream.byte()? {
        1 => {
            let day = stream.signed()?;
            if day.rem_euclid(24 * HOUR_MS) != 0 {
                return Err(stream.fault(Fault::Align));
            }
            Mark::Day(day)
        }
        2 => {
            let year = i32::try_from(stream.signed()?).map_err(|_| stream.fault(Fault::Bound))?;
            let month = stream.byte()?;
            if !(1..=12).contains(&month) {
                return Err(stream.fault(Fault::Bound));
            }
            Mark::Month { year, month }
        }
        _ => return Err(stream.fault(Fault::Code)),
    };
    stream.end()?;
    Ok(mark)
}
