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
    /// How far the questions of the frames before the segment reach, at its open.
    pub bound: HeadBound,
}

/// What a head knows of the questions in the frames before its segment. The frames are those of
/// a version that the writer of the head reads: a frame of a later version counts in no build that
/// wrote such a head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadBound {
    /// No bound is known: the segment opened after a start whose read of the bound failed, a start
    /// that met a hole with no head that holds a bound, a log with no head that reads, a start with
    /// no seal that finds a file with no head, a file in `set-aside/` or a missing number that no
    /// head of `Empty` explains, a month file of a later version, or a panic, or in a run whose
    /// rollups had none to give. A head of a build before the bound of the start is `Unknown` too.
    Unknown,
    /// No frame before the segment holds a question: the first segment of a new store, or a log
    /// of segments 1 to n with no seal, no question and nothing else that names an earlier log.
    Empty,
    /// Each question of a frame before the segment that went into the count of its own hour has
    /// an hour of `hour` + 1 h at most. The writer gives the open hour of its rollups once they
    /// counted every frame. A start gives the later of the open hour after the last valid seal and
    /// the hour before the latest question past that seal, with no count. `policy` marks a bound
    /// of a run whose start took its bound from the clock, as no head held one.
    Open { hour: i64, policy: bool },
}

impl HeadBound {
    const fn code(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Empty => 1,
            Self::Open { policy: false, .. } => 2,
            Self::Open { policy: true, .. } => 3,
        }
    }

    /// Whether the bound is `Open` or `Empty`: a head that a prune keeps until a newer `Open` head
    /// is durable.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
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
    out.byte(head.bound.code());
    if let HeadBound::Open { hour, .. } = head.bound {
        out.signed(hour);
    }
    out
}

/// A head, with its bound last. A head with no bound is of the form before the bound, and is
/// refused: no store of that form runs. The hour of an `Open` bound is at the start of an hour.
/// The write of a head reads it back, so no head with another hour reaches the disk.
pub(super) fn decode_head(mut stream: In<'_>) -> Result<Head, Refusal> {
    let store = stream.array()?;
    let segment = stream.varint()?;
    let opened_at = stream.signed()?;
    let bound = match stream.byte()? {
        0 => HeadBound::Unknown,
        1 => HeadBound::Empty,
        code @ (2 | 3) => {
            let hour = stream.signed()?;
            if hour.rem_euclid(HOUR_MS) != 0 {
                return Err(stream.fault(Fault::Align));
            }
            HeadBound::Open {
                hour,
                policy: code == 3,
            }
        }
        _ => return Err(stream.fault(Fault::Code)),
    };
    stream.end()?;
    Ok(Head {
        store,
        segment,
        opened_at,
        bound,
    })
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
