//! The body of the job file of a redaction, `telemetry/redaction.pending`: one frame of its own
//! magic, so that no reader of a segment or of a month file takes it.

use super::small::HOUR_MS;
use super::wire::{In, Out};
use super::{Fault, Position, Refusal};
use crate::Column;

/// The form of the job file that this build writes and reads.
pub const JOB_FORM: u8 = 1;

/// The requests that a job, and its next job, hold at most each.
pub const JOB_REQUESTS: usize = 64;

/// The bytes of the `who` of a request, at most.
pub const WHO_BYTES: usize = 1024;

/// The names of the deleted files that a job holds at most: 256, and an item that counts the rest.
pub const DELETED_NAMES: usize = 257;

/// The bytes of a name of a deleted file, at most.
pub const NAME_BYTES: usize = 4096;

/// The bytes of all the names of deleted files of a job, at most, with the item that counts the
/// rest.
pub const DELETED_BYTES: usize = 64 * 1024;

/// The bits of the id of a job: 63, so that it fits a signed integer of the record.
pub const JOB_ID_BITS: u32 = 63;

/// The segments that a job splits at once, at most: the reserve of one roll.
pub(crate) const JOB_SPLITS: usize = 64;

/// The parts past the first of one split, at most.
pub(crate) const SPLIT_PARTS: u32 = 1024;

/// The milliseconds of a day, for the folder of the day of a split.
const DAY_MS: i64 = 24 * 3_600_000;

/// A job of a redaction, with its next job, as its file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// The id of the job, below 2^63.
    pub id: u64,
    /// When the job started, in milliseconds since the Unix epoch.
    pub started_at: i64,
    /// The requests of the job, by their number.
    pub requests: Vec<Request>,
    /// The names of the files that steps 1 and 5 deleted.
    pub deleted: Vec<String>,
    /// The line, the hour that needs a seal, and the sealed segment, once step 3 set them.
    pub boundary: Option<Boundary>,
    /// The last file that step 4 finished, with the counts of the files done.
    pub cursor: Option<Cursor>,
    /// The file that step 4 writes now, with its own counts.
    pub in_work: Option<Cursor>,
    /// The starts of the process that went on with the job from step 1.
    pub starts: u32,
    /// The job that waits for this one to end.
    pub next: Option<Next>,
    /// The room of the window of its purge, in memory mode alone. A job on the disk holds none,
    /// and its file ends after `next`, as before.
    pub room: Option<JobRoom>,
    /// The segments of step 4 that one trailer cannot hold, each with the numbers that the roll
    /// of the writer reserved for its parts past the first. A job with none ends after `room`, as
    /// before.
    pub split: Vec<Split>,
    /// The files with a number that the job deleted, or deletes next, whose input no seal can hold
    /// in full, until the rollups make each loss durable: at most [`GONE_KEPT`] entries, in the
    /// order of their numbers. A job with none ends after `split`, as before.
    pub gone: Vec<Gone>,
}

/// The entries of the gone files that a job holds at most. Past them, the two entries of the
/// largest numbers merge into one range.
pub const GONE_KEPT: usize = 64;

/// The largest size of an hour of an entry, past or before the epoch: so the hours past it, the
/// day of it and the start of the counting after it never overflow.
pub const GONE_HOUR_BOUND: i64 = (i64::MAX / 4) - (i64::MAX / 4) % HOUR_MS;

/// The files with a number that a job deleted: one file, or past [`GONE_KEPT`] entries a range of
/// numbers. A start of the rollups that meets an entry darkens the hours of its questions, and
/// marks the days of their corrections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gone {
    pub first: u64,
    pub last: u64,
    /// The least and the latest hour of a question of its frames that this build reads, each at
    /// the start of its hour, where a read found one.
    pub hours: Option<(i64, i64)>,
    /// A read of one of its files failed, or found an hour past [`GONE_HOUR_BOUND`], so a question
    /// can be past `hours`.
    pub unknown: bool,
}

impl Gone {
    /// The entry of the one file `number`.
    #[must_use]
    pub const fn of(number: u64, hours: Option<(i64, i64)>, unknown: bool) -> Self {
        Self {
            first: number,
            last: number,
            hours,
            unknown,
        }
    }

    /// The merge of `self` and `other`: the least first, the largest last, the least and the latest
    /// hours, and `unknown` where either has it.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        Self {
            first: self.first.min(other.first),
            last: self.last.max(other.last),
            hours: match (self.hours, other.hours) {
                (Some((one, two)), Some((three, four))) => Some((one.min(three), two.max(four))),
                (one, two) => one.or(two),
            },
            unknown: self.unknown || other.unknown,
        }
    }

    /// Add `entry` to `list`: it merges with each entry whose numbers meet its own, and takes its
    /// place in the order. Past [`GONE_KEPT`] entries, the two of the largest numbers merge.
    pub fn add(list: &mut Vec<Self>, entry: Self) {
        let mut merged = entry;
        list.retain(|one| {
            let meets = one.first <= merged.last && merged.first <= one.last;
            if meets {
                merged = merged.merge(*one);
            }
            !meets
        });
        let at = list.partition_point(|one| one.last < merged.first);
        list.insert(at, merged);
        while list.len() > GONE_KEPT {
            let (Some(last), Some(before)) = (list.pop(), list.pop()) else {
                break;
            };
            list.push(before.merge(last));
        }
    }

    /// Whether `hour` is an hour that an entry can hold: at the start of an hour, and within
    /// [`GONE_HOUR_BOUND`].
    #[must_use]
    pub const fn hour_fits(hour: i64) -> bool {
        hour.rem_euclid(HOUR_MS) == 0 && -GONE_HOUR_BOUND <= hour && hour <= GONE_HOUR_BOUND
    }
}

/// A segment of step 4 that one trailer cannot hold, which step 4 writes as parts: the first part
/// keeps its number, and the part `i` past it takes the number `first + i`, in the folder of the day
/// of `day` at the slot `slots[i]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split {
    pub segment: u64,
    /// The first number of the reserve, past the open segment of the roll.
    pub first: u64,
    /// The numbers of the reserve, from 1 to [`SPLIT_PARTS`].
    pub count: u32,
    /// The wall clock at the roll of the reserve, in milliseconds since the Unix epoch: the parts
    /// past the first are written at the latest 6 hours after it.
    pub rolled_at: i64,
    /// The time of the open of the segment, whose day names the folder of its parts.
    pub day: i64,
    /// The slot of each part past the first in that folder, or none before the turn that writes
    /// the parts names them. `count` slots.
    pub slots: Vec<Option<u32>>,
}

impl Split {
    /// The last number of the reserve.
    #[must_use]
    pub fn last(&self) -> u64 {
        self.first.saturating_add(u64::from(self.count) - 1)
    }
}

/// The room of the window of a purge in memory mode: P at the start of the try of the window that
/// runs or waits for its 3.8, the months of the protected files of that try, and what the tries
/// that went back, or that a restart cut, wrote into the protected files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JobRoom {
    pub before: Option<u64>,
    pub spent: u64,
    pub files: [Option<(i32, u8)>; 2],
}

/// The most index of a month that a job file holds: December of the year 9999.
const MONTH_INDEX: u64 = 9_999 * 12 + 11;

/// The index of `month`, from the year 0: 12 a year.
fn month_index((year, month): (i32, u8)) -> Option<u64> {
    let year = u64::try_from(year).ok()?;
    let index = year
        .checked_mul(12)?
        .checked_add(u64::from(month.checked_sub(1)?))?;
    (month <= 12 && index <= MONTH_INDEX).then_some(index)
}

/// The month of the index `index`.
fn month_at(index: u64) -> (i32, u8) {
    let year = i32::try_from(index / 12).unwrap_or(i32::MAX);
    let month = u8::try_from(index % 12).unwrap_or(0) + 1;
    (year, month)
}

/// The job that waits: its id and its requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Next {
    pub id: u64,
    pub requests: Vec<Request>,
}

/// One request: who asked, when, its number in its job, its column and whether it purges.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub who: String,
    pub at: i64,
    pub number: u32,
    pub column: Column,
    pub purge: bool,
}

/// The `Debug` of a request holds no identity of who asked: only the size of `who`.
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("who_bytes", &self.who.len())
            .field("at", &self.at)
            .field("number", &self.number)
            .field("column", &self.column)
            .field("purge", &self.purge)
            .finish()
    }
}

/// What step 3 set: the line `L`, the hour that still needs a seal, and the sealed segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    /// The last id that the run gave at the pause.
    pub line: u64,
    /// The open hour and the last position that the rollups counted, where that hour counted a
    /// question since its last seal.
    pub due: Option<JobDue>,
    /// The number of the segment that the job sealed.
    pub segment: u64,
}

/// The hour of a boundary that still needs a seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobDue {
    pub hour: i64,
    pub covers: Option<Position>,
}

/// Which files step 4 walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    /// The segments up to the boundary, by rising number.
    Segments,
    /// The month files, by rising year and month: `number` is `year * 12 + month - 1`.
    Months,
}

/// A file of step 4, by its phase and number, with the counts of the rows that it cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub phase: Phase,
    pub number: u64,
    pub name_rows: u64,
    pub client_rows: u64,
}

pub(super) fn encode_job(job: &Job) -> Out {
    let mut out = Out::default();
    out.byte(JOB_FORM);
    out.varint(job.id);
    out.signed(job.started_at);
    encode_requests(&mut out, &job.requests);
    out.varint(job.deleted.len() as u64);
    for name in &job.deleted {
        out.text(name);
    }
    match &job.boundary {
        None => out.byte(0),
        Some(boundary) => {
            out.byte(1);
            out.varint(boundary.line);
            out.varint(boundary.segment);
            match &boundary.due {
                None => out.byte(0),
                Some(due) => {
                    out.byte(1);
                    out.signed(due.hour);
                    encode_position(&mut out, due.covers);
                }
            }
        }
    }
    encode_cursor(&mut out, job.cursor.as_ref());
    encode_cursor(&mut out, job.in_work.as_ref());
    out.varint(job.starts.into());
    match &job.next {
        None => out.byte(0),
        Some(next) => {
            out.byte(1);
            out.varint(next.id);
            encode_requests(&mut out, &next.requests);
        }
    }
    // The room, the splits and the gone segments come last, each only where it is there and each
    // with its tag: a job file of the disk with none of them keeps its bytes.
    if let Some(room) = &job.room {
        out.byte(1);
        out.some(room.before);
        out.varint(room.spent);
        for file in room.files {
            out.some(file.and_then(month_index));
        }
    }
    if !job.split.is_empty() {
        out.byte(2);
        out.varint(job.split.len() as u64);
        for split in &job.split {
            out.varint(split.segment);
            out.varint(split.first);
            out.varint(split.count.into());
            out.signed(split.rolled_at);
            out.signed(split.day);
            for slot in &split.slots {
                out.some(slot.map(u64::from));
            }
        }
    }
    if !job.gone.is_empty() {
        out.byte(3);
        out.varint(job.gone.len() as u64);
        for gone in &job.gone {
            out.varint(gone.first);
            out.varint(gone.last);
            out.byte(u8::from(gone.hours.is_some()) | u8::from(gone.unknown) << 1);
            if let Some((least, latest)) = gone.hours {
                out.signed(least);
                out.signed(latest);
            }
        }
    }
    out
}

fn encode_requests(out: &mut Out, requests: &[Request]) {
    out.varint(requests.len() as u64);
    for request in requests {
        out.text(&request.who);
        out.signed(request.at);
        out.varint(request.number.into());
        out.byte(match request.column {
            Column::Name => 0,
            Column::Client => 1,
        });
        out.byte(u8::from(request.purge));
    }
}

fn encode_position(out: &mut Out, position: Option<Position>) {
    match position {
        None => out.byte(0),
        Some(position) => {
            out.byte(1);
            out.varint(position.segment);
            out.varint(position.frame.into());
        }
    }
}

fn encode_cursor(out: &mut Out, cursor: Option<&Cursor>) {
    match cursor {
        None => out.byte(0),
        Some(cursor) => {
            out.byte(match cursor.phase {
                Phase::Segments => 1,
                Phase::Months => 2,
            });
            out.varint(cursor.number);
            out.varint(cursor.name_rows);
            out.varint(cursor.client_rows);
        }
    }
}

/// A job of form 1, with each request, name and count in its bound.
pub(super) fn decode_job(mut stream: In<'_>) -> Result<Job, Refusal> {
    if stream.byte()? != JOB_FORM {
        return Err(stream.fault(Fault::Bound));
    }
    let id = stream.bounded((1 << JOB_ID_BITS) - 1)?;
    let started_at = stream.signed()?;
    let requests = decode_requests(&mut stream)?;
    let names = stream.count(DELETED_NAMES)?;
    let mut deleted = Vec::with_capacity(names);
    let mut bytes = 0usize;
    for _ in 0..names {
        let name = stream.text(NAME_BYTES)?;
        bytes = bytes.saturating_add(name.len());
        if bytes > DELETED_BYTES {
            return Err(stream.fault(Fault::Bound));
        }
        deleted.push(name.to_owned());
    }
    let boundary = match stream.byte()? {
        0 => None,
        1 => {
            let line = stream.varint()?;
            let segment = stream.varint()?;
            let due = match stream.byte()? {
                0 => None,
                1 => Some(JobDue {
                    hour: stream.signed()?,
                    covers: decode_position(&mut stream)?,
                }),
                _ => return Err(stream.fault(Fault::Bound)),
            };
            Some(Boundary { line, due, segment })
        }
        _ => return Err(stream.fault(Fault::Bound)),
    };
    let cursor = decode_cursor(&mut stream)?;
    let in_work = decode_cursor(&mut stream)?;
    let starts =
        u32::try_from(stream.bounded(u32::MAX.into())?).map_err(|_| stream.fault(Fault::Bound))?;
    let next = match stream.byte()? {
        0 => None,
        1 => Some(Next {
            id: stream.bounded((1 << JOB_ID_BITS) - 1)?,
            requests: decode_requests(&mut stream)?,
        }),
        _ => return Err(stream.fault(Fault::Bound)),
    };
    // The tags of the fields at the end rise, and each comes once at most.
    let mut room = None;
    let mut split = Vec::new();
    let mut gone = Vec::new();
    let mut last_tag = 0;
    while stream.left() != 0 {
        let tag = stream.byte()?;
        if tag <= last_tag {
            return Err(stream.fault(Fault::Order));
        }
        last_tag = tag;
        match tag {
            1 => {
                let before = stream.some(u64::MAX - 1)?;
                let spent = stream.varint()?;
                let mut files = [None; 2];
                for file in &mut files {
                    *file = stream.some(MONTH_INDEX)?.map(month_at);
                }
                room = Some(JobRoom {
                    before,
                    spent,
                    files,
                });
            }
            2 => split = decode_splits(&mut stream)?,
            3 => gone = decode_gone(&mut stream)?,
            _ => return Err(stream.fault(Fault::Bound)),
        }
    }
    stream.end()?;
    Ok(Job {
        id,
        started_at,
        requests,
        deleted,
        boundary,
        cursor,
        in_work,
        starts,
        next,
        room,
        split,
        gone,
    })
}

/// The gone files of a job: 1 to [`GONE_KEPT`] entries, in the order of their numbers with no two
/// that meet, each with its hours or `unknown`, and each hour in order and one that fits.
fn decode_gone(stream: &mut In<'_>) -> Result<Vec<Gone>, Refusal> {
    let count = stream.count(GONE_KEPT)?;
    if count == 0 {
        return Err(stream.fault(Fault::Bound));
    }
    let mut list: Vec<Gone> = Vec::with_capacity(count);
    for _ in 0..count {
        let first = stream.varint()?;
        let last = stream.varint()?;
        if last < first || list.last().is_some_and(|before| before.last >= first) {
            return Err(stream.fault(Fault::Order));
        }
        let flags = stream.byte()?;
        if flags == 0 || flags > 3 {
            return Err(stream.fault(Fault::Bound));
        }
        let hours = match flags & 1 {
            0 => None,
            _ => {
                let least = stream.signed()?;
                let latest = stream.signed()?;
                if latest < least {
                    return Err(stream.fault(Fault::Order));
                }
                if !Gone::hour_fits(least) || !Gone::hour_fits(latest) {
                    return Err(stream.fault(Fault::Align));
                }
                Some((least, latest))
            }
        };
        list.push(Gone {
            first,
            last,
            hours,
            unknown: flags & 2 != 0,
        });
    }
    Ok(list)
}

/// The splits of a job: 1 to [`JOB_SPLITS`], each of 1 to [`SPLIT_PARTS`] numbers past its
/// segment that overflow no number, no two of one segment, no two whose numbers meet, and no two
/// parts at one slot of one folder.
fn decode_splits(stream: &mut In<'_>) -> Result<Vec<Split>, Refusal> {
    let count = stream.count(JOB_SPLITS)?;
    if count == 0 {
        return Err(stream.fault(Fault::Bound));
    }
    let mut splits: Vec<Split> = Vec::with_capacity(count);
    let mut slots = std::collections::BTreeSet::new();
    for _ in 0..count {
        let segment = stream.varint()?;
        let first = stream.varint()?;
        let parts = u32::try_from(stream.bounded(SPLIT_PARTS.into())?)
            .map_err(|_| stream.fault(Fault::Bound))?;
        let rolled_at = stream.signed()?;
        let day = stream.signed()?;
        if parts == 0 || first <= segment || first.checked_add(u64::from(parts)).is_none() {
            return Err(stream.fault(Fault::Bound));
        }
        let mut held = Vec::with_capacity(parts as usize);
        for _ in 0..parts {
            let slot = stream
                .some(u32::MAX.into())?
                .map(|slot| u32::try_from(slot).unwrap_or(u32::MAX));
            if slot == Some(0)
                || slot.is_some_and(|slot| !slots.insert((day.div_euclid(DAY_MS), slot)))
            {
                return Err(stream.fault(Fault::Bound));
            }
            held.push(slot);
        }
        let split = Split {
            segment,
            first,
            count: parts,
            rolled_at,
            day,
            slots: held,
        };
        let meets = splits.iter().any(|other| {
            other.segment == split.segment
                || (other.first <= split.last() && split.first <= other.last())
        });
        if meets {
            return Err(stream.fault(Fault::Order));
        }
        splits.push(split);
    }
    Ok(splits)
}

fn decode_requests(stream: &mut In<'_>) -> Result<Vec<Request>, Refusal> {
    let count = stream.count(JOB_REQUESTS)?;
    let mut requests = Vec::with_capacity(count);
    for _ in 0..count {
        let who = stream.text(WHO_BYTES)?;
        if who.is_empty() {
            return Err(stream.fault(Fault::Bound));
        }
        let who = who.to_owned();
        let at = stream.signed()?;
        let number = u32::try_from(stream.bounded(u32::MAX.into())?)
            .map_err(|_| stream.fault(Fault::Bound))?;
        let column = match stream.byte()? {
            0 => Column::Name,
            1 => Column::Client,
            _ => return Err(stream.fault(Fault::Bound)),
        };
        let purge = match stream.byte()? {
            0 => false,
            1 => true,
            _ => return Err(stream.fault(Fault::Bound)),
        };
        requests.push(Request {
            who,
            at,
            number,
            column,
            purge,
        });
    }
    Ok(requests)
}

fn decode_position(stream: &mut In<'_>) -> Result<Option<Position>, Refusal> {
    match stream.byte()? {
        0 => Ok(None),
        1 => {
            let segment = stream.varint()?;
            let frame = u32::try_from(stream.bounded(u32::MAX.into())?)
                .map_err(|_| stream.fault(Fault::Bound))?;
            Ok(Some(Position { segment, frame }))
        }
        _ => Err(stream.fault(Fault::Bound)),
    }
}

fn decode_cursor(stream: &mut In<'_>) -> Result<Option<Cursor>, Refusal> {
    let phase = match stream.byte()? {
        0 => return Ok(None),
        1 => Phase::Segments,
        2 => Phase::Months,
        _ => return Err(stream.fault(Fault::Bound)),
    };
    Ok(Some(Cursor {
        phase,
        number: stream.varint()?,
        name_rows: stream.varint()?,
        client_rows: stream.varint()?,
    }))
}
