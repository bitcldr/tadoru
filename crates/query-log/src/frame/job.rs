//! The body of the job file of a redaction, `telemetry/redaction.pending`: one frame of its own
//! magic, so that no reader of a segment or of a month file takes it.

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
    })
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
