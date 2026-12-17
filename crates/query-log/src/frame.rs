//! The frames of the segment log of the query log and of its month files of rollups.
//!
//! Every file of the log and of the rollups is a sequence of frames. A frame is a header and a
//! body. The first 32 bytes of the header keep their place in every version of the form: the
//! magic, the kind, the version, the three lengths, the rows, the CRC and the number. So any
//! build checks the CRC of a frame of a later build, and tells a frame it cannot read from a
//! damaged one. The CRC-32 covers the whole header and the body, but for its own four bytes.
//!
//! The number of a frame is its name in its file, from 0, and a rewrite of the file keeps it. So
//! a position in the log is the number of a segment and the number of a frame in it, and no byte
//! offset.
//!
//! The body is packed with zstd. Unpacked, it is a table of streams and then the streams, one for
//! each column, so zstd sees like with like. Every count, length, index and text of a body has a
//! bound that the reader checks before it allocates. A decoded text is a slice of the unpacked
//! body, never a copy.
//!
//! [`state`] gives the four states of a frame in its file: valid, unsupported (a later version),
//! a torn tail (an append that did not finish), or corrupt. Only the end of a file can hold a torn
//! tail, and no rule of this module ever calls an unsupported frame or a frame before an intact
//! one torn.
//!
//! Each kind has its body in its own file: `rows`, `counts` (counts and seals), `lists`,
//! `trailer` (the trailer parts and the footer of a sealed segment), and `small` (head, gap, run,
//! mark and start). `wire` holds the bytes under them, `codes` the codes of the words, and `header` the
//! header.

mod codes;
mod counts;
mod header;
mod job;
mod lists;
mod rows;
mod small;
mod trailer;
mod wire;

#[cfg(test)]
mod body_tests;
#[cfg(test)]
mod bound_tests;
#[cfg(test)]
mod counts_tests;
#[cfg(test)]
pub(crate) mod decode_bound_tests;
#[cfg(test)]
mod job_tests;
#[cfg(test)]
mod rows_tests;
#[cfg(test)]
mod seeds;
#[cfg(test)]
mod state_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trailer_tests;

pub use codes::Dnssec;
pub use counts::{
    Correction, CountGroup, Counters, MAX_EARLY_PARTS, MAX_GROUPS, MAX_KEYS, MAX_RCODES, MAX_TYPES,
    Position, SEAL_UNPACKED_BYTES, Sampling, Seal, SealPart, UNKNOWN_PARTS,
};
#[cfg(any(test, fuzzing, feature = "bench-internals"))]
pub use header::crc_for;
pub use header::{BLOOM_BYTES, CRC_AT, Envelope, Header};
#[cfg(any(test, fuzzing, feature = "bench-internals"))]
pub use job::JOB_FORM;
pub use job::{
    Boundary, Cursor, DELETED_BYTES, DELETED_NAMES, Gone, JOB_ID_BITS, JOB_REQUESTS, Job, JobDue,
    JobRoom, NAME_BYTES, Next, Phase, Request, Split, WHO_BYTES,
};
#[cfg(test)]
pub(crate) use job::{GONE_HOUR_BOUND, GONE_KEPT};
pub(crate) use job::{JOB_SPLITS, SPLIT_PARTS};
pub use lists::{DailyLists, Entry, HourlyLists, List, TopLists};
pub use rows::{Client, MAX_ID, Row};
pub use small::{Begin, Gap, GapCause, Head, HeadBound, Mark, Run};
#[cfg(any(test, fuzzing, feature = "bench-internals"))]
pub use trailer::MIN_FRAME;
pub use trailer::{
    FOOTER_BYTES, Footer, IndexEntry, MAX_ENTRIES, MAX_NAME_BYTES, MAX_NAMES, MAX_PARTS,
    NAME_BLOOM_BYTES, Trailer, TrailerPart,
};

/// The version of the form that this build writes, and the latest that it reads.
pub const VERSION: u16 = 1;
/// The bytes of the header that keep their place in every version.
pub const FIXED_BYTES: usize = 32;
/// The bytes of the header of version 1.
pub const HEADER_BYTES: usize = 104;
/// The longest header of any version, so a later version can add fields.
pub const MAX_HEADER: usize = 256;
/// The longest body, packed. zstd can make a body a little larger than its input.
pub const MAX_BODY: usize = 6 << 20;
/// The longest body, unpacked.
pub const MAX_UNPACKED: usize = 5 << 20;
/// The most rows of a frame.
pub const MAX_ROWS: usize = 4096;
/// The largest window of zstd that a body can ask for.
pub const MAX_WINDOW: u64 = 4 << 20;
/// The longest frame of any version.
pub const MAX_FRAME: usize = MAX_HEADER + MAX_BODY;

/// The first four bytes of a frame: which kind of file it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Magic {
    /// `TQL1`: a frame of a segment of the log.
    Log,
    /// `TQR1`: a frame of a month file of the rollups.
    Rollups,
    /// `TQJ1`: the frame of the job file of a redaction.
    Job,
}

impl Magic {
    pub const fn bytes(self) -> [u8; 4] {
        match self {
            Self::Log => *b"TQL1",
            Self::Rollups => *b"TQR1",
            Self::Job => *b"TQJ1",
        }
    }

    pub fn of_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"TQL1" => Some(Self::Log),
            b"TQR1" => Some(Self::Rollups),
            b"TQJ1" => Some(Self::Job),
            _ => None,
        }
    }
}

/// What a frame holds. Each kind belongs to one magic, and its code is fixed for the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The first frame of a segment: the store, the number of the segment and when it opened.
    Head,
    /// The rows of one flush.
    Rows,
    /// The counts of the questions that the log keeps no row of, in a group for each hour.
    Counts,
    /// A range of time whose rows are not in the log: their count, or an unknown count.
    Gap,
    /// A run of sampling: the first id from which one question in N was kept as a row.
    Run,
    /// The top lists of an hour that closed.
    HourlyLists,
    /// A part of the trailer of a sealed segment: names of its dictionary and entries of its index.
    TrailerPart,
    /// The counters of an hour that closed, or of a run of empty hours, and the position in the
    /// log that they cover.
    Seal,
    /// The top lists of a UTC day that is past.
    DailyLists,
    /// A day or a whole month that is not exact, as a late question or a damaged frame leaves it.
    Mark,
    /// The start of a run of the process: the first id that it can give, written before it gives
    /// any.
    Start,
    /// The job of a redaction, in its own file.
    Job,
}

impl Kind {
    pub const ALL: [Self; 12] = [
        Self::Head,
        Self::Rows,
        Self::Counts,
        Self::Gap,
        Self::Run,
        Self::HourlyLists,
        Self::TrailerPart,
        Self::Seal,
        Self::DailyLists,
        Self::Mark,
        Self::Start,
        Self::Job,
    ];

    pub const fn magic(self) -> Magic {
        match self {
            Self::Head
            | Self::Rows
            | Self::Counts
            | Self::Gap
            | Self::Run
            | Self::HourlyLists
            | Self::TrailerPart
            | Self::Start => Magic::Log,
            Self::Seal | Self::DailyLists | Self::Mark => Magic::Rollups,
            Self::Job => Magic::Job,
        }
    }

    pub const fn code(self) -> u16 {
        match self {
            Self::Head => 1,
            Self::Rows => 2,
            Self::Counts => 3,
            Self::Gap => 4,
            Self::Run => 5,
            Self::HourlyLists => 6,
            Self::TrailerPart => 7,
            Self::Seal => 8,
            Self::DailyLists => 9,
            Self::Mark => 10,
            Self::Start => 11,
            Self::Job => 12,
        }
    }

    pub fn of_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }

    /// The streams of a body of this kind in version 1.
    const fn streams(self) -> u16 {
        match self {
            Self::Rows => rows::STREAMS,
            Self::Counts => counts::GROUP_STREAMS,
            Self::Seal => counts::SEAL_STREAMS,
            Self::HourlyLists | Self::DailyLists => lists::STREAMS,
            Self::TrailerPart => trailer::STREAMS,
            Self::Head | Self::Gap | Self::Run | Self::Mark | Self::Start | Self::Job => 1,
        }
    }
}

/// The body of a frame, decoded. A text borrows the unpacked body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body<'u> {
    Head(Head),
    Rows(Vec<Row<'u>>),
    Counts(Vec<CountGroup>),
    Gap(Gap),
    Run(Run),
    HourlyLists(Box<HourlyLists<'u>>),
    TrailerPart(TrailerPart<'u>),
    Seal(Box<Seal>),
    DailyLists(Box<DailyLists<'u>>),
    Mark(Mark),
    Start(Begin),
    Job(Box<Job>),
}

impl Body<'_> {
    #[cfg_attr(
        not(any(test, fuzzing, feature = "bench-internals")),
        allow(
            dead_code,
            reason = "the tests, the benches and the fuzz targets read it"
        )
    )]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Head(_) => Kind::Head,
            Self::Rows(_) => Kind::Rows,
            Self::Counts(_) => Kind::Counts,
            Self::Gap(_) => Kind::Gap,
            Self::Run(_) => Kind::Run,
            Self::HourlyLists(_) => Kind::HourlyLists,
            Self::TrailerPart(_) => Kind::TrailerPart,
            Self::Seal(_) => Kind::Seal,
            Self::DailyLists(_) => Kind::DailyLists,
            Self::Mark(_) => Kind::Mark,
            Self::Start(_) => Kind::Start,
            Self::Job(_) => Kind::Job,
        }
    }
}

/// What a frame is judged against: the frames before it in its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Before {
    /// The number of the valid frame before it in the file. Its own number must be past it.
    pub number: Option<u32>,
    /// The last id of the frame of rows before it in the log. The first id of a frame of rows
    /// must be past it.
    pub last_id: Option<u64>,
}

/// Why a frame is not valid. Each names the first rule that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the frame runs past the end of the file")]
    PastEnd,
    #[error("the frame starts with no magic of the form")]
    Magic,
    #[error("the kind {0} is no kind of the magic of the frame")]
    Kind(u16),
    #[error("the version {0} is not one that this build reads")]
    Version(u16),
    #[error("a header of {0} bytes")]
    HeaderLength(u32),
    #[error("a body of {0} bytes")]
    BodyLength(u32),
    #[error("an unpacked body of {0} bytes")]
    UnpackedLength(u32),
    #[error("{0} rows, which the kind does not hold")]
    Rows(u32),
    #[error("the CRC of the frame does not hold")]
    Crc,
    #[error("the number {number} does not follow the number {before} of the frame before it")]
    Number { number: u32, before: u32 },
    #[error("the body is not one frame of zstd")]
    Packed,
    #[error("the body asks for a window of {0} bytes of zstd")]
    Window(u64),
    #[error("the body does not unpack to its stated length")]
    Unpacked,
    #[error("the table of streams does not cover the body")]
    Table,
    #[error("stream {stream} of the body does not read: {fault}")]
    Stream { stream: u16, fault: Fault },
    #[error("a field of the header that the kind leaves at zero is not zero")]
    Zero,
    #[error("the ids of the rows do not rise by one from the first id to the last")]
    Ids,
    #[error("the first id {first} is not past the last id {before} of the rows before it")]
    FirstId { first: u64, before: u64 },
    #[error("a time of the body is outside the range of the header")]
    At,
    #[error("a time taken of the body is outside the range of the header")]
    Elapsed,
    #[error("the client bloom of the header misses a client of a row")]
    Bloom,
    #[error("the scan of the file has checked as many bytes as its budget allows")]
    Budget,
}

/// Why a stream of a body does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error("it ends inside a value")]
    Short,
    #[error("a byte is left after its last value")]
    Left,
    #[error("a varint passes 64 bits")]
    Overflow,
    #[error("a varint is not in its shortest form")]
    NotShortest,
    #[error("a value passes its bound")]
    Bound,
    #[error("an index passes the size of its dictionary")]
    Index,
    #[error("a text is not UTF-8")]
    Text,
    #[error("a code that the version does not know")]
    Code,
    #[error("the values are not in their order")]
    Order,
    #[error("a time is not at the start of its hour, day or month")]
    Align,
}

/// A frame that reads: valid, or of a later version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read<'u> {
    Valid {
        header: Header,
        body: Body<'u>,
    },
    /// The magic, the lengths and the CRC hold, and the version is later than this build reads.
    Unsupported(Envelope),
}

/// The state of the frame at a place of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State<'u> {
    Valid {
        header: Header,
        body: Body<'u>,
    },
    Unsupported(Envelope),
    /// An append that did not finish: the frame runs past the end of the file, or it and every
    /// byte after it are zeros, and no intact frame starts anywhere after it.
    TornTail,
    /// Anything else. `after` says where the next intact frame starts, if any does.
    Corrupt {
        refusal: Refusal,
        after: After,
    },
}

/// What the look ahead of a frame that is not intact found after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum After {
    /// The next intact frame starts at this place of the file.
    Frame(usize),
    /// No intact frame starts anywhere after it.
    Nothing,
    /// The look ahead ran out of its budget: nothing past the frame is known.
    Unknown,
}

/// The frame at `at` of `file`, if it reads: valid by every rule against `before`, or of a later
/// version. `unpacked` takes the unpacked body, and each text of the body borrows it.
///
/// The envelope comes first: the bounds of every version, the frame inside the file, and the
/// CRC. A later version is then unsupported, whatever its kind and its header. The rules of
/// version 1 come after.
pub fn read<'u>(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &'u mut Vec<u8>,
) -> Result<Read<'u>, Refusal> {
    read_within(file, at, before, unpacked, &mut Budget::unlimited())
}

/// [`read`], with the bytes that it checks charged to `budget`: the frame for its CRC, and its
/// unpacked length for its unpack. A frame that the budget cannot pay for is refused as
/// [`Refusal::Budget`] before its check.
pub fn read_within<'u>(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &'u mut Vec<u8>,
    budget: &mut Budget,
) -> Result<Read<'u>, Refusal> {
    match unpack_checked(file, at, before, unpacked, budget)? {
        Checked::Unsupported(envelope) => Ok(Read::Unsupported(envelope)),
        Checked::Valid(header) => decoded(header, unpacked, before),
    }
}

/// [`read`] of a frame whose header and unpacked body `wanted` takes. `Ok(None)` where it takes
/// a valid frame of version 1 that it does not want, whose body then does not decode. So a read
/// that asks for a client checks the dictionary of clients of a frame before its rows decode.
pub fn read_where<'u>(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &'u mut Vec<u8>,
    wanted: &dyn Fn(&Header, &[u8]) -> bool,
) -> Result<Option<Read<'u>>, Refusal> {
    match unpack_checked(file, at, before, unpacked, &mut Budget::unlimited())? {
        Checked::Unsupported(envelope) => Ok(Some(Read::Unsupported(envelope))),
        Checked::Valid(header) if !wanted(&header, unpacked) => Ok(None),
        Checked::Valid(header) => decoded(header, unpacked, before).map(Some),
    }
}

/// The seal frame at `at` of `file`, valid by every rule against `before`, given to `each` a part
/// at a time: its base with no correction, then each correction. The budget of the read is the
/// frame and [`SEAL_UNPACKED_BYTES`], so a header that states a larger body is refused before
/// the unpack allocates. A first pass checks every stream to its end, so a frame that fails gives
/// `each` nothing.
pub fn read_seal(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &mut Vec<u8>,
    each: &mut dyn FnMut(SealPart<'_>),
) -> Result<Header, Refusal> {
    let envelope = Envelope::parse(file.get(at..).ok_or(Refusal::PastEnd)?)?;
    let mut budget = Budget::of_bytes(envelope.frame_len().saturating_add(SEAL_UNPACKED_BYTES));
    let header = match unpack_checked(file, at, before, unpacked, &mut budget)? {
        Checked::Valid(header) if header.kind == Kind::Seal => header,
        Checked::Valid(header) => return Err(Refusal::Kind(header.kind.code())),
        Checked::Unsupported(envelope) => return Err(Refusal::Version(envelope.version)),
    };
    body_checked(&header, unpacked)?;
    counts::visit_seal(unpacked, each)?;
    Ok(header)
}

/// The CRC of a frame given in parts from its start, for a frame too large to read whole: it
/// leaves out the CRC field, as the CRC of a frame does.
pub struct PartsCrc {
    crc: wire::Crc,
    seen: usize,
}

impl std::fmt::Debug for PartsCrc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartsCrc")
            .field("seen", &self.seen)
            .finish_non_exhaustive()
    }
}

impl PartsCrc {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            crc: wire::Crc::new(),
            seen: 0,
        }
    }

    /// Add the next `bytes` of the frame.
    pub fn add(&mut self, bytes: &[u8]) {
        let (start, end) = (self.seen, self.seen + bytes.len());
        let skip = CRC_AT.clamp(start, end) - start..(CRC_AT + 4).clamp(start, end) - start;
        self.crc = self.crc.add(&bytes[..skip.start]).add(&bytes[skip.end..]);
        self.seen = end;
    }

    /// The CRC of the bytes given so far.
    #[must_use]
    pub const fn value(&self) -> u32 {
        self.crc.value()
    }
}

impl Default for PartsCrc {
    fn default() -> Self {
        Self::new()
    }
}

/// The dictionary of clients of an unpacked body of rows of `header`, by the rules of the body for
/// that stream alone: the table of streams, and each entry with its bounds.
pub fn clients_of<'u>(header: &Header, unpacked: &'u [u8]) -> Result<Vec<Client<'u>>, Refusal> {
    if header.kind != Kind::Rows || !(1..=MAX_ROWS).contains(&(header.rows as usize)) {
        return Err(Refusal::Rows(header.rows));
    }
    if unpacked.len() != header.unpacked_len as usize {
        return Err(Refusal::Unpacked);
    }
    rows::decode_clients(header, wire::split(unpacked, Kind::Rows.streams())?)
}

/// Whether a client bloom can hold a row of the client `address`. A false answer is certain.
pub fn client_bloom_holds(bloom: &[u8; BLOOM_BYTES], address: std::net::IpAddr) -> bool {
    rows::bloom_holds(bloom, address)
}

/// A frame whose envelope, CRC and header hold, with its body unpacked.
enum Checked {
    Valid(Header),
    Unsupported(Envelope),
}

/// The checks of [`read`] up to the unpack of the body: the envelope, the CRC, the version, the
/// header, the number against `before`, and the unpack into `unpacked`.
fn unpack_checked(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &mut Vec<u8>,
    budget: &mut Budget,
) -> Result<Checked, Refusal> {
    let bytes = file.get(at..).ok_or(Refusal::PastEnd)?;
    let envelope = Envelope::parse(bytes)?;
    let frame = bytes.get(..envelope.frame_len()).ok_or(Refusal::PastEnd)?;
    budget.spend(frame.len())?;
    if header::crc_of(frame, envelope.header_len as usize) != envelope.crc {
        return Err(Refusal::Crc);
    }
    if envelope.version > VERSION {
        return Ok(Checked::Unsupported(envelope));
    }
    let header = Header::parse(frame)?;
    if let Some(number) = before.number
        && header.number <= number
    {
        return Err(Refusal::Number {
            number: header.number,
            before: number,
        });
    }
    budget.spend(header.unpacked_len as usize)?;
    wire::unpack(
        &frame[HEADER_BYTES..],
        header.unpacked_len as usize,
        unpacked,
    )?;
    Ok(Checked::Valid(header))
}

/// The body of `header` from `unpacked`, and its first id against `before`.
fn decoded<'u>(header: Header, unpacked: &'u [u8], before: Before) -> Result<Read<'u>, Refusal> {
    let body = decode_body(&header, unpacked)?;
    if let (Body::Rows(_), Some(last)) = (&body, before.last_id)
        && header.first_id <= last
    {
        return Err(Refusal::FirstId {
            first: header.first_id,
            before: last,
        });
    }
    Ok(Read::Valid { header, body })
}

/// The body of `header` from its unpacked bytes, with no CRC and no zstd: every rule of the body
/// of its kind, and of the body against the header.
pub fn decode_body<'u>(header: &Header, unpacked: &'u [u8]) -> Result<Body<'u>, Refusal> {
    body_checked(header, unpacked)?;
    let kind = header.kind;
    let mut streams = wire::split(unpacked, kind.streams())?;
    Ok(match kind {
        Kind::Rows => Body::Rows(rows::decode(header, streams)?),
        Kind::Counts => Body::Counts(counts::decode_groups(streams)?),
        Kind::Seal => Body::Seal(Box::new(counts::decode_seal(streams)?)),
        Kind::HourlyLists => Body::HourlyLists(Box::new(lists::decode_hourly(streams)?)),
        Kind::DailyLists => Body::DailyLists(Box::new(lists::decode_daily(streams)?)),
        Kind::TrailerPart => Body::TrailerPart(trailer::decode_part(streams)?),
        Kind::Job => {
            let stream = streams.pop().ok_or(Refusal::Table)?;
            Body::Job(Box::new(job::decode_job(stream)?))
        }
        Kind::Head | Kind::Gap | Kind::Run | Kind::Mark | Kind::Start => {
            let stream = streams.pop().ok_or(Refusal::Table)?;
            match kind {
                Kind::Head => Body::Head(small::decode_head(stream)?),
                Kind::Gap => Body::Gap(small::decode_gap(stream)?),
                Kind::Run => Body::Run(small::decode_run(stream)?),
                Kind::Start => Body::Start(small::decode_begin(stream)?),
                _ => Body::Mark(small::decode_mark(stream)?),
            }
        }
    })
}

/// The rules of an unpacked body of `header` against the header: its length, and the rows and the
/// fields of the rows that its kind holds or leaves at zero.
fn body_checked(header: &Header, unpacked: &[u8]) -> Result<(), Refusal> {
    if header.unpacked_len as usize > MAX_UNPACKED {
        return Err(Refusal::UnpackedLength(header.unpacked_len));
    }
    if unpacked.len() != header.unpacked_len as usize {
        return Err(Refusal::Unpacked);
    }
    let kind = header.kind;
    let rows = header.rows as usize;
    match (kind, rows) {
        (Kind::Rows, 1..=MAX_ROWS) => {}
        (Kind::Rows, _) => return Err(Refusal::Rows(header.rows)),
        (_, 0) => {
            let zero = header.first_id == 0
                && header.last_id == 0
                && header.min_at == 0
                && header.max_at == 0
                && header.min_elapsed_us == 0
                && header.max_elapsed_us == 0
                && header.client_bloom == [0; BLOOM_BYTES];
            if !zero {
                return Err(Refusal::Zero);
            }
        }
        (_, _) => return Err(Refusal::Rows(header.rows)),
    }
    Ok(())
}

/// Why a body cannot be written as a frame.
#[derive(Debug, thiserror::Error)]
pub enum Unwritable {
    #[error("the frame would not read back: {0}")]
    Refused(Refusal),
    #[error("zstd did not pack the body: {0}")]
    Pack(std::io::Error),
    #[error("the frame reads back to another body")]
    Differs,
}

/// `body` as the frame of number `number`, header and body, with its CRC.
///
/// The header of a frame of rows takes its ids, its ranges and its client bloom from the rows.
/// The frame is read back before it is given, and must give `body` again. So no caller can write
/// a frame that does not read, or that reads as another body: a body past a bound, rows with ids
/// that do not rise by one, a list out of its order, or a value that its column cannot hold is
/// refused here.
pub fn write(number: u32, body: &Body<'_>) -> Result<Vec<u8>, Unwritable> {
    let (streams, mut header) = match body {
        Body::Rows(rows) => rows::encode(rows),
        Body::Counts(groups) => (counts::encode_groups(groups), Header::empty(Kind::Counts)),
        Body::Seal(seal) => (counts::encode_seal(seal), Header::empty(Kind::Seal)),
        Body::HourlyLists(lists) => (
            lists::encode_hourly(lists),
            Header::empty(Kind::HourlyLists),
        ),
        Body::DailyLists(lists) => (lists::encode_daily(lists), Header::empty(Kind::DailyLists)),
        Body::TrailerPart(part) => (trailer::encode_part(part), Header::empty(Kind::TrailerPart)),
        Body::Head(head) => (vec![small::encode_head(head)], Header::empty(Kind::Head)),
        Body::Gap(gap) => (vec![small::encode_gap(gap)], Header::empty(Kind::Gap)),
        Body::Run(run) => (vec![small::encode_run(run)], Header::empty(Kind::Run)),
        Body::Mark(mark) => (vec![small::encode_mark(mark)], Header::empty(Kind::Mark)),
        Body::Start(begin) => (vec![small::encode_begin(begin)], Header::empty(Kind::Start)),
        Body::Job(job) => (vec![job::encode_job(job)], Header::empty(Kind::Job)),
    };
    let unpacked = wire::join(&streams);
    if unpacked.len() > MAX_UNPACKED {
        return Err(Unwritable::Refused(Refusal::UnpackedLength(
            u32::try_from(unpacked.len()).unwrap_or(u32::MAX),
        )));
    }
    let packed = wire::pack(&unpacked).map_err(Unwritable::Pack)?;
    if packed.len() > MAX_BODY {
        return Err(Unwritable::Refused(Refusal::BodyLength(
            u32::try_from(packed.len()).unwrap_or(u32::MAX),
        )));
    }
    header.number = number;
    header.unpacked_len = unpacked.len() as u32;
    header.body_len = packed.len() as u32;
    let frame = header.frame(&packed);
    let mut check = Vec::new();
    match read(&frame, 0, Before::default(), &mut check) {
        Ok(Read::Valid { body: back, .. }) if back == *body => Ok(frame),
        Ok(Read::Valid { .. }) => Err(Unwritable::Differs),
        Ok(Read::Unsupported(_)) => Err(Unwritable::Refused(Refusal::Version(VERSION))),
        Err(refusal) => Err(Unwritable::Refused(refusal)),
    }
}

/// The frame of the job file of `job` with `tail` added to the end of its body, with no read back:
/// a file that a later build could write, for the tests of the tags of the job file.
#[cfg(test)]
pub(crate) fn job_frame_with_tail(job: &Job, tail: &[u8]) -> Vec<u8> {
    let mut body = job::encode_job(job);
    body.0.extend_from_slice(tail);
    let unpacked = wire::join(&[body]);
    let packed = wire::pack(&unpacked).unwrap_or_default();
    let mut header = Header::empty(Kind::Job);
    header.unpacked_len = u32::try_from(unpacked.len()).unwrap_or(u32::MAX);
    header.body_len = u32::try_from(packed.len()).unwrap_or(u32::MAX);
    header.frame(&packed)
}

/// The frame at `number` of `rows` with `edit` made to its header and streams before the pack,
/// with no read back: a frame that this build reads, for the controls of a walk of the files.
#[cfg(test)]
fn rows_frame_edited(
    number: u32,
    rows: &[Row<'_>],
    edit: impl FnOnce(&mut Header, &mut Vec<wire::Out>),
) -> Vec<u8> {
    let (mut streams, mut header) = rows::encode(rows);
    edit(&mut header, &mut streams);
    let unpacked = wire::join(&streams);
    let packed = wire::pack(&unpacked).unwrap_or_default();
    header.number = number;
    header.unpacked_len = u32::try_from(unpacked.len()).unwrap_or(u32::MAX);
    header.body_len = u32::try_from(packed.len()).unwrap_or(u32::MAX);
    header.frame(&packed)
}

/// The frame at `number` of `rows` whose dictionary of names holds `spare` too, a name that no
/// row uses: it reads, and no row of it gives the name.
#[cfg(test)]
pub(crate) fn rows_frame_with_spare_name(number: u32, rows: &[Row<'_>], spare: &str) -> Vec<u8> {
    rows_frame_edited(number, rows, |_, streams| {
        let mut names: Vec<&str> = Vec::new();
        for name in rows.iter().filter_map(|row| row.name) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names.push(spare);
        let mut dictionary = wire::Out::default();
        dictionary.varint(names.len() as u64);
        names.iter().for_each(|name| dictionary.text(name));
        streams[24] = dictionary;
    })
}

/// The frame at `number` of `rows` whose bloom of the clients in its header holds `address` too.
#[cfg(test)]
pub(crate) fn rows_frame_with_bloom_of(
    number: u32,
    rows: &[Row<'_>],
    address: std::net::IpAddr,
) -> Vec<u8> {
    rows_frame_edited(number, rows, |header, _| {
        rows::add_to_bloom_for_tests(&mut header.client_bloom, address);
    })
}

/// The body of `job` as its frame holds it unpacked, for the tests of the tags of the job file.
#[cfg(test)]
pub(crate) fn job_body(job: &Job) -> Vec<u8> {
    job::encode_job(job).0
}

impl Header {
    /// Whether a row of the client `address` can be in the frame. A false answer is certain.
    #[cfg_attr(
        not(any(test, fuzzing, feature = "bench-internals")),
        allow(
            dead_code,
            reason = "the tests, the benches and the fuzz targets read it"
        )
    )]
    pub fn client_holds(&self, address: std::net::IpAddr) -> bool {
        client_bloom_holds(&self.client_bloom, address)
    }

    /// The header of a kind that holds no row: every field of the rows at zero.
    const fn empty(kind: Kind) -> Self {
        Self {
            kind,
            body_len: 0,
            unpacked_len: 0,
            rows: 0,
            number: 0,
            first_id: 0,
            last_id: 0,
            min_at: 0,
            max_at: 0,
            min_elapsed_us: 0,
            max_elapsed_us: 0,
            client_bloom: [0; BLOOM_BYTES],
        }
    }
}

/// The bytes of the checks of a scan that do not move it forward: the CRC and the unpack of each
/// frame that does not read, and of each candidate of a look ahead.
///
/// A frame that reads costs the budget nothing, and neither does the read of a frame that a look
/// ahead found, so a file of valid frames always reads to its end, however well its bodies pack.
/// One budget serves the whole scan of a file: four times its size, and one frame of the largest
/// size. A file of the log holds a few damaged frames and false magics at most, and its scan takes
/// a small part of the budget. A file made to hold many frames that overlap uses it up, and the
/// rest of the file is then not known, so nothing of it is cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    left: usize,
    spent: usize,
}

impl Budget {
    /// The budget of the scan of `file`.
    pub const fn of_file(file: &[u8]) -> Self {
        Self::of_len(file.len())
    }

    /// The budget of the scan of a file of `len` bytes, as [`Self::of_file`] gives it.
    pub const fn of_len(len: usize) -> Self {
        Self {
            left: len.saturating_mul(4).saturating_add(MAX_FRAME),
            spent: 0,
        }
    }

    /// A budget of `bytes`, for the read of one frame within a bound of its own.
    pub const fn of_bytes(bytes: usize) -> Self {
        Self {
            left: bytes,
            spent: 0,
        }
    }

    /// No bound, for the read of one frame that a caller knows.
    pub(crate) const fn unlimited() -> Self {
        Self {
            left: usize::MAX,
            spent: 0,
        }
    }

    /// The bytes that the scan has checked so far. It never passes the budget.
    pub const fn spent(&self) -> usize {
        self.spent
    }

    /// Take `bytes` from the budget, or refuse as [`Refusal::Budget`] where it does not hold
    /// them, and leave nothing.
    pub(crate) fn spend(&mut self, bytes: usize) -> Result<(), Refusal> {
        match self.left.checked_sub(bytes) {
            Some(left) => {
                self.left = left;
                self.spent += bytes;
                Ok(())
            }
            None => {
                self.left = 0;
                Err(Refusal::Budget)
            }
        }
    }
}

/// The state of the frame at `at` of `file`, judged against `before`.
///
/// A frame that reads costs `budget` nothing. A frame that does not read is charged the work of
/// its checks, and looks ahead for the next intact frame, from the byte after its start to the end
/// of the file: a frame that reads alone, with no context. Each place that holds a magic is a
/// candidate, and each candidate is charged. Where the budget runs out, at this frame or in its
/// look ahead, the frame is corrupt as [`Refusal::Budget`] and nothing after it is known. A scan
/// stops at the end of the file: no frame starts there, and this gives a torn tail for it.
///
/// A frame that does not read is a torn tail where no intact frame follows it, and one of these
/// holds: it runs past the end of the file, it and every byte after it are zeros, or it is of its
/// full length with a CRC that fails and only zeros after it. An append that the power cut in
/// its middle leaves each of them.
pub fn state<'u>(
    file: &[u8],
    at: usize,
    before: Before,
    unpacked: &'u mut Vec<u8>,
    budget: &mut Budget,
) -> State<'u> {
    let mut work = Budget::unlimited();
    let refusal = match read_within(file, at, before, unpacked, &mut work) {
        Ok(Read::Valid { header, body }) => return State::Valid { header, body },
        Ok(Read::Unsupported(envelope)) => return State::Unsupported(envelope),
        Err(refusal) => refusal,
    };
    let unknown = State::Corrupt {
        refusal: Refusal::Budget,
        after: After::Unknown,
    };
    if budget.spend(work.spent()).is_err() {
        return unknown;
    }
    let after = look_ahead(file, at.saturating_add(1), budget);
    if after == After::Unknown {
        return unknown;
    }
    let rest = file.get(at..).unwrap_or_default();
    let zeros = |bytes: &[u8]| bytes.iter().all(|byte| *byte == 0);
    let torn = match torn_if(&refusal) {
        TornIf::Always => true,
        TornIf::ZerosAfterFrame => Envelope::parse(rest)
            .ok()
            .and_then(|envelope| rest.get(envelope.frame_len()..))
            .is_some_and(zeros),
        TornIf::ZerosFromAt => zeros(rest),
    };
    match (torn, after) {
        (true, After::Nothing) => State::TornTail,
        (_, after) => State::Corrupt { refusal, after },
    }
}

/// Which bytes make a frame that does not read for `refusal` a torn tail, where no intact frame
/// follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TornIf {
    /// None: the frame runs past the end of the file.
    Always,
    /// The bytes after the frame of its full length, whose CRC fails, are all zeros.
    ZerosAfterFrame,
    /// The bytes from the start of the frame to the end of the file are all zeros.
    ZerosFromAt,
}

/// The rule of a torn tail for a frame that `refusal` refused. A read of a whole file and a read
/// of a file a frame at a time both take it, so both judge a tail alike.
pub(crate) const fn torn_if(refusal: &Refusal) -> TornIf {
    match refusal {
        Refusal::PastEnd => TornIf::Always,
        Refusal::Crc => TornIf::ZerosAfterFrame,
        _ => TornIf::ZerosFromAt,
    }
}

/// The first place at or after `from` where an intact frame starts.
///
/// A candidate costs nothing past its magic and its envelope where its lengths do not fit the
/// file. Where they fit, it costs its length for the CRC, and its unpacked length where the CRC
/// holds, from `budget`.
pub(crate) fn look_ahead(file: &[u8], from: usize, budget: &mut Budget) -> After {
    let mut scratch = Vec::new();
    let mut place = from;
    while let Some(rest) = file.get(place..) {
        let Some(offset) = rest
            .windows(4)
            .position(|window| Magic::of_bytes(window).is_some())
        else {
            return After::Nothing;
        };
        place += offset;
        match read_within(file, place, Before::default(), &mut scratch, budget) {
            Ok(_) => return After::Frame(place),
            Err(Refusal::Budget) => return After::Unknown,
            Err(_) => place += 1,
        }
    }
    After::Nothing
}
