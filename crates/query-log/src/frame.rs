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
//! `header` holds the header, and `wire` the bytes under the body: the CRC, the varints, the
//! table of streams and the zstd of the body. The bodies of the kinds, the read and the write of a
//! frame, and its states in its file come with their own files.

mod header;
#[expect(
    dead_code,
    reason = "the read and the write of the frames, which call it, come next"
)]
mod wire;

#[cfg(test)]
mod tests;

pub use header::{BLOOM_BYTES, CRC_AT, Envelope, Header, crc_for};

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
}

impl Magic {
    pub const fn bytes(self) -> [u8; 4] {
        match self {
            Self::Log => *b"TQL1",
            Self::Rollups => *b"TQR1",
        }
    }

    pub fn of_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes {
            b"TQL1" => Some(Self::Log),
            b"TQR1" => Some(Self::Rollups),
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
}

impl Kind {
    pub const ALL: [Self; 10] = [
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
    ];

    pub const fn magic(self) -> Magic {
        match self {
            Self::Head
            | Self::Rows
            | Self::Counts
            | Self::Gap
            | Self::Run
            | Self::HourlyLists
            | Self::TrailerPart => Magic::Log,
            Self::Seal | Self::DailyLists | Self::Mark => Magic::Rollups,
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
        }
    }

    pub fn of_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }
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
