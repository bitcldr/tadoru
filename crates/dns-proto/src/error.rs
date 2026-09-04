//! Parse and build errors. Never panics on network input.

use thiserror::Error;

/// Everything that can go wrong reading or writing DNS wire data.
///
/// Variants carry the byte offset so a fuzz finding points at the exact spot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    /// The buffer ended before a field was complete.
    #[error(
        "unexpected end of message at offset {offset}: needed {needed} bytes, {available} available"
    )]
    UnexpectedEnd {
        offset: usize,
        needed: usize,
        available: usize,
    },

    /// A label claimed more than the 63 bytes allowed by RFC 1035
    /// section 2.3.4.
    #[error("label at offset {offset} is {len} bytes, maximum is 63")]
    LabelTooLong { offset: usize, len: usize },

    /// The name exceeded 255 bytes once decompressed. Checked while
    /// decompressing, not after, so a small packet cannot expand without bound.
    #[error("name starting at offset {offset} exceeds 255 bytes when decompressed")]
    NameTooLong { offset: usize },

    /// A compression pointer aimed at or past its own position. Legitimate
    /// encoders only point backwards, and allowing forward pointers permits
    /// loops (RFC 1035 section 4.1.4).
    #[error("compression pointer at offset {offset} points forward to {target}")]
    ForwardPointer { offset: usize, target: usize },

    /// A compression pointer aimed outside the message.
    #[error(
        "compression pointer at offset {offset} points to {target}, past the end of the message"
    )]
    PointerOutOfRange { offset: usize, target: usize },

    /// More pointer jumps than any real message needs. Backwards-only pointers
    /// already make loops impossible; this is a second bound.
    #[error("name starting at offset {offset} follows more than {limit} compression pointers")]
    TooManyPointerJumps { offset: usize, limit: usize },

    /// The two high bits of a length byte were 01 or 10, which RFC 1035
    /// section 4.1.4 reserves and never defined.
    #[error("reserved label type {byte:#04x} at offset {offset}")]
    ReservedLabelType { offset: usize, byte: u8 },

    /// A record carried a type that may only appear in a question: AXFR, IXFR,
    /// MAILA, MAILB, or ANY (RFC 1035 section 3.2.3).
    #[error("type {rtype} at offset {offset} may only appear in a question, not as a record")]
    QuestionOnlyRecordType {
        offset: usize,
        rtype: crate::RecordType,
    },

    /// A record's payload did not fit the 16-bit RDLENGTH field. Only reachable
    /// for a record built in memory, since a parsed one came from a length that
    /// already fitted.
    #[error("RDATA is {len} bytes, which does not fit the 16-bit RDLENGTH field")]
    RdataTooLong { len: usize },

    /// A section held more entries than the 16-bit count field can express. Only
    /// reachable for a message built in memory, since a parsed one came from a
    /// count that already fitted.
    #[error("{section} section holds {len} entries, which does not fit its 16-bit count field")]
    SectionTooLong { section: Section, len: usize },

    /// Bytes remained after the last counted section. UDP and TCP both deliver an
    /// exact message boundary, so a trailing tail means the sender and we disagree
    /// about the message's shape. Accepting it silently is how two implementations
    /// come to read the same bytes differently.
    #[error("{len} bytes remain after the last section, starting at offset {offset}")]
    TrailingBytes { offset: usize, len: usize },

    /// The four section counts promise more entries than the message could hold
    /// even if every one were minimal. Checked before parsing anything, so a
    /// packet cannot make us do work proportional to a claim it cannot back.
    #[error("counts promise at least {needed} bytes of sections but only {available} remain")]
    ImpossibleCounts { needed: usize, available: usize },

    /// A serialized message exceeded the 65535 bytes a DNS message can occupy.
    /// Reachable because decompressing names on write makes a message longer than
    /// it arrived.
    #[error("serialized message is {len} bytes, over the 65535 byte limit")]
    MessageTooLong { len: usize },

    /// An OPT pseudo-record turned up where a resource record belongs. EDNS is
    /// message metadata, so it may appear only once, only in the additional
    /// section, and `Message` lifts it out rather than storing it as a record.
    #[error("OPT pseudo-record at offset {offset} is not a resource record")]
    MisplacedOptRecord { offset: usize },

    /// More than one OPT record. RFC 6891 section 6.1.1 allows exactly one.
    #[error("second OPT record at offset {offset}; a message may carry only one")]
    MultipleOptRecords { offset: usize },

    /// An OPT record's owner name was not the root (RFC 6891 section 6.1.2).
    #[error("OPT record at offset {offset} has an owner name other than the root")]
    OptOwnerNameNotRoot { offset: usize },

    /// An EDNS option's length ran past the end of the OPT record's data.
    #[error("malformed EDNS option at offset {offset}")]
    MalformedEdnsOption { offset: usize },

    /// A response code above 15 needs an OPT record to carry its upper bits.
    /// Writing one without an OPT record would truncate it into a different,
    /// valid-looking code, so it is refused instead.
    #[error("response code {rcode} needs an OPT record to carry its upper bits")]
    ExtendedRcodeWithoutOpt { rcode: u16 },

    /// The record's fields did not fill its declared RDLENGTH exactly. Trailing
    /// bytes are as much of a problem as missing ones: they mean we and the
    /// sender disagree about the record's shape, so anything we parsed from it
    /// is suspect.
    #[error("RDATA at offset {offset} declared {declared} bytes but its fields used {used}")]
    RdataLengthMismatch {
        offset: usize,
        declared: usize,
        used: usize,
    },
}

/// Which of a message's four sections an error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Question,
    Answer,
    Authority,
    Additional,
}

impl core::fmt::Display for Section {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Question => "question",
            Self::Answer => "answer",
            Self::Authority => "authority",
            Self::Additional => "additional",
        })
    }
}
