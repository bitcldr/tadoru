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

    /// A record carried a type that can only appear in a question: AXFR, IXFR,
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

    /// The four section counts promise more entries than the message can hold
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
    /// message metadata. It appears once, in the additional section only, and
    /// `Message` lifts it out instead of storing it as a record.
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
    /// Written without one, it truncates into a different code that looks valid.
    /// It is refused instead.
    #[error("response code {rcode} needs an OPT record to carry its upper bits")]
    ExtendedRcodeWithoutOpt { rcode: u16 },

    /// The record's fields did not fill its declared RDLENGTH exactly. Trailing
    /// bytes are as much of a problem as missing ones. They mean the sender and
    /// this parser disagree about the record's shape, which makes everything
    /// parsed from it suspect.
    #[error("RDATA at offset {offset} declared {declared} bytes but its fields used {used}")]
    RdataLengthMismatch {
        offset: usize,
        declared: usize,
        used: usize,
    },

    /// A payload kept apart from its message held a compression pointer, where it must hold the
    /// name in full. The pointer aims at the payload's own bytes, so what it reads is not the name
    /// the sender wrote. The canonical form of a DNAME is the case that meets this.
    #[error("a name at offset {offset} of a payload is compressed, and must be in full")]
    PointerInPayload { offset: usize },

    /// A Type Bit Maps field that does not read: a window of no octets or of more than 32, windows
    /// out of increasing order, or a window cut short (RFC 4034 section 4.1.2).
    #[error("the type bitmap at offset {offset} is malformed")]
    MalformedTypeBitmap { offset: usize },

    /// An UPDATE whose zone section holds other than one entry (RFC 2136 section 3.1.1).
    #[error("the zone section of an update holds {count} entries, and an update names one zone")]
    UpdateZoneCount { count: u16 },

    /// An UPDATE whose zone section asks for a type other than SOA (RFC 2136 section 3.1.1).
    #[error("the zone section of an update asks for {rtype}, and an update asks for SOA")]
    UpdateZoneType { rtype: crate::RecordType },

    /// An UPDATE whose zone section has the class ANY or NONE, which names no zone. A record of
    /// the class of the zone would then have two meanings. Not a format error: the answer is the
    /// REFUSED of a zone this server does not hold (RFC 2136 section 3.1.1 answers NOTAUTH).
    #[error("the zone section of an update has the class {class}, which names no zone")]
    UpdateZoneClass { class: crate::Class },

    /// A record of an UPDATE whose class is not the class of the zone, ANY or NONE (RFC 2136
    /// sections 3.2.5 and 3.4.1.3).
    #[error("a record of an update at offset {offset} has the class {class}, which it cannot have")]
    UpdateClass { offset: usize, class: crate::Class },

    /// A prerequisite with a lifetime other than zero (RFC 2136 section 3.2.1).
    #[error("a prerequisite at offset {offset} has a lifetime, which must be zero")]
    PrerequisiteTtl { offset: usize },

    /// A record of class ANY, or a prerequisite of class NONE, that carries data (RFC 2136
    /// sections 2.4 and 2.5.2).
    #[error("a record of an update at offset {offset} has the class {class} and carries data")]
    UpdateDataWhereNone { offset: usize, class: crate::Class },

    /// A deletion with a lifetime other than zero (RFC 2136 sections 2.5.2 to 2.5.4).
    #[error("a deletion at offset {offset} has a lifetime, which must be zero")]
    UpdateDeletionTtl { offset: usize },

    /// An add or a deletion that names a type of a question, such as AXFR, where a record belongs
    /// (RFC 2136 section 3.4.1.3).
    #[error("a record of an update at offset {offset} has the type {rtype}, which no record has")]
    UpdateMetaType {
        offset: usize,
        rtype: crate::RecordType,
    },

    /// The data of a record of an UPDATE that does not read as its type, where the type has a form
    /// of data that this crate reads. A zone holds no record its reader refuses.
    #[error("the data of a record of an update at offset {offset} does not read as {rtype}")]
    UpdateDataNotOfType {
        offset: usize,
        rtype: crate::RecordType,
    },

    /// The data of an add of an UPDATE that reads as its type and breaks a rule of it, such as a CAA
    /// with a reserved flag. A zone file refuses such data in both text forms, so a zone holds no
    /// such record.
    #[error("the {rtype} data of a record of an update at offset {offset} breaks a rule: {rule}")]
    UpdateBreaksRule {
        offset: usize,
        rtype: crate::RecordType,
        rule: &'static str,
    },

    /// An NSEC3 whose hash is empty. A hash of no bytes covers nothing (RFC 5155 section 3.2).
    #[error("the NSEC3 at offset {offset} has an empty hash")]
    EmptyNsec3Hash { offset: usize },

    /// An A6 record claimed a prefix longer than the 128 bits of an address (RFC 2874 section 3.1).
    #[error("an A6 record claims a prefix of {prefix} bits, and an address holds 128")]
    A6PrefixTooLong { prefix: u8 },

    /// A set to sign that holds no record. A signature covers one record at least (RFC 4034 section
    /// 3.1.8.1). Only reachable for a set built in memory.
    #[error("the {rtype} set to sign holds no record")]
    EmptySet { rtype: crate::RecordType },

    /// A set to sign that holds a payload of another type. Only reachable for a set built in memory.
    #[error("the {rtype} set to sign holds a record of type {found}")]
    MixedSet {
        rtype: crate::RecordType,
        found: crate::RecordType,
    },

    /// An RRSIG that covers another type than the set has (RFC 4034 section 3.1.1).
    #[error("the signature covers {covered}, and the set is of type {rtype}")]
    SignatureOfAnotherType {
        rtype: crate::RecordType,
        covered: crate::RecordType,
    },

    /// An RRSIG whose Labels field is above the label count of the owner (RFC 4034 section 3.1.3).
    #[error("the signature counts {labels} labels, and the owner of the set has {owner}")]
    SignatureLabels { labels: u8, owner: usize },

    /// An RRSIG whose Signer's Name is not the owner of the set or above it. A signer is the zone that
    /// holds the set (RFC 4034 section 3.1.7).
    #[error("the owner of the set is outside the zone of the signer")]
    SignatureOutsideZone,

    /// An RRSIG whose Labels field is below the label count of its Signer's Name. The name that was
    /// signed is then a wildcard above the zone.
    #[error("the signature counts {labels} labels, and its signer has {signer}")]
    SignatureLabelsAboveZone { labels: u8, signer: usize },

    /// The data of an SVCB or HTTPS record that does not read (RFC 9460 section 2.2).
    #[error("the service binding at offset {offset} does not read: {error}")]
    MalformedServiceBinding {
        offset: usize,
        error: crate::SvcbError,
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
