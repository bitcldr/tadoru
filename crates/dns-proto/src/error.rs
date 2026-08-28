//! Parse and build errors. Never panics on network input.

use thiserror::Error;

/// Everything that can go wrong reading or writing DNS wire data.
///
/// Variants carry the byte offset so a fuzz finding points at the exact spot.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtoError {
    /// The buffer ended before a field was complete.
    #[error("unexpected end of message at offset {offset}: needed {needed} bytes, {available} available")]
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
    #[error("compression pointer at offset {offset} points to {target}, past the end of the message")]
    PointerOutOfRange { offset: usize, target: usize },

    /// More pointer jumps than any real message needs. Backwards-only pointers
    /// already make loops impossible; this is a second bound.
    #[error("name starting at offset {offset} follows more than {limit} compression pointers")]
    TooManyPointerJumps { offset: usize, limit: usize },

    /// The two high bits of a length byte were 01 or 10, which RFC 1035
    /// section 4.1.4 reserves and never defined.
    #[error("reserved label type {byte:#04x} at offset {offset}")]
    ReservedLabelType { offset: usize, byte: u8 },
}
