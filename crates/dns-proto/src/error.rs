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
}
