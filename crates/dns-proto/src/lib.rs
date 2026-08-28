//! DNS wire format: parse and build DNS messages.
//!
//! Rules for this crate (docs/00-project/01-architecture.md):
//! - No IO, no async, no tokio. Bytes in, structures out, and back.
//! - Zero-copy where possible: parsed types borrow the packet buffer.
//! - Never panics on network input; every entry point is fuzzed.
//! - Unknown record types round-trip losslessly (RFC 3597).

// Implementation starts with docs/01-wire-format-and-transports/01-dns-message-format.md
