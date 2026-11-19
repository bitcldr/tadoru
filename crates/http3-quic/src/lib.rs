//! The server side of HTTP/3 over QUIC: the traits of `h3::quic` over quinn, with bounds on what
//! `h3` holds (`11-console-parity/07-web-service.md`, task 18a, ADR-367).
//!
//! [`frames`] is the reader of the heads of frames, pure, which sees each octet of a stream of the
//! peer before `h3` does. [`Connection`] is the glue that runs it under `h3`, with the rules of a
//! request stream. [`builder`] is the builder of a server of `h3` for it.

pub mod frames;
#[cfg(feature = "glue")]
mod glue;

#[cfg(feature = "glue")]
pub use glue::{BidiStream, Connection, Opener, RecvStream, SendStream};

/// The most octets of the decoded field section of a request (RFC 9114 section 4.2.2).
#[cfg(feature = "glue")]
const FIELD_SECTION_MOST: u64 = 16 * 1024;

/// The builder of a server of `h3` on [`Connection`]: a field section of at most
/// `FIELD_SECTION_MOST` octets, and no grease. `h3` 0.0.8 drops the frame of the control
/// stream that it just read while its own grease stream waits for credit, so a peer that grants
/// three unidirectional streams would make it lose a GOAWAY (review H3-Q-007).
#[cfg(feature = "glue")]
#[must_use]
pub fn builder() -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(FIELD_SECTION_MOST)
        .send_grease(false);
    builder
}
