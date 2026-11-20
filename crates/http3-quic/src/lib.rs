//! The server side of HTTP/3 over QUIC: the traits of `h3::quic` over quinn, with bounds on what
//! `h3` holds (`11-console-parity/07-web-service.md`, task 18a, ADR-367).
//!
//! [`frames`] is the reader of the heads of frames, pure, which sees each octet of a stream of the
//! peer before `h3` does. [`head`] reads the pseudo-header fields of the head of a request before
//! `h3` folds them. [`Connection`] is the glue that runs it under `h3`, with the budget of a
//! connection and the rules of a request stream. [`DataReader`] reads the data of a request to its
//! true end. [`builder`] is the builder of a server of `h3` for it. [`tracking`] is the runtime of
//! quinn that ties a value to the driver of each connection, for the QUIC listeners of `server` and
//! `api` (task 20b).

#[cfg(feature = "glue")]
mod data;
pub mod frames;
#[cfg(feature = "glue")]
mod glue;
pub mod head;
#[cfg(feature = "tracking")]
pub mod tracking;

#[cfg(feature = "glue")]
pub use data::DataReader;
#[cfg(feature = "glue")]
pub use glue::{
    BidiStream, Connection, Limits, Opener, Progress, RecvStream, STREAK_HANDOFFS, STREAK_OCTETS,
    SendStream, Stop, Stopped, Streams, Taken,
};

/// The builder of a server of `h3` on [`Connection`]: a field section of at most
/// [`Limits::FIELD_SECTION_MOST`] octets, and no grease. `h3` 0.0.8 drops the frame of the control
/// stream that it just read while its own grease stream waits for credit, so a peer that grants
/// three unidirectional streams would make it lose a GOAWAY (review H3-Q-007).
#[cfg(feature = "glue")]
#[must_use]
pub fn builder() -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(Limits::FIELD_SECTION_MOST)
        .send_grease(false);
    builder
}
