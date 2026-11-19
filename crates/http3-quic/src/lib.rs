//! The server side of HTTP/3 over QUIC: the traits of `h3::quic` over quinn, with bounds on what
//! `h3` holds (`11-console-parity/07-web-service.md`, task 18a, ADR-367).
//!
//! [`frames`] is the reader of the heads of frames, pure, which sees each octet of a stream of the
//! peer before `h3` does.

pub mod frames;
