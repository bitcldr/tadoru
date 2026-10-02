//! The DNS over HTTPS transport (DoH).
//!
//! A DoH request is an HTTP request whose body or URL carries one DNS message (RFC 8484). The
//! checks of one request are in [`request`], a pure function a fuzz target reaches. The listener
//! that accepts a connection and serves HTTP on it comes with the next task of
//! `docs/08-encrypted-transports/02-doh.md`.

pub mod request;
