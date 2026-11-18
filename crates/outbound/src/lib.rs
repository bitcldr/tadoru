//! The connection of the requests that the server makes for itself: direct, or through an HTTP or
//! SOCKS5 proxy (`11-console-parity/08-outbound-proxy.md`, ADR-346).
//!
//! [`connect`] gives a [`Stream`] over a socket that the caller opens, and looks up no name. Its
//! one error is [`Problem`], which a [`Refusal`] carries with the proxy and the destination.
//! [`socks`] is the codec of SOCKS5, and [`http`] the request of an HTTP proxy and the reader of
//! the head of its answer, both with no IO.

mod connect;
pub mod http;
mod problem;
pub mod socks;
mod stream;

pub use connect::{Credential, connect, connect_gated};
pub use problem::{IoFact, Problem, Refusal, Stage};
pub use stream::Stream;
