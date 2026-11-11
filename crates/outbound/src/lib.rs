//! The connection of the requests that the server makes for itself: direct, or through an HTTP or
//! SOCKS5 proxy (`11-console-parity/08-outbound-proxy.md`, ADR-346).
//!
//! [`connect`] gives a [`Stream`] over a socket that the caller opens, and looks up no name. Its
//! one error is [`Problem`], which a [`Refusal`] carries with the proxy and the destination.
//! [`socks`] is the codec of SOCKS5, and [`http`] the reader of the head of the answer of an HTTP
//! proxy, both with no IO. `connect` speaks HTTP `CONNECT` from task 6c of that file, and until
//! then a route through an HTTP proxy is refused before any socket opens.

mod connect;
pub mod http;
mod problem;
pub mod socks;
mod stream;

pub use connect::{Credential, connect};
pub use problem::{IoFact, Problem, Refusal, Stage};
pub use stream::Stream;
