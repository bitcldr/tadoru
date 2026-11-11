//! The connection of the requests that the server makes for itself: direct, or through an HTTP or
//! SOCKS5 proxy (`11-console-parity/08-outbound-proxy.md`, ADR-346).
//!
//! Today the crate holds the codec of SOCKS5 alone, [`socks`], with no IO. The connector, which
//! opens no socket of its own and resolves no name, comes with task 6 of that file.

pub mod socks;
