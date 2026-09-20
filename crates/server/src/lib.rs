//! Transport adapters: UDP and TCP now, DoT, DoH, and DoQ in phase 08.
//!
//! An adapter reads bytes from a socket, calls `pipeline::DnsService`, and writes
//! the answer back. No DNS logic lives here. What differs between transports is
//! framing, timeouts, and how many messages share a connection.
//!
//! See `docs/01-wire-format-and-transports/05-udp-transport.md` and
//! `06-tcp-transport.md`.

pub mod tcp;
#[cfg(test)]
mod testing;
pub mod udp;
