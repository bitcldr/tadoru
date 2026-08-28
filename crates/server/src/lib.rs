//! Transport adapters: UDP and TCP now; DoT/DoH/DoQ in phase 08.
//!
//! Adapters read bytes from a socket, call `pipeline::DnsService`, and write
//! the response back. No DNS logic lives here.
//! See docs/01-wire-format-and-transports/05-udp-transport.md and 06-tcp-transport.md.
