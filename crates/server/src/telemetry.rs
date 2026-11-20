//! Metric names of the transports that this crate counts on its own, beside the ones of
//! `pipeline::telemetry`.
//!
//! Same rules as the other telemetry modules: a name reads `dns_<subsystem>_<name>_<unit>`, a
//! counter ends in `_total`, and the `dns_` prefix names the domain rather than this program.

/// TLS sessions that the store of DoT or DoH holds, by `transport`, `tls` or `https`, and by
/// `part`, `new` or `resumed` (ADR-305). It shows the store of the configuration that serves: the
/// binary marks it when it puts the configuration in its slot and once its recorder runs, a store
/// that a preflight built or a reload replaced sets nothing, and a clear of the certificate, or a
/// revision that drops it, sets 0.
/// The store sets it at each call that changes a count, so a quiet store shows what it held at its
/// last call, entries that ended since included.
pub const TLS_SESSIONS_STORED: &str = "dns_tls_sessions_stored";

/// New ticket keys of DoQ and DoH3 that could not be made (ADR-305). DoQ and DoH3 of one
/// certificate share their keys, so the count has no label. Until a key is made, new connections
/// get no ticket and the next connection of each client makes a full handshake. A key needs random
/// octets from the system, so a count here is a machine that cannot give them.
pub const QUIC_TICKET_KEY_FAILURES: &str = "dns_quic_ticket_key_failures_total";

/// QUIC connections of DoQ and DoH3 that hold a place of their budget now: open, in their
/// handshake, closed but not yet dropped by quinn, three probe timeouts after their close, or held
/// by a task of the server that has not ended. It can read more than `dns_quic_connections_open`
/// (`08-encrypted-transports/03-doq.md`).
pub const QUIC_CONNECTIONS_HELD: &str = "dns_quic_connections_held";

/// The size of a buffer of the UDP sockets of a DNS listener, in bytes, by `address` and by
/// `direction`, `receive` or `send`: what the kernel gave, read back at the commit that serves an
/// address, at each that changes its buffers and when the recorder starts, in the terms of the
/// settings `udp_receive_buffer_kib` and `udp_send_buffer_kib`
/// (`11-console-parity/06-transport-settings.md`). On Linux that is half the raw value that the
/// kernel reports. An address that a revision removes keeps its last value.
pub const UDP_SOCKET_BUFFER: &str = "dns_udp_socket_buffer_bytes";
