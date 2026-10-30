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
