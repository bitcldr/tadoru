//! What the health report says about discovery: the encrypted endpoints that this node names at
//! `_dns.resolver.arpa`, and why it names none where it does not
//! (`08-encrypted-transports/08-discovery-of-designated-resolvers.md`).
//!
//! The binary builds it at each revision, and the health route reads it. Plain data, because the
//! route depends on neither the pipeline nor the zones.

use std::net::IpAddr;

/// The discovery part of the health report, for one revision.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiscoveryReport {
    /// `tls_server_name`, where the node names one and advertises its endpoints. `None` leaves
    /// the object out of the report.
    pub name: Option<String>,
    /// The addresses that the local zones of the node answer for the name.
    pub local_answer: Vec<IpAddr>,
    /// The plain address of each set that the answer names. At most one.
    pub sets: Vec<IpAddr>,
    /// Why a set, a record or the whole answer is not named, one sentence each. Empty where every
    /// encrypted listener on a plain address is named.
    pub problems: Vec<String>,
}
