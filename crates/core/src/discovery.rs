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
    /// `tls_server_name`, where the node names one, has an encrypted DNS listener and advertises
    /// its endpoints. `None` leaves the object out of the report.
    pub name: Option<String>,
    /// The addresses that the local zones of the node answer for the name.
    pub local_answer: Vec<IpAddr>,
    /// The plain address of each set that the answer names. At most one.
    pub sets: Vec<IpAddr>,
    /// Why a set, a record or the whole answer is not named, one sentence each. Empty where every
    /// encrypted listener on a plain address is named.
    pub problems: Vec<String>,
    /// The addresses of the plain listeners, which a client can find the server by.
    pub plain: Vec<IpAddr>,
    /// The plain address of every set, before the local answer keeps one.
    pub candidates: Vec<IpAddr>,
    /// The plain address of each named set that holds a DoT or a DoQ record. RFC 9462 section 4.3
    /// defines the opportunistic profile for those two transports, and not for DoH.
    pub opportunistic: Vec<IpAddr>,
    /// What the certificate that serves gives discovery. `None` while no certificate serves.
    pub certificate: Option<CertificateFit>,
}

/// What a client that found this server by one plain address can do, by the certificate
/// ([RFC 9462](https://datatracker.ietf.org/doc/html/rfc9462) sections 4.2 and 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upgrade {
    /// The answer names the encrypted listeners at the address, and the certificate holds the
    /// address, so the check of section 4.2 passes.
    Verified,
    /// The answer names a DoT or a DoQ listener at the address, and the certificate does not hold
    /// it. Section 4.3 applies, where a client takes it.
    Opportunistic,
    /// The answer names no listener at the address, or names DoH alone and the certificate does
    /// not hold the address. A client that asks there has nothing it can move to.
    None,
}

impl Upgrade {
    /// Every answer, for the test of the API that holds each word of its schema to this type.
    pub const ALL: [Self; 3] = [Self::Verified, Self::Opportunistic, Self::None];

    /// The word of the health report.
    pub const fn word(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Opportunistic => "opportunistic",
            Self::None => "none",
        }
    }
}

/// The three parts of the certificate report. None of them is a refusal: a certificate that holds
/// the address and not the name is correct for discovery by address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateFit {
    /// Whether the leaf is valid for the name, which a client set up with the name by hand checks.
    pub for_name: bool,
    /// For each candidate set, its plain address and whether the local answer gives the name that
    /// address.
    pub answered: Vec<(IpAddr, bool)>,
    /// For each plain address, what a client that asks there can do.
    pub upgrades: Vec<(IpAddr, Upgrade)>,
}
