//! The DNSSEC part of the verification of a copy of a zone with ZONEMD (RFC 8976 section 4, steps
//! 1 to 3): the apex sets that it reads.

use dns_proto::Name;
use tadoru_core::RecordSet;

/// The apex sets of a copy that steps 1 to 3 of RFC 8976 section 4 read, each with its RRSIG
/// records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApexSets<'c> {
    pub apex: &'c Name<'static>,
    pub dnskey: Option<RecordSet>,
    pub soa: RecordSet,
    pub zonemd: Option<RecordSet>,
    /// The NSEC record at the apex, for the proof that ZONEMD exists or not.
    pub nsec: Option<RecordSet>,
}
