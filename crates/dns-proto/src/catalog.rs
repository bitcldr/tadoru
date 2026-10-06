//! The record types of the record catalog of phase 09 (`09-authoritative-zones/02-record-catalog.md`):
//! the data that a zone of a real domain holds beyond addresses and aliases.

use core::fmt;
use std::borrow::Cow;

/// The data of a DHCID record ([RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701)
/// section 3.1): the type of the client identifier, the type of the digest, and the digest.
///
/// A DHCP server writes it beside the name it updated, and reads it back to tell whether the name
/// is its own. RFC 4701 section 3.1 tells a DNS server to treat the data as opaque, so this one
/// holds the bytes of any length and never looks inside.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Dhcid<'a> {
    data: Cow<'a, [u8]>,
}

impl<'a> Dhcid<'a> {
    pub fn new(data: impl Into<Cow<'a, [u8]>>) -> Self {
        Self { data: data.into() }
    }

    /// The bytes, as the wire form carries them.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> Dhcid<'static> {
        Dhcid {
            data: Cow::Owned(self.data.into_owned()),
        }
    }
}

/// The master file form of RFC 4701 section 3.2: the data in base64. [`RData`](crate::RData)
/// writes empty data in the generic form instead, because base64 of nothing is no word.
impl fmt::Display for Dhcid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::base64::write(f, &self.data)
    }
}
