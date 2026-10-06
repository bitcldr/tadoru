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

/// The data of a HINFO record (RFC 1035 section 3.3.2): two character strings, the hardware and
/// the operating system of a host. Each holds at most 255 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hinfo<'a> {
    cpu: Cow<'a, [u8]>,
    os: Cow<'a, [u8]>,
}

impl<'a> Hinfo<'a> {
    /// `None` where a string passes the 255 bytes that its length byte counts.
    pub fn new(cpu: impl Into<Cow<'a, [u8]>>, os: impl Into<Cow<'a, [u8]>>) -> Option<Self> {
        let (cpu, os) = (cpu.into(), os.into());
        let fits = |string: &[u8]| string.len() <= crate::RData::MAX_STRING;
        (fits(&cpu) && fits(&os)).then_some(Self { cpu, os })
    }

    /// The two strings as the wire form carries them. Each came after its own length byte, so it
    /// fits that byte.
    pub(crate) fn from_wire(cpu: &'a [u8], os: &'a [u8]) -> Self {
        Self {
            cpu: Cow::Borrowed(cpu),
            os: Cow::Borrowed(os),
        }
    }

    /// The hardware of the host.
    pub fn cpu(&self) -> &[u8] {
        &self.cpu
    }

    /// The operating system of the host.
    pub fn os(&self) -> &[u8] {
        &self.os
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> Hinfo<'static> {
        Hinfo {
            cpu: Cow::Owned(self.cpu.into_owned()),
            os: Cow::Owned(self.os.into_owned()),
        }
    }
}

/// The master file form: the two strings in quotes.
impl fmt::Display for Hinfo<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::rdata::write_quoted(f, &self.cpu)?;
        f.write_str(" ")?;
        crate::rdata::write_quoted(f, &self.os)
    }
}

/// The data of an RP record ([RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183) section
/// 2.2): the mailbox of the person responsible, with the at sign written as a dot, and a name that
/// holds TXT records about them. `.` in either says that it is not given.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rp<'a> {
    pub mailbox: crate::Name<'a>,
    pub text: crate::Name<'a>,
}

impl Rp<'_> {
    /// Take ownership, so the names can outlive the packet they were read from.
    pub fn into_owned(self) -> Rp<'static> {
        Rp {
            mailbox: self.mailbox.into_owned(),
            text: self.text.into_owned(),
        }
    }
}

/// The master file form: the two names.
impl fmt::Display for Rp<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.mailbox, self.text)
    }
}
