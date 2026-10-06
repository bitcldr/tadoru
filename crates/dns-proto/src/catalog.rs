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

/// The data of a NAPTR record ([RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403) section
/// 4.1): a rule of a Dynamic Delegation Discovery System, which rewrites a string into a name or a
/// URI. The three strings hold at most 255 bytes each.
///
/// The wire form holds any three strings. The rules of section 4.1 on the flags and on the regular
/// expression beside the replacement are the zone's to hold, through [`Naptr::rule_broken`], so a
/// record from upstream that breaks one still reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Naptr<'a> {
    order: u16,
    preference: u16,
    flags: Cow<'a, [u8]>,
    services: Cow<'a, [u8]>,
    regexp: Cow<'a, [u8]>,
    replacement: crate::Name<'a>,
}

impl<'a> Naptr<'a> {
    /// `None` where a string passes the 255 bytes that its length byte counts.
    pub fn new(
        order: u16,
        preference: u16,
        flags: impl Into<Cow<'a, [u8]>>,
        services: impl Into<Cow<'a, [u8]>>,
        regexp: impl Into<Cow<'a, [u8]>>,
        replacement: crate::Name<'a>,
    ) -> Option<Self> {
        let (flags, services, regexp) = (flags.into(), services.into(), regexp.into());
        let fits = |string: &[u8]| string.len() <= crate::RData::MAX_STRING;
        (fits(&flags) && fits(&services) && fits(&regexp)).then_some(Self {
            order,
            preference,
            flags,
            services,
            regexp,
            replacement,
        })
    }

    /// The fields as the wire form carries them. Each string came after its own length byte, so it
    /// fits that byte.
    pub(crate) fn from_wire(
        order: u16,
        preference: u16,
        flags: &'a [u8],
        services: &'a [u8],
        regexp: &'a [u8],
        replacement: crate::Name<'a>,
    ) -> Self {
        Self {
            order,
            preference,
            flags: Cow::Borrowed(flags),
            services: Cow::Borrowed(services),
            regexp: Cow::Borrowed(regexp),
            replacement,
        }
    }

    /// The order in which a client reads the rules, lower first.
    pub fn order(&self) -> u16 {
        self.order
    }

    /// The preference among rules of one order, lower first.
    pub fn preference(&self) -> u16 {
        self.preference
    }

    pub fn flags(&self) -> &[u8] {
        &self.flags
    }

    pub fn services(&self) -> &[u8] {
        &self.services
    }

    pub fn regexp(&self) -> &[u8] {
        &self.regexp
    }

    /// The next name to look up, or the root where the regular expression does the work.
    pub fn replacement(&self) -> &crate::Name<'a> {
        &self.replacement
    }

    /// The same record with another replacement, for a caller that rewrites names.
    pub fn with_replacement(self, replacement: crate::Name<'a>) -> Self {
        Self {
            replacement,
            ..self
        }
    }

    /// Which rule of RFC 3403 section 4.1 the record breaks, or `None`.
    ///
    /// The flags hold letters and digits alone. A regular expression and a replacement other than
    /// the root exclude each other, because a client cannot apply both.
    pub fn rule_broken(&self) -> Option<&'static str> {
        if !self.flags.iter().all(u8::is_ascii_alphanumeric) {
            return Some("the flags hold letters and digits alone");
        }
        if !self.regexp.is_empty() && !self.replacement.is_root() {
            return Some("a regular expression and a replacement exclude each other");
        }
        None
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> Naptr<'static> {
        Naptr {
            order: self.order,
            preference: self.preference,
            flags: Cow::Owned(self.flags.into_owned()),
            services: Cow::Owned(self.services.into_owned()),
            regexp: Cow::Owned(self.regexp.into_owned()),
            replacement: self.replacement.into_owned(),
        }
    }

    /// The wire form, with the replacement in full. RFC 3403 section 4.1 forbids compressing it.
    pub(crate) fn write(
        &self,
        out: &mut Vec<u8>,
        name: impl FnOnce(&crate::Name<'_>, &mut Vec<u8>),
    ) {
        out.extend_from_slice(&self.order.to_be_bytes());
        out.extend_from_slice(&self.preference.to_be_bytes());
        for string in [&self.flags, &self.services, &self.regexp] {
            // `Naptr::new` holds each string to 255 bytes, so the length fits one byte.
            out.push(u8::try_from(string.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(string);
        }
        name(&self.replacement, out);
    }
}

/// The master file form: the two numbers, the three strings in quotes, and the replacement.
impl fmt::Display for Naptr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} ", self.order, self.preference)?;
        for string in [&self.flags, &self.services, &self.regexp] {
            crate::rdata::write_quoted(f, string)?;
            f.write_str(" ")?;
        }
        write!(f, "{}", self.replacement)
    }
}
