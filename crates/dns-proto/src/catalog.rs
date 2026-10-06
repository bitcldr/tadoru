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

/// The data of an APL record ([RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) section
/// 4): a list of address prefixes, each of them negated or not.
///
/// The wire form holds any item that fits its fields. The rules of section 4 on a family, a prefix
/// and the octets of an address are the zone's to hold, through [`Apl::rule_broken`], so a record
/// from upstream that breaks one still reads.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Apl {
    items: Vec<AplItem>,
}

/// One prefix of an APL record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AplItem {
    family: u16,
    prefix: u8,
    negated: bool,
    address: Vec<u8>,
}

impl AplItem {
    /// IPv4 (RFC 3123 section 4.1).
    pub const IPV4: u16 = 1;
    /// IPv6 (RFC 3123 section 4.2).
    pub const IPV6: u16 = 2;
    /// The most octets an address part holds: AFDLENGTH is seven bits.
    pub const MAX_ADDRESS: usize = 127;

    /// `None` where the address part passes [`AplItem::MAX_ADDRESS`].
    pub fn new(family: u16, prefix: u8, negated: bool, address: Vec<u8>) -> Option<Self> {
        (address.len() <= Self::MAX_ADDRESS).then_some(Self {
            family,
            prefix,
            negated,
            address,
        })
    }

    pub fn family(&self) -> u16 {
        self.family
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether the item says "not this prefix", the `!` of the text form.
    pub fn negated(&self) -> bool {
        self.negated
    }

    /// The octets of the address part, as the wire form carries them.
    pub fn address(&self) -> &[u8] {
        &self.address
    }

    /// The octets of an address of this family, and its longest prefix, or `None` for a family
    /// that RFC 3123 does not define.
    fn width(&self) -> Option<(usize, u8)> {
        match self.family {
            Self::IPV4 => Some((4, 32)),
            Self::IPV6 => Some((16, 128)),
            _ => None,
        }
    }

    /// Which rule of RFC 3123 section 4 the item breaks, or `None`.
    fn rule_broken(&self) -> Option<&'static str> {
        let Some((octets, longest)) = self.width() else {
            return Some("an item holds family 1, IPv4, or family 2, IPv6");
        };
        if self.prefix > longest {
            return Some("a prefix is at most the bits of its address");
        }
        if self.address.len() > octets {
            return Some("an address part is at most the octets of its address");
        }
        if self.address.last() == Some(&0) {
            return Some("an address part ends in no zero octet");
        }
        // The bits past the prefix, which the text form would write and the wire form drops, so a
        // record would read back as another network.
        let past = self.address.iter().enumerate().any(|(at, byte)| {
            let kept = usize::from(self.prefix).saturating_sub(at * 8).min(8);
            let mask = match kept {
                8 => 0,
                kept => 0xFF_u8 >> kept,
            };
            byte & mask != 0
        });
        past.then_some("an address holds no bits past its prefix")
    }

    /// The text form, `[!]family:address/prefix`, or `None` where the item breaks a rule and the
    /// text cannot hold it.
    fn text(&self) -> Option<String> {
        if self.rule_broken().is_some() {
            return None;
        }
        let mut octets = self.address.clone();
        let address = match self.family {
            Self::IPV4 => {
                octets.resize(4, 0);
                let mut four = [0u8; 4];
                four.copy_from_slice(&octets);
                std::net::IpAddr::from(four)
            }
            _ => {
                octets.resize(16, 0);
                let mut sixteen = [0u8; 16];
                sixteen.copy_from_slice(&octets);
                std::net::IpAddr::from(sixteen)
            }
        };
        let not = if self.negated { "!" } else { "" };
        Some(format!("{not}{}:{address}/{}", self.family, self.prefix))
    }
}

impl Apl {
    pub fn new(items: Vec<AplItem>) -> Self {
        Self { items }
    }

    pub fn items(&self) -> &[AplItem] {
        &self.items
    }

    /// Which rule of RFC 3123 section 4 an item breaks, or `None`.
    pub fn rule_broken(&self) -> Option<&'static str> {
        self.items.iter().find_map(AplItem::rule_broken)
    }

    /// Whether the text form can hold every item. [`RData`](crate::RData) writes the generic
    /// form where it cannot.
    pub(crate) fn has_text_form(&self) -> bool {
        self.rule_broken().is_none()
    }

    /// The master file form of RFC 3123 section 5: the items, separated by spaces. The caller
    /// checks [`Apl::has_text_form`] first, and [`RData`](crate::RData) writes the generic form
    /// where it is false.
    pub(crate) fn write_text(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let texts = self.items.iter().filter_map(AplItem::text);
        for (at, text) in texts.enumerate() {
            if at > 0 {
                f.write_str(" ")?;
            }
            f.write_str(&text)?;
        }
        Ok(())
    }

    /// The bytes the items take on the wire.
    pub(crate) fn len(&self) -> usize {
        self.items.iter().map(|item| 4 + item.address.len()).sum()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        for item in &self.items {
            out.extend_from_slice(&item.family.to_be_bytes());
            out.push(item.prefix);
            // `AplItem::new` and the reader hold the address part to seven bits.
            let length = u8::try_from(item.address.len()).unwrap_or(0x7F) & 0x7F;
            out.push(if item.negated { 0x80 | length } else { length });
            out.extend_from_slice(&item.address);
        }
    }
}
