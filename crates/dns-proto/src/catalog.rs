//! The record types of the record catalog: the data that a zone of a real domain holds beyond
//! addresses and aliases.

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

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        // The two numbers, then each string after its length byte, then the replacement.
        4 + 3
            + self.flags.len()
            + self.services.len()
            + self.regexp.len()
            + self.replacement.wire_len()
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

/// The data of a CAA record ([RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659) section
/// 4.1): the certificate authorities that may issue for a name.
///
/// The flags, a tag, and a value that fills the rest of the payload, so it can pass 255 bytes. The
/// wire form holds any tag. The rules of section 4 on the tag and on the values of `issue`,
/// `issuewild` and `iodef` are the zone's to hold, through [`Caa::rule_broken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Caa<'a> {
    flags: u8,
    tag: Cow<'a, [u8]>,
    value: Cow<'a, [u8]>,
}

impl<'a> Caa<'a> {
    /// The flag that marks a property as critical: a certificate authority that does not know the
    /// tag must not issue (RFC 8659 section 4.1).
    pub const CRITICAL: u8 = 0x80;

    /// `None` where the tag passes the 255 bytes that its length byte counts.
    pub fn new(
        flags: u8,
        tag: impl Into<Cow<'a, [u8]>>,
        value: impl Into<Cow<'a, [u8]>>,
    ) -> Option<Self> {
        let (tag, value) = (tag.into(), value.into());
        (tag.len() <= crate::RData::MAX_STRING).then_some(Self { flags, tag, value })
    }

    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn tag(&self) -> &[u8] {
        &self.tag
    }

    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Which rule of RFC 8659 section 4 the record breaks, or `None`.
    ///
    /// The flags set no bit but the critical one (section 4.1). The tag holds letters and digits,
    /// at least one. The value of `issue` and `issuewild` is a domain name of the authority and
    /// parameters (section 4.2), and the value of `iodef` is a `mailto`, `http` or `https` URL
    /// (section 4.4). Another tag is held as written.
    pub fn rule_broken(&self) -> Option<&'static str> {
        if self.flags & !Self::CRITICAL != 0 {
            return Some("the flags set no bit but 128, the critical flag");
        }
        if self.tag.is_empty() {
            return Some("a tag holds at least one letter or digit");
        }
        if !self.tag.iter().all(u8::is_ascii_alphanumeric) {
            return Some("a tag holds letters and digits alone");
        }
        let tag = |name: &str| self.tag.eq_ignore_ascii_case(name.as_bytes());
        if (tag("issue") || tag("issuewild")) && !issue_value(&self.value) {
            return Some("an issue value is the domain name of an authority, then parameters");
        }
        if tag("iodef") && !iodef_value(&self.value) {
            return Some("an iodef value is a mailto, http or https URL");
        }
        None
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> Caa<'static> {
        Caa {
            flags: self.flags,
            tag: Cow::Owned(self.tag.into_owned()),
            value: Cow::Owned(self.value.into_owned()),
        }
    }

    /// Whether the text form can hold the tag as its octets: lower-case letters and digits, at
    /// least one. [`RData`](crate::RData) writes the generic form where it cannot.
    ///
    /// The text reader stores a tag in lower case, the canonical presentation of RFC 8659 section
    /// 4.1.1. So a tag with a capital from upstream, such as `Issue`, read back from its text form
    /// as another octet string, and a record went into a zone, or came out of its export, changed.
    /// The generic form keeps its octets.
    pub(crate) fn has_text_form(&self) -> bool {
        !self.tag.is_empty()
            && self
                .tag
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    }

    /// The tag and the value as the wire form carries them.
    pub(crate) fn from_wire(flags: u8, tag: &'a [u8], value: &'a [u8]) -> Self {
        Self {
            flags,
            tag: Cow::Borrowed(tag),
            value: Cow::Borrowed(value),
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        2 + self.tag.len() + self.value.len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.push(self.flags);
        // `Caa::new` and the reader hold the tag to 255 bytes, so its length fits one byte.
        out.push(u8::try_from(self.tag.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&self.tag);
        out.extend_from_slice(&self.value);
    }
}

/// Whether `value` is the value of an `iodef` property (RFC 8659 section 4.4): a `mailto` URL with a
/// mailbox of a local part and a domain, in its path or in a `to=` header (RFC 6068 section 2), or
/// an `http` or `https` URL with a host (RFC 9110 section 4.2). The scheme is in any case.
///
/// A check of the scheme and of who the report reaches, not a parser of URLs: the rest of the URL is
/// the business of whoever sends the report.
fn iodef_value(value: &[u8]) -> bool {
    let lower = value.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(b"mailto:") {
        // A mailbox in the path, before the headers of `?`, or in a `to=` header, which RFC 6068
        // section 2 makes the same recipient. Mailboxes are separated by `,`, and `%40` is `@`.
        let (path, headers) = match rest.iter().position(|byte| *byte == b'?') {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (rest, &[][..]),
        };
        let to = headers
            .split(|byte| *byte == b'&')
            .filter_map(|header| header.strip_prefix(b"to="));
        return std::iter::once(path)
            .chain(to)
            .flat_map(|list| list.split(|byte| *byte == b','))
            .any(|mailbox| {
                let mailbox = String::from_utf8_lossy(mailbox).replace("%40", "@");
                match mailbox.rfind('@') {
                    Some(at) => at > 0 && at + 1 < mailbox.len(),
                    None => false,
                }
            });
    }
    let rest = lower
        .strip_prefix(b"https://")
        .or_else(|| lower.strip_prefix(b"http://"));
    rest.is_some_and(|rest| {
        let authority = rest
            .split(|byte| matches!(byte, b'/' | b'?' | b'#'))
            .next()
            .unwrap_or_default();
        // The host is the authority less the user information before `@` and the port after the
        // last `:`. An IPv6 literal holds colons inside its brackets, so the port follows `]`.
        let host = match authority.iter().rposition(|byte| *byte == b'@') {
            Some(at) => &authority[at + 1..],
            None => authority,
        };
        let host = match host.first() {
            Some(b'[') => match host.iter().position(|byte| *byte == b']') {
                Some(end) => &host[..=end],
                None => return false,
            },
            _ => host.split(|byte| *byte == b':').next().unwrap_or_default(),
        };
        !host.is_empty() && host != b"[]"
    })
}

/// Whether `value` is the value of an `issue` or `issuewild` property (RFC 8659 section 4.2):
/// spaces, an optional domain name of the authority, and an optional `;` with parameters of the
/// form `tag=value`, separated by `;`.
fn issue_value(value: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(value) else {
        return false;
    };
    let (domain, parameters) = match text.split_once(';') {
        Some((domain, parameters)) => (domain, Some(parameters)),
        None => (text, None),
    };
    let label = |label: &str| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
            && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    };
    let domain = domain.trim_matches([' ', '\t']);
    if !domain.is_empty() && !domain.split('.').all(label) {
        return false;
    }
    let Some(parameters) = parameters else {
        return true;
    };
    let parameters = parameters.trim_matches([' ', '\t']);
    parameters.is_empty()
        || parameters.split(';').all(|parameter| {
            let Some((key, value)) = parameter.split_once('=') else {
                return false;
            };
            label(key.trim_matches([' ', '\t']))
                && value
                    .trim_matches([' ', '\t'])
                    .bytes()
                    .all(|byte| (0x21..=0x7E).contains(&byte) && byte != b';')
        })
}

/// The canonical presentation of RFC 8659 section 4.1.1: the flags, the tag in lower case, and the
/// value in quotes. The text reader stores the tag in lower case as well. [`RData`](crate::RData)
/// writes a tag with a capital in the generic form instead ([`Caa::has_text_form`]), so its octets
/// read back as they came.
impl fmt::Display for Caa<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.flags)?;
        for &byte in self.tag.iter() {
            fmt::Write::write_char(f, char::from(byte.to_ascii_lowercase()))?;
        }
        f.write_str(" ")?;
        crate::rdata::write_quoted(f, &self.value)
    }
}

/// The data of a TLSA record ([RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698) section
/// 2.1): the certificate or the key that a TLS server presents, for DANE.
///
/// Any numbers read, in both forms, because the registry of IANA grows and a client treats a value
/// it does not know as unusable (RFC 6698 section 4.1). The rules on the length that a matching
/// type makes are the zone's to hold, through [`Tlsa::rule_broken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tlsa<'a> {
    usage: u8,
    selector: u8,
    matching: u8,
    data: Cow<'a, [u8]>,
}

/// The names of the three numbers of TLSA, each with its value: the names of RFC 7218, and C509,
/// which the registry of IANA added in 2026. Case does not matter in them (RFC 7218 section 2).
pub(crate) const TLSA_USAGES: [(&str, u8); 5] = [
    ("PKIX-TA", 0),
    ("PKIX-EE", 1),
    ("DANE-TA", 2),
    ("DANE-EE", 3),
    ("PrivCert", 255),
];
pub(crate) const TLSA_SELECTORS: [(&str, u8); 4] =
    [("Cert", 0), ("SPKI", 1), ("C509", 2), ("PrivSel", 255)];
pub(crate) const TLSA_MATCHING: [(&str, u8); 4] = [
    ("Full", 0),
    ("SHA2-256", 1),
    ("SHA2-512", 2),
    ("PrivMatch", 255),
];

impl<'a> Tlsa<'a> {
    pub fn new(usage: u8, selector: u8, matching: u8, data: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            usage,
            selector,
            matching,
            data: data.into(),
        }
    }

    /// How a client uses the record: 3, DANE-EE, matches the server's own certificate.
    pub fn usage(&self) -> u8 {
        self.usage
    }

    /// What the data stands for: 0 the whole certificate, 1 its SubjectPublicKeyInfo.
    pub fn selector(&self) -> u8 {
        self.selector
    }

    /// How the data is made: 0 as it is, 1 SHA-256, 2 SHA-512.
    pub fn matching(&self) -> u8 {
        self.matching
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Which rule of RFC 6698 section 2.1 the record breaks, or `None`.
    ///
    /// SHA-256 makes 32 octets and SHA-512 makes 64, and the full form of a certificate or a key
    /// holds some. Another matching type, 255 for private use among them, holds what it holds.
    pub fn rule_broken(&self) -> Option<&'static str> {
        match (self.matching, self.data.len()) {
            (0, 0) => Some("a certificate or a key in full holds some data"),
            (1, len) if len != 32 => Some("a SHA-256 hash holds 32 octets"),
            (2, len) if len != 64 => Some("a SHA-512 hash holds 64 octets"),
            _ => None,
        }
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> Tlsa<'static> {
        Tlsa {
            data: Cow::Owned(self.data.into_owned()),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        3 + self.data.len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.usage, self.selector, self.matching]);
        out.extend_from_slice(&self.data);
    }
}

/// The master file form of RFC 6698 section 2.2: the three numbers, then the data in hex. The
/// writer writes numbers, and the reader takes the names of RFC 7218 as well.
impl fmt::Display for Tlsa<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.usage, self.selector, self.matching)?;
        if !self.data.is_empty() {
            f.write_str(" ")?;
        }
        for byte in self.data.iter() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// The data of an SSHFP record ([RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255) section
/// 3.1): the fingerprint of the host key of an SSH server.
///
/// Any numbers read, in both forms, because a client compares the algorithm and the type of the key
/// it holds and passes over a record that names another (RFC 4255 section 2.1). The rules on the
/// length that a fingerprint type makes are the zone's to hold, through [`Sshfp::rule_broken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Sshfp<'a> {
    algorithm: u8,
    fingerprint_type: u8,
    fingerprint: Cow<'a, [u8]>,
}

impl<'a> Sshfp<'a> {
    pub fn new(algorithm: u8, fingerprint_type: u8, fingerprint: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            algorithm,
            fingerprint_type,
            fingerprint: fingerprint.into(),
        }
    }

    /// The algorithm of the key: 1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519, 6 Ed448.
    pub fn algorithm(&self) -> u8 {
        self.algorithm
    }

    /// How the fingerprint is made: 1 SHA-1, 2 SHA-256.
    pub fn fingerprint_type(&self) -> u8 {
        self.fingerprint_type
    }

    pub fn fingerprint(&self) -> &[u8] {
        &self.fingerprint
    }

    /// Which rule of RFC 4255 section 3.1.3 and RFC 6594 the record breaks, or `None`.
    ///
    /// SHA-1 makes 20 octets and SHA-256 makes 32. Another fingerprint type holds what it holds.
    pub fn rule_broken(&self) -> Option<&'static str> {
        match (self.fingerprint_type, self.fingerprint.len()) {
            (1, len) if len != 20 => Some("a SHA-1 fingerprint holds 20 octets"),
            (2, len) if len != 32 => Some("a SHA-256 fingerprint holds 32 octets"),
            _ => None,
        }
    }

    /// Take ownership, so the fingerprint can outlive the packet it was read from.
    pub fn into_owned(self) -> Sshfp<'static> {
        Sshfp {
            fingerprint: Cow::Owned(self.fingerprint.into_owned()),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        2 + self.fingerprint.len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.algorithm, self.fingerprint_type]);
        out.extend_from_slice(&self.fingerprint);
    }
}

/// The master file form of RFC 4255 section 3.2: the two numbers, then the fingerprint in hex.
impl fmt::Display for Sshfp<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.algorithm, self.fingerprint_type)?;
        if !self.fingerprint.is_empty() {
            f.write_str(" ")?;
        }
        for byte in self.fingerprint.iter() {
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

/// The data of a URI record ([RFC 7553](https://datatracker.ietf.org/doc/html/rfc7553) section
/// 4): a URI where a service runs, with the priority and the weight of SRV.
///
/// The target fills the rest of the data, with no length byte, so it can pass 255 octets. Any
/// target reads from the wire. A zone holds it to the rules of section 4.4 through
/// [`Uri::rule_broken`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Uri<'a> {
    priority: u16,
    weight: u16,
    target: Cow<'a, [u8]>,
}

impl<'a> Uri<'a> {
    pub fn new(priority: u16, weight: u16, target: impl Into<Cow<'a, [u8]>>) -> Self {
        Self {
            priority,
            weight,
            target: target.into(),
        }
    }

    /// A client tries the lowest priority first (RFC 7553 section 4.2).
    pub fn priority(&self) -> u16 {
        self.priority
    }

    /// Among the targets of one priority, a client picks by weight (RFC 7553 section 4.3).
    pub fn weight(&self) -> u16 {
        self.weight
    }

    /// The URI, as the octets of RFC 3986 without the quotes of the text form.
    pub fn target(&self) -> &[u8] {
        &self.target
    }

    /// Which rule of RFC 7553 section 4.4 the record breaks, or `None`. The target is a URI of RFC
    /// 3986: not empty, a scheme and a colon at its start (section 3.1), and only the characters
    /// of section 2, with `%` and two hex digits for any other byte.
    pub fn rule_broken(&self) -> Option<&'static str> {
        if self.target.is_empty() {
            return Some("a URI is not empty");
        }
        let scheme = self.target.iter().position(|&byte| byte == b':');
        let schemed = scheme.is_some_and(|end| {
            let (first, rest) = self.target.split_at(1);
            end > 0
                && first[0].is_ascii_alphabetic()
                && rest[..end - 1]
                    .iter()
                    .all(|&byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        });
        if !schemed {
            return Some("a URI starts with a scheme and a colon");
        }
        let allowed =
            |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&byte);
        let mut at = 0;
        while let Some(&byte) = self.target.get(at) {
            let escaped = byte == b'%'
                && self
                    .target
                    .get(at + 1..at + 3)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit));
            match (allowed(byte), escaped) {
                (true, _) => at += 1,
                (false, true) => at += 3,
                (false, false) => {
                    return Some(
                        "a URI holds the characters of RFC 3986 alone, and % with two hex digits for any other byte",
                    );
                }
            }
        }
        None
    }

    /// Take ownership, so the target can outlive the packet it was read from.
    pub fn into_owned(self) -> Uri<'static> {
        Uri {
            target: Cow::Owned(self.target.into_owned()),
            ..self
        }
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        4 + self.target.len()
    }

    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.priority.to_be_bytes());
        out.extend_from_slice(&self.weight.to_be_bytes());
        out.extend_from_slice(&self.target);
    }
}

/// The master file form of RFC 7553 section 4.4: the priority, the weight, and the target in
/// quotes.
impl fmt::Display for Uri<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} ", self.priority, self.weight)?;
        crate::rdata::write_quoted(f, &self.target)
    }
}

/// An upper bound on the heap that each of these payloads holds ([`crate::RData::heap_bound`]).
mod heap_bounds {
    use super::{Apl, AplItem, Caa, Dhcid, Hinfo, Naptr, Sshfp, Tlsa, Uri};
    use crate::heap::{bytes_bound, heap_block, items_bound, sum};

    impl Dhcid<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            bytes_bound(&self.data)
        }
    }

    impl Hinfo<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            sum([bytes_bound(&self.cpu), bytes_bound(&self.os)])
        }
    }

    impl Naptr<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            sum([
                bytes_bound(&self.flags),
                bytes_bound(&self.services),
                bytes_bound(&self.regexp),
                self.replacement.heap_bound(),
            ])
        }
    }

    impl Apl {
        /// The blocks of the items and of their addresses, each at its length.
        pub(crate) fn parts_bound(&self) -> usize {
            let addresses = self.items.iter().map(|item| heap_block(item.address.len()));
            sum([items_bound::<AplItem>(self.items.len()), sum(addresses)])
        }

        /// The vector of items at its capacity, and the address of each item.
        pub(crate) fn heap_bound(&self) -> usize {
            let addresses = self
                .items
                .iter()
                .map(|item| heap_block(item.address.capacity()));
            sum([
                items_bound::<AplItem>(self.items.capacity()),
                sum(addresses),
            ])
        }
    }

    impl Caa<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            sum([bytes_bound(&self.tag), bytes_bound(&self.value)])
        }
    }

    impl Tlsa<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            bytes_bound(&self.data)
        }
    }

    impl Sshfp<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            bytes_bound(&self.fingerprint)
        }
    }

    impl Uri<'_> {
        pub(crate) fn heap_bound(&self) -> usize {
            bytes_bound(&self.target)
        }
    }
}
