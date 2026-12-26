//! Record payloads: the RDATA field of a resource record.
//!
//! Two rules shape everything here.
//!
//! First, **a type we do not recognize must survive unchanged**
//! ([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597)). That is why
//! [`RData`] has an [`RData::Unknown`] variant that holds raw bytes instead of
//! rejecting the record. It is also why [`crate::RecordType`] is a newtype and
//! not an enum.
//!
//! Second, **RDATA is not self-contained**. A compressed name inside a payload
//! points somewhere else in the message, usually into the question section.
//! Parsing needs the whole message buffer, not the record's own bytes.

use core::fmt;
use core::ops::Range;
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::catalog::{Apl, AplItem, Caa, Dhcid, Hinfo, Naptr, Rp, Sshfp, Tlsa, Uri};
use crate::compress::NameOffsets;
use crate::dnssec::{Algorithm, DigestType, Dnskey, DnskeyFlags, Ds, Rrsig};
use crate::name::label_kind;
use crate::nsec::{Nsec, Nsec3, Nsec3Hash, Nsec3Param, TypeBitmap};
use crate::{Name, ProtoError, RecordType, Serial, ServiceBinding, Zonemd};

/// A resource record's payload, parsed for the types we know and preserved
/// verbatim for the types we do not.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RData<'a> {
    /// IPv4 address (RFC 1035 section 3.4.1).
    A(Ipv4Addr),
    /// IPv6 address (RFC 3596).
    Aaaa(Ipv6Addr),
    /// Authoritative name server for a zone (RFC 1035 section 3.3.11).
    Ns(Name<'a>),
    /// Canonical name this name is an alias for (RFC 1035 section 3.3.1).
    Cname(Name<'a>),
    /// Reverse lookup target (RFC 1035 section 3.3.12).
    Ptr(Name<'a>),
    /// Start of authority: zone metadata (RFC 1035 section 3.3.13).
    Soa(Soa<'a>),
    /// Mail exchange (RFC 1035 section 3.3.9).
    Mx {
        /// Lower is preferred.
        preference: u16,
        exchange: Name<'a>,
    },
    /// One or more character strings (RFC 1035 section 3.3.14).
    Txt(TxtData<'a>),
    /// One of the obsolete RFC 1035 mail types carrying a single name: MD, MF,
    /// MB, MG, or MR.
    MailName(MailName<'a>),
    /// Mailbox information: two names (RFC 1035 section 3.3.7).
    Minfo {
        /// Mailbox responsible for the mailing list or mailbox.
        rmailbx: Name<'a>,
        /// Mailbox receiving error messages.
        emailbx: Name<'a>,
    },
    /// Service location (RFC 2782).
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name<'a>,
    },
    /// A zone's public key (RFC 4034 section 2).
    Dnskey(Dnskey<'a>),
    /// A signature over one record set (RFC 4034 section 3).
    Rrsig(Rrsig<'a>),
    /// A digest of a child zone's key, held by the parent (RFC 4034 section 5).
    Ds(Ds<'a>),
    /// The next name of a zone and the types at the owner (RFC 4034 section 4).
    Nsec(Nsec<'a>),
    /// The hashed form of NSEC (RFC 5155 section 3).
    Nsec3(Nsec3<'a>),
    /// The hash parameters of a zone (RFC 5155 section 4).
    Nsec3Param(Nsec3Param<'a>),
    /// The name that a DNAME maps the names below its owner to (RFC 6672 section 2.1).
    ///
    /// A payload from a peer that is not one name, and holds no compression pointer, stays
    /// [`RData::Unknown`], the way it was before this variant existed. So one bad record does not
    /// make a whole reply unreadable. A payload with a pointer reads as one name or refuses the
    /// record, because its bytes mean another thing in the next message that carries them.
    Dname(Name<'a>),
    /// The identifier a DHCP server keeps beside a name it updated (RFC 4701), opaque bytes of any
    /// length.
    Dhcid(Dhcid<'a>),
    /// The hardware and the operating system of a host (RFC 1035 section 3.3.2).
    Hinfo(Hinfo<'a>),
    /// The person responsible for a name (RFC 1183 section 2.2).
    Rp(Rp<'a>),
    /// A rewrite rule of a Dynamic Delegation Discovery System (RFC 3403 section 4.1).
    Naptr(Naptr<'a>),
    /// A list of address prefixes (RFC 3123).
    Apl(Apl),
    /// The certificate authorities that may issue for a name (RFC 8659).
    Caa(Caa<'a>),
    /// The certificate or the key of a TLS server, for DANE (RFC 6698).
    Tlsa(Tlsa<'a>),
    /// The fingerprint of the host key of an SSH server (RFC 4255).
    Sshfp(Sshfp<'a>),
    /// A service binding: where and how to reach a service (RFC 9460).
    Svcb(ServiceBinding<'a>),
    /// A service binding for HTTPS (RFC 9460 section 9).
    Https(ServiceBinding<'a>),
    /// A URI where a service runs (RFC 7553).
    Uri(Uri<'a>),
    /// The digest of a zone, which its publisher puts at the apex (RFC 8976).
    Zonemd(Zonemd<'a>),
    /// Any type we do not parse, and a payload from the wire that does not read as
    /// its type where [`UnknownRdata`] says so. OPT is *not* among them. It is
    /// refused at every construction point, because it is message metadata and
    /// not record data. `Message` routes it to `Edns` instead.
    Unknown(UnknownRdata<'a>),
}

/// An opaque payload: of a type this crate does not interpret, or of a type it does, where the
/// parser read a payload that does not read as that type.
///
/// The bytes are kept as received, with one exception. RFC 3597 section 4 lists
/// legacy types whose payload holds a domain name, and a receiver has to
/// decompress those. A payload that carried a compression pointer is rebuilt
/// with the name in full, so the record still means the same thing when it is
/// written into a message with different offsets. One of those payloads that
/// does not match its layout is refused rather than kept. Everything else
/// borrows the packet unchanged. See [`legacy_layout`].
///
/// The fields are private, and [`UnknownRdata::new`] refuses a type that has a
/// typed variant. `Unknown` cannot carry a malformed A record past the
/// parser and out through [`RData::write`]. The parser alone keeps a type with a
/// variant opaque. A DNAME payload that is not one name, with no compression
/// pointer in it, stays as it arrived, and the query path gives it no target. A
/// payload of HINFO, APL, CAA, TLSA, SSHFP, SVCB, HTTPS, URI or ZONEMD that does not read as its
/// type stays as it arrived too, as it did before the type had a variant.
///
/// [`Message::parse_keeping_classes`] keeps the payload of every record outside
/// class IN opaque, of a typed type too, such as a CH A that holds a name and 16
/// bits. Its names, in the types that [`legacy_layout`] lists and in DNAME, are
/// written out in full.
///
/// [`Message::parse_keeping_classes`]: crate::Message::parse_keeping_classes
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UnknownRdata<'a> {
    rtype: RecordType,
    data: Cow<'a, [u8]>,
}

impl<'a> UnknownRdata<'a> {
    /// Wrap an opaque payload.
    ///
    /// Returns `None` when `rtype` is one this crate parses into a typed variant,
    /// a question-only type, or the OPT pseudo-record. A question-only type and
    /// OPT are never opaque record data. A typed type is opaque only where the
    /// parser read a payload that does not read as it, and code outside this
    /// crate builds the variant instead.
    ///
    /// A type [`legacy_layout`] knows must also match its layout and carry its
    /// names in full. A payload built here has no message around it, so a
    /// pointer in it points at nothing. Accepting one would let outside code
    /// build a record that means one thing here and another after a write and a
    /// parse, which is the state the parser refuses.
    pub fn new(rtype: RecordType, data: &'a [u8]) -> Option<Self> {
        if is_typed(rtype) || rtype.is_query_only() || rtype.is_pseudo() {
            return None;
        }
        // `Ok(None)` means the payload matched its layout with nothing to
        // rebuild, or that the type has no layout at all.
        if !matches!(decompress_legacy(rtype, data, &(0..data.len())), Ok(None)) {
            return None;
        }
        Some(Self {
            rtype,
            data: Cow::Borrowed(data),
        })
    }

    pub fn record_type(&self) -> RecordType {
        self.rtype
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Take ownership, so the payload can outlive the packet it was read from.
    pub fn into_owned(self) -> UnknownRdata<'static> {
        UnknownRdata {
            rtype: self.rtype,
            data: Cow::Owned(self.data.into_owned()),
        }
    }
}

/// An obsolete RFC 1035 mail record whose payload is a single domain name:
/// MD, MF, MB, MG, or MR.
///
/// These are parsed for one reason. RFC 3597 section 4 requires a receiver to
/// decompress **well-known** types, which means the types RFC 1035 defines.
/// These qualify.
///
/// Opaque bytes carry any compression pointer inside them to a new offset. There
/// the pointer aims at unrelated bytes and produces a corrupt record.
///
/// The fields are private so the type and the payload cannot disagree.
/// [`UnknownRdata`] hides its own for the same reason.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MailName<'a> {
    rtype: RecordType,
    name: Name<'a>,
}

impl<'a> MailName<'a> {
    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> MailName<'static> {
        MailName {
            rtype: self.rtype,
            name: self.name.into_owned(),
        }
    }

    /// Returns `None` unless `rtype` is one of MD, MF, MB, MG, or MR.
    pub fn new(rtype: RecordType, name: Name<'a>) -> Option<Self> {
        if is_mail_name(rtype) {
            Some(Self { rtype, name })
        } else {
            None
        }
    }

    pub fn record_type(&self) -> RecordType {
        self.rtype
    }

    pub fn name(&self) -> &Name<'a> {
        &self.name
    }
}

/// The obsolete mail types whose payload is exactly one name.
const fn is_mail_name(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::MD | RecordType::MF | RecordType::MB | RecordType::MG | RecordType::MR
    )
}

/// Whether the labels of a name at the front of `payload` reach a compression pointer.
fn holds_pointer(payload: &[u8]) -> bool {
    let mut at = 0;
    while let Some(&length) = payload.get(at) {
        if length & label_kind::MASK == label_kind::POINTER {
            return true;
        }
        if length == 0 {
            return false;
        }
        at += 1 + usize::from(length);
    }
    false
}

/// The types that were opaque before they had a variant, and that [`RData::parse`] keeps opaque
/// where the payload does not read as the type. RP and NAPTR are not here: [`legacy_layout`] keeps
/// them in layouts that refuse a payload out of shape, because a name in it can hold a pointer.
///
/// Only SVCB and HTTPS among these hold a name, and RFC 9460 section 2.2 forbids a pointer in it,
/// so no reader follows one. A payload with one is malformed wherever it goes, as it was when the
/// types had no variant.
const fn opaque_when_unread(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::HINFO
            | RecordType::APL
            | RecordType::CAA
            | RecordType::TLSA
            | RecordType::SSHFP
            | RecordType::SVCB
            | RecordType::HTTPS
            | RecordType::URI
            | RecordType::ZONEMD
    )
}

/// True for the types that have a typed variant, which [`RData::parse`] turns
/// into that variant. A DNAME that is not one name is an exception, and stays
/// opaque, as does a payload of a type that [`opaque_when_unread`] names. Kept
/// next to that match so the two cannot drift apart.
pub(crate) const fn is_typed(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::A
            | RecordType::AAAA
            | RecordType::NS
            | RecordType::CNAME
            | RecordType::PTR
            | RecordType::SOA
            | RecordType::MX
            | RecordType::TXT
            | RecordType::SRV
            | RecordType::MINFO
            | RecordType::DNSKEY
            | RecordType::RRSIG
            | RecordType::DS
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::DNAME
            | RecordType::DHCID
            | RecordType::HINFO
            | RecordType::RP
            | RecordType::NAPTR
            | RecordType::APL
            | RecordType::CAA
            | RecordType::TLSA
            | RecordType::SSHFP
            | RecordType::SVCB
            | RecordType::HTTPS
            | RecordType::URI
            | RecordType::ZONEMD
    ) || is_mail_name(rtype)
}

/// The fields of a start-of-authority record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Soa<'a> {
    /// Primary name server for the zone.
    pub mname: Name<'a>,
    /// Mailbox of the person responsible, with the at sign written as a dot.
    pub rname: Name<'a>,
    /// Version of the zone. Secondaries compare this to decide whether to transfer, by the order
    /// of RFC 1982 that [`Serial`] holds.
    pub serial: Serial,
    /// How often a secondary checks for a new serial, in seconds.
    pub refresh: u32,
    /// How long a secondary waits after a failed check, in seconds.
    pub retry: u32,
    /// How long a secondary can keep serving without a successful check.
    pub expire: u32,
    /// Negative-caching TTL for names in this zone (RFC 2308), despite the name
    /// suggesting a minimum TTL.
    pub minimum: u32,
}

impl Soa<'_> {
    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Soa<'static> {
        Soa {
            mname: self.mname.into_owned(),
            rname: self.rname.into_owned(),
            serial: self.serial,
            refresh: self.refresh,
            retry: self.retry,
            expire: self.expire,
            minimum: self.minimum,
        }
    }
}

/// The payload of a TXT record: one or more length-prefixed strings.
///
/// Kept as raw bytes with the strings validated to tile the payload exactly.
/// A TXT record carries no names, so it is never compressed and can always
/// borrow the message.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TxtData<'a> {
    bytes: Cow<'a, [u8]>,
}

impl<'a> TxtData<'a> {
    /// Wrap already-encoded TXT bytes: a sequence of length-prefixed strings.
    ///
    /// Returns `None` unless the lengths tile the input exactly and at least one
    /// string is present. That guarantee lets [`TxtData::strings`] iterate
    /// without a second check.
    ///
    /// RFC 1035 section 3.3.14 requires one or more strings. A single zero byte
    /// is one empty string and is valid. No bytes at all is not.
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut pos = 0usize;
        while pos < bytes.len() {
            let len = *bytes.get(pos)? as usize;
            pos = pos.checked_add(1)?.checked_add(len)?;
            if pos > bytes.len() {
                return None;
            }
        }
        Some(Self {
            bytes: Cow::Borrowed(bytes),
        })
    }

    /// The encoded bytes, ready to write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Take ownership, so the payload can outlive the packet it was read from.
    pub fn into_owned(self) -> TxtData<'static> {
        TxtData {
            bytes: Cow::Owned(self.bytes.into_owned()),
        }
    }

    /// The strings, in order. Each can be empty and can hold arbitrary bytes,
    /// so this yields slices rather than `str`.
    pub fn strings(&self) -> TxtStrings<'_> {
        TxtStrings {
            bytes: &self.bytes,
            pos: 0,
        }
    }
}

/// Iterator over a TXT record's character strings.
pub struct TxtStrings<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for TxtStrings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        // Validated on construction, so the lengths tile the payload exactly.
        let len = *self.bytes.get(self.pos)? as usize;
        let start = self.pos + 1;
        let string = self.bytes.get(start..start + len)?;
        self.pos = start + len;
        Some(string)
    }
}

/// The master file form of RFC 1035 section 5.1, the text a zone file holds after the type. A type
/// this crate does not parse is written in the generic form of RFC 3597 section 5, `\# length
/// hex`, so every payload has a text form and reads back to the same bytes. A DNAME that is not one
/// name is the exception: it is written in the generic form too, and a zone refuses that form for
/// a type that has a variant.
impl fmt::Display for RData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A(address) => write!(f, "{address}"),
            Self::Aaaa(address) => write!(f, "{address}"),
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) | Self::Dname(name) => {
                write!(f, "{name}")
            }
            Self::MailName(mail) => write!(f, "{}", mail.name()),
            Self::Soa(soa) => write!(
                f,
                "{} {} {} {} {} {} {}",
                soa.mname, soa.rname, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum
            ),
            Self::Mx {
                preference,
                exchange,
            } => write!(f, "{preference} {exchange}"),
            Self::Minfo { rmailbx, emailbx } => write!(f, "{rmailbx} {emailbx}"),
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => write!(f, "{priority} {weight} {port} {target}"),
            Self::Txt(txt) => {
                for (at, string) in txt.strings().enumerate() {
                    if at > 0 {
                        f.write_str(" ")?;
                    }
                    write_quoted(f, string)?;
                }
                Ok(())
            }
            // The text form of a key, a signature or a DHCID has no way to write an empty one: the
            // field is the last word, and its reader needs one. The wire form carries one, so such a record
            // writes the generic form of RFC 3597 section 5, which the reader takes back through
            // the wire codec of its type. The
            // reader of DS takes a record with no digest, so DS keeps its text form.
            Self::Dnskey(key) if key.public_key().is_empty() => write_generic(f, self),
            Self::Rrsig(sig) if sig.signature().is_empty() => write_generic(f, self),
            Self::Dhcid(dhcid) if dhcid.data().is_empty() => write_generic(f, self),
            Self::Dnskey(key) => write!(f, "{key}"),
            Self::Rrsig(sig) => write!(f, "{sig}"),
            Self::Ds(ds) => write!(f, "{ds}"),
            // A bitmap that is not the shortest of its types has no text form that reads back.
            Self::Nsec(nsec) if !nsec.has_text_form() => write_generic(f, self),
            Self::Nsec(nsec) => write!(f, "{nsec}"),
            Self::Nsec3(nsec3) => write!(f, "{nsec3}"),
            Self::Nsec3Param(param) => write!(f, "{param}"),
            Self::Dhcid(dhcid) => write!(f, "{dhcid}"),
            Self::Hinfo(hinfo) => write!(f, "{hinfo}"),
            Self::Rp(rp) => write!(f, "{rp}"),
            Self::Naptr(naptr) => write!(f, "{naptr}"),
            // An item that breaks a rule has no text form that reads back, so the record writes
            // the generic form, which carries it.
            Self::Apl(apl) if !apl.has_text_form() => write_generic(f, self),
            Self::Apl(apl) => apl.write_text(f),
            // A tag of other bytes than letters and digits has no text form that reads back.
            Self::Caa(caa) if !caa.has_text_form() => write_generic(f, self),
            Self::Caa(caa) => write!(f, "{caa}"),
            Self::Tlsa(tlsa) => write!(f, "{tlsa}"),
            Self::Sshfp(sshfp) => write!(f, "{sshfp}"),
            Self::Svcb(binding) | Self::Https(binding) => write!(f, "{binding}"),
            Self::Uri(uri) => write!(f, "{uri}"),
            // A digest of fewer than 12 octets has no text form that reads back, so the record
            // writes the generic form, which carries it.
            Self::Zonemd(zonemd) if zonemd.rule_broken().is_some() => write_generic(f, self),
            Self::Zonemd(zonemd) => write!(f, "{zonemd}"),
            Self::Unknown(unknown) => write_hex_generic(f, unknown.data()),
        }
    }
}

/// The generic form of RFC 3597 section 5 for a record of a known type: its wire form, with every
/// name written out in full.
fn write_generic(f: &mut fmt::Formatter<'_>, rdata: &RData<'_>) -> fmt::Result {
    let mut wire = Vec::new();
    rdata.write(&mut wire);
    write_hex_generic(f, &wire)
}

/// `\# <length> <hex>`, the generic form of RFC 3597 section 5. The hex is absent where the data
/// is empty.
fn write_hex_generic(f: &mut fmt::Formatter<'_>, data: &[u8]) -> fmt::Result {
    write!(f, "\\# {}", data.len())?;
    if !data.is_empty() {
        f.write_str(" ")?;
        for byte in data {
            write!(f, "{byte:02X}")?;
        }
    }
    Ok(())
}

/// One character string in quotes: a quote and a backslash escaped, and each byte outside printable
/// ASCII as `\DDD` (RFC 1035 section 5.1). A space stays, because the quotes hold it.
pub(crate) fn write_quoted(f: &mut fmt::Formatter<'_>, string: &[u8]) -> fmt::Result {
    f.write_str("\"")?;
    for &byte in string {
        match byte {
            b'"' => f.write_str("\\\"")?,
            b'\\' => f.write_str("\\\\")?,
            0x20..=0x7E => fmt::Write::write_char(f, char::from(byte))?,
            other => write!(f, "\\{other:03}")?,
        }
    }
    f.write_str("\"")
}

impl<'a> RData<'a> {
    /// The longest data that a record holds, because RDLENGTH is two bytes on the wire (RFC 1035
    /// section 4.1.3).
    pub const MAX_LEN: usize = 65_535;

    /// The longest character string that a record holds, because its length is one byte (RFC 1035
    /// section 3.3).
    pub const MAX_STRING: usize = 255;

    /// Parse the payload of a record of type `rtype`.
    ///
    /// `message` is the whole DNS message, because a compressed name inside
    /// RDATA points outside the payload. `rdata` is the range the record's
    /// RDLENGTH declared.
    ///
    /// The fields must fill that range exactly. Leftover bytes are rejected
    /// rather than ignored: they mean the sender's idea of the record's shape
    /// differs from ours.
    ///
    /// A type that was opaque before it had a variant, such as TLSA, stays opaque where its payload
    /// does not read as the type. So one record that an upstream server wrote wrong never makes the
    /// whole reply unreadable, as it never did before the type had a variant. None of those types
    /// holds a name, so the bytes mean the same in every message.
    pub fn parse(
        message: &'a [u8],
        rtype: RecordType,
        rdata: Range<usize>,
    ) -> Result<Self, ProtoError> {
        match Self::parse_as_type(message, rtype, rdata.clone()) {
            Err(error) if opaque_when_unread(rtype) => match message.get(rdata) {
                Some(payload) => Ok(Self::Unknown(UnknownRdata {
                    rtype,
                    data: Cow::Borrowed(payload),
                })),
                // A range outside the message is no payload at all.
                None => Err(error),
            },
            parsed => parsed,
        }
    }

    /// The payload of a record outside class IN, for [`Message::parse_keeping_classes`]: opaque, and
    /// not read by its type, because RFC 1035 section 4.1.3 makes its form depend on the class.
    ///
    /// A type with a layout of [`legacy_layout`] has its names read, bounded to the payload in the
    /// stream, and written out in full, and the layout must account for the payload exactly.
    ///
    /// DNAME keeps the rule of its typed reader, whose target RFC 6672 section 2.5 forbids to
    /// compress but which reads a pointer all the same: a payload that is one name, a pointer
    /// included, is that name written out in full, a payload with a pointer that is not one name
    /// is refused, and any other payload stays as it came. So a pointer never stays in the kept
    /// octets of a DNAME, in any class.
    ///
    /// Any other type keeps its octets as they came. Those include NSEC and SVCB, whose names a
    /// sender must not compress (RFC 4034 section 4.1.1, RFC 9460 section 2.2), so their typed
    /// readers take no pointer either. A question type and OPT are refused, as
    /// [`RData::parse_as_type`] refuses them.
    ///
    /// [`Message::parse_keeping_classes`]: crate::Message::parse_keeping_classes
    pub(crate) fn parse_kept(
        message: &'a [u8],
        rtype: RecordType,
        rdata: Range<usize>,
    ) -> Result<Self, ProtoError> {
        if rtype.is_query_only() {
            return Err(ProtoError::QuestionOnlyRecordType {
                offset: rdata.start,
                rtype,
            });
        }
        if rtype.is_pseudo() {
            return Err(ProtoError::MisplacedOptRecord {
                offset: rdata.start,
            });
        }
        if rtype == RecordType::DNAME {
            return Ok(Self::Unknown(match Self::parse(message, rtype, rdata)? {
                Self::Unknown(unknown) => unknown,
                target => {
                    let mut data = Vec::with_capacity(target.wire_len());
                    target.write(&mut data);
                    UnknownRdata {
                        rtype,
                        data: Cow::Owned(data),
                    }
                }
            }));
        }
        let mut reader = Reader::new(message, rdata.clone())?;
        let data = match decompress_legacy(rtype, message, &rdata)? {
            Some(rebuilt) => Cow::Owned(rebuilt),
            None => Cow::Borrowed(reader.rest()),
        };
        Ok(Self::Unknown(UnknownRdata { rtype, data }))
    }

    /// [`RData::parse`] with no way back to opaque data: a payload that does not read as its type
    /// is the error that says why. The generic form of a zone file reads through here, so the
    /// operator learns which field is wrong.
    pub(crate) fn parse_as_type(
        message: &'a [u8],
        rtype: RecordType,
        rdata: Range<usize>,
    ) -> Result<Self, ProtoError> {
        // AXFR, IXFR, MAILA, MAILB, and ANY are QTYPEs. They are legal in a
        // question and never the type of a stored record (RFC 1035 section
        // 3.2.3). An unknown record that preserved one lets a peer inject data
        // that we later treat as zone or cache content.
        if rtype.is_query_only() {
            return Err(ProtoError::QuestionOnlyRecordType {
                offset: rdata.start,
                rtype,
            });
        }

        // OPT's payload is a list of EDNS options, not record data, and `Edns`
        // owns it. This refusal makes "a Record is never an OPT record" true for
        // constructed values as well as parsed ones. Without it a caller builds
        // an Unknown(OPT) payload and writes it into any section.
        if rtype.is_pseudo() {
            return Err(ProtoError::MisplacedOptRecord {
                offset: rdata.start,
            });
        }

        let mut reader = Reader::new(message, rdata.clone())?;

        let parsed = match rtype {
            RecordType::A => Self::A(Ipv4Addr::from(reader.array::<4>()?)),
            RecordType::AAAA => Self::Aaaa(Ipv6Addr::from(reader.array::<16>()?)),
            RecordType::NS => Self::Ns(reader.name()?),
            RecordType::CNAME => Self::Cname(reader.name()?),
            RecordType::PTR => Self::Ptr(reader.name()?),
            RecordType::SOA => Self::Soa(Soa {
                mname: reader.name()?,
                rname: reader.name()?,
                serial: Serial::new(reader.u32()?),
                refresh: reader.u32()?,
                retry: reader.u32()?,
                expire: reader.u32()?,
                minimum: reader.u32()?,
            }),
            RecordType::MX => Self::Mx {
                preference: reader.u16()?,
                exchange: reader.name()?,
            },
            RecordType::TXT => Self::Txt(reader.txt()?),
            RecordType::MINFO => Self::Minfo {
                rmailbx: reader.name()?,
                emailbx: reader.name()?,
            },
            legacy if is_mail_name(legacy) => Self::MailName(MailName {
                rtype: legacy,
                name: reader.name()?,
            }),
            RecordType::SRV => Self::Srv {
                priority: reader.u16()?,
                weight: reader.u16()?,
                port: reader.u16()?,
                target: reader.name()?,
            },
            RecordType::DNSKEY => {
                let flags = DnskeyFlags::new(reader.u16()?);
                let [protocol, algorithm] = reader.array::<2>()?;
                Self::Dnskey(Dnskey::new(
                    flags,
                    protocol,
                    Algorithm::new(algorithm),
                    reader.rest(),
                ))
            }
            RecordType::RRSIG => {
                let type_covered = RecordType::new(reader.u16()?);
                let [algorithm, labels] = reader.array::<2>()?;
                let original_ttl = reader.u32()?;
                let signature_expiration = reader.u32()?;
                let signature_inception = reader.u32()?;
                let key_tag = reader.u16()?;
                // Read the way the target of an NS record is read, pointer and all. RFC 4034
                // section 3.1.7 binds the sender alone, and the check reads the name in full
                // whatever form it arrived in.
                let signer_name = reader.name()?;
                Self::Rrsig(Rrsig::new(
                    type_covered,
                    Algorithm::new(algorithm),
                    labels,
                    original_ttl,
                    signature_expiration,
                    signature_inception,
                    key_tag,
                    signer_name,
                    reader.rest(),
                ))
            }
            RecordType::DS => {
                let key_tag = reader.u16()?;
                let [algorithm, digest_type] = reader.array::<2>()?;
                Self::Ds(Ds::new(
                    key_tag,
                    Algorithm::new(algorithm),
                    DigestType::new(digest_type),
                    reader.rest(),
                ))
            }
            RecordType::NSEC => {
                // In full: RFC 4034 section 4.1.1 forbids a pointer, and RFC 3597 section 4 asks
                // no reader to follow one in a type newer than it. A pointer here is refused.
                let next_domain_name = reader.full_name()?;
                let at = reader.pos;
                let type_bit_maps = TypeBitmap::new(reader.rest())
                    .ok_or(ProtoError::MalformedTypeBitmap { offset: at })?;
                Self::Nsec(Nsec {
                    next_domain_name,
                    type_bit_maps,
                })
            }
            RecordType::NSEC3 => {
                let [hash_algorithm, flags] = reader.array::<2>()?;
                let iterations = reader.u16()?;
                let salt_length = usize::from(reader.take(1)?[0]);
                let salt = reader.take(salt_length)?;
                let at = reader.pos;
                let hash_length = usize::from(reader.take(1)?[0]);
                let hash = reader.take(hash_length)?;
                let at_bitmap = reader.pos;
                let type_bit_maps = TypeBitmap::new(reader.rest())
                    .ok_or(ProtoError::MalformedTypeBitmap { offset: at_bitmap })?;
                let nsec3 = Nsec3::new(
                    Nsec3Hash::new(hash_algorithm),
                    flags,
                    iterations,
                    salt,
                    hash,
                    type_bit_maps,
                );
                Self::Nsec3(nsec3.ok_or(ProtoError::EmptyNsec3Hash { offset: at })?)
            }
            RecordType::NSEC3PARAM => {
                let [hash_algorithm, flags] = reader.array::<2>()?;
                let iterations = reader.u16()?;
                let salt_length = usize::from(reader.take(1)?[0]);
                let salt = reader.take(salt_length)?;
                // A length octet holds at most 255, so the salt always fits. Bytes after it fail
                // below, where the reader must have used the whole payload.
                let param =
                    Nsec3Param::new(Nsec3Hash::new(hash_algorithm), flags, iterations, salt);
                Self::Nsec3Param(param.ok_or(ProtoError::RdataLengthMismatch {
                    offset: rdata.start,
                    declared: rdata.len(),
                    used: rdata.len(),
                })?)
            }
            RecordType::DNAME => {
                // One name that fills the payload. RFC 6672 section 2.5 forbids compression in
                // the target, but a pointer is read here all the same, as for SRV: the name then
                // goes out in full, where kept bytes would aim at the wrong offset of another
                // message. A payload that is not one name, and holds no pointer, stays opaque, as
                // every DNAME was before it had a variant. The readers of the query path give it
                // no target.
                let mut whole = Reader::new(message, rdata.clone())?;
                let read = whole
                    .name()
                    .and_then(|name| whole.finish(rdata.start).map(|()| name));
                let target = match read {
                    Ok(name) => Some(name),
                    // A payload with a pointer reads one way in this message and another way in
                    // the next one that carries it, so it must read as one name here or not at
                    // all. Kept as bytes, the pointer aims at whatever sits at that offset of the
                    // next message, and the record changes what it means on the way. Found by
                    // the fuzz target `write_within`. A payload with no pointer fails the same way
                    // in every message, so it stays opaque.
                    Err(error) if holds_pointer(message.get(rdata.clone()).unwrap_or_default()) => {
                        return Err(error);
                    }
                    Err(_) => None,
                };
                let payload = reader.rest();
                match target {
                    Some(name) => Self::Dname(name),
                    None => Self::Unknown(UnknownRdata {
                        rtype,
                        data: Cow::Borrowed(payload),
                    }),
                }
            }
            // The data alone, of any length, which a DNS server treats as opaque (RFC 4701
            // section 3.1).
            RecordType::DHCID => Self::Dhcid(Dhcid::new(reader.rest())),
            // Three numbers and the data, which fills the rest (RFC 6698 section 2.1). Any numbers
            // read, and the length that a matching type makes is the zone's to hold.
            RecordType::TLSA => {
                let [usage, selector, matching] = reader.array::<3>()?;
                Self::Tlsa(Tlsa::new(usage, selector, matching, reader.rest()))
            }
            // Two numbers and the fingerprint, which fills the rest (RFC 4255 section 3.1). Any
            // numbers read, and the length that a fingerprint type makes is the zone's to hold.
            RecordType::SSHFP => {
                let [algorithm, fingerprint_type] = reader.array::<2>()?;
                Self::Sshfp(Sshfp::new(algorithm, fingerprint_type, reader.rest()))
            }
            // A priority, a target in full, and the parameters in rising key order, which fill the
            // rest (RFC 9460 section 2.2).
            RecordType::SVCB | RecordType::HTTPS => {
                let offset = reader.pos;
                let binding = ServiceBinding::parse(reader.rest())
                    .map_err(|error| ProtoError::MalformedServiceBinding { offset, error })?;
                match rtype {
                    RecordType::SVCB => Self::Svcb(binding),
                    _ => Self::Https(binding),
                }
            }
            // Two numbers and the target, which fills the rest with no length byte (RFC 7553
            // section 4.5). An empty target is the zone's to refuse.
            RecordType::URI => {
                let priority = reader.u16()?;
                let weight = reader.u16()?;
                Self::Uri(Uri::new(priority, weight, reader.rest()))
            }
            // The serial, the scheme and the algorithm, then the digest, which fills the rest with
            // no length field (RFC 8976 section 2.2). Any numbers and any digest read: the length
            // that an algorithm makes is the verifier's to hold.
            RecordType::ZONEMD => {
                let serial = Serial::new(reader.u32()?);
                let [scheme, algorithm] = reader.array::<2>()?;
                Self::Zonemd(Zonemd::new(serial, scheme, algorithm, reader.rest()))
            }
            // The flags, a tag after its length byte, and the value, which fills the rest (RFC
            // 8659 section 4.1). The rules on the tag and the value are the zone's to hold.
            RecordType::CAA => {
                let [flags, length] = reader.array::<2>()?;
                let tag = reader.take(usize::from(length))?;
                Self::Caa(Caa::from_wire(flags, tag, reader.rest()))
            }
            // Zero or more items, each a family, a prefix, the negation bit with the length of
            // the address part, and the address part (RFC 3123 section 4). The rules on what an
            // item holds are the zone's to hold.
            RecordType::APL => {
                let mut items = Vec::new();
                while reader.remaining() > 0 {
                    let family = reader.u16()?;
                    let [prefix, bits] = reader.array::<2>()?;
                    let address = reader.take(usize::from(bits & 0x7F))?.to_vec();
                    // The length is seven bits, so the part fits `AplItem::MAX_ADDRESS`.
                    if let Some(item) = AplItem::new(family, prefix, bits & 0x80 != 0, address) {
                        items.push(item);
                    }
                }
                Self::Apl(Apl::new(items))
            }
            // Two character strings, which fill the payload.
            RecordType::HINFO => {
                let cpu = reader.character_string()?;
                let os = reader.character_string()?;
                Self::Hinfo(Hinfo::from_wire(cpu, os))
            }
            // Two names. RFC 3597 section 4 lists RP among the types whose names a sender could
            // compress, so a pointer reads here, and the names go out in full.
            RecordType::RP => Self::Rp(Rp {
                mailbox: reader.name()?,
                text: reader.name()?,
            }),
            // Two numbers, three character strings and a name. RFC 3597 section 4 lists NAPTR among
            // the types whose name a sender could compress, so a pointer reads here, and the name
            // goes out in full. The rules of RFC 3403 on the strings are the zone's to hold.
            RecordType::NAPTR => {
                let order = reader.u16()?;
                let preference = reader.u16()?;
                let flags = reader.character_string()?;
                let services = reader.character_string()?;
                let regexp = reader.character_string()?;
                Self::Naptr(Naptr::from_wire(
                    order,
                    preference,
                    flags,
                    services,
                    regexp,
                    reader.name()?,
                ))
            }
            // Everything else, preserved byte for byte. Constructed directly
            // rather than through `UnknownRdata::new`. Reaching this arm already
            // proves the type has no typed variant, and the check above ruled
            // out question-only types.
            other => Self::Unknown(UnknownRdata {
                rtype: other,
                data: match decompress_legacy(other, message, &rdata)? {
                    Some(rebuilt) => {
                        reader.rest();
                        Cow::Owned(rebuilt)
                    }
                    None => Cow::Borrowed(reader.rest()),
                },
            }),
        };

        reader.finish(rdata.start)?;
        Ok(parsed)
    }

    /// Bytes this payload owns on the heap, for the cache's memory bound.
    ///
    /// An estimate, and one that undercounts. It counts the bytes a payload points at and nothing
    /// else: no allocator header, no rounding to a size class, no `Vec` capacity past its length.
    /// The cache names the accounted bytes and the resident bytes apart for that reason. The cache
    /// acts on this number. `crates/cache/tests/memory.rs` measures how far the resident memory
    /// rises beside it.
    ///
    /// Zero for a payload that owns nothing, such as an address.
    pub fn heap_size(&self) -> usize {
        match self {
            Self::A(_) | Self::Aaaa(_) => 0,
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) | Self::Dname(name) => {
                name.wire_len()
            }
            Self::Soa(soa) => soa.mname.wire_len() + soa.rname.wire_len(),
            Self::Mx { exchange, .. } => exchange.wire_len(),
            Self::Txt(txt) => txt.as_bytes().len(),
            Self::MailName(mail) => mail.name().wire_len(),
            Self::Minfo { rmailbx, emailbx } => rmailbx.wire_len() + emailbx.wire_len(),
            Self::Srv { target, .. } => target.wire_len(),
            Self::Dnskey(key) => key.public_key().len(),
            Self::Rrsig(sig) => sig.heap_size(),
            Self::Ds(ds) => ds.digest().len(),
            Self::Nsec(nsec) => {
                nsec.next_domain_name.wire_len() + nsec.type_bit_maps.as_bytes().len()
            }
            Self::Nsec3(nsec3) => nsec3.heap_size(),
            Self::Nsec3Param(param) => param.salt().len(),
            Self::Dhcid(dhcid) => dhcid.data().len(),
            Self::Hinfo(hinfo) => hinfo.cpu().len() + hinfo.os().len(),
            Self::Rp(rp) => rp.mailbox.wire_len() + rp.text.wire_len(),
            Self::Apl(apl) => apl.len(),
            Self::Caa(caa) => caa.tag().len() + caa.value().len(),
            Self::Tlsa(tlsa) => tlsa.data().len(),
            Self::Sshfp(sshfp) => sshfp.fingerprint().len(),
            Self::Svcb(binding) | Self::Https(binding) => binding.heap_size(),
            Self::Uri(uri) => uri.target().len(),
            Self::Zonemd(zonemd) => zonemd.digest().len(),
            Self::Naptr(naptr) => {
                naptr.flags().len()
                    + naptr.services().len()
                    + naptr.regexp().len()
                    + naptr.replacement().wire_len()
            }
            Self::Unknown(unknown) => unknown.data().len(),
        }
    }

    /// An upper bound on the heap that this payload holds, for a budget that must not undercount.
    ///
    /// Each block that the payload owns counts at its capacity, rounded the way an allocator rounds
    /// it ([`crate::heap_block`]), nested parts included: each id of the `alpn` of an SVCB record,
    /// and each item of an APL record and its address. A part that borrows its octets counts 0.
    /// [`RData::heap_size`] is the other reading, for the cache, and it undercounts on purpose.
    pub fn heap_bound(&self) -> usize {
        use crate::heap::{bytes_bound, sum};
        match self {
            Self::A(_) | Self::Aaaa(_) => 0,
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) | Self::Dname(name) => {
                name.heap_bound()
            }
            Self::Soa(soa) => sum([soa.mname.heap_bound(), soa.rname.heap_bound()]),
            Self::Mx { exchange, .. } => exchange.heap_bound(),
            Self::Txt(txt) => bytes_bound(&txt.bytes),
            Self::MailName(mail) => mail.name.heap_bound(),
            Self::Minfo { rmailbx, emailbx } => sum([rmailbx.heap_bound(), emailbx.heap_bound()]),
            Self::Srv { target, .. } => target.heap_bound(),
            Self::Dnskey(key) => key.heap_bound(),
            Self::Rrsig(sig) => sig.heap_bound(),
            Self::Ds(ds) => ds.heap_bound(),
            Self::Nsec(nsec) => sum([
                nsec.next_domain_name.heap_bound(),
                nsec.type_bit_maps.heap_bound(),
            ]),
            Self::Nsec3(nsec3) => nsec3.heap_bound(),
            Self::Nsec3Param(param) => param.heap_bound(),
            Self::Dhcid(dhcid) => dhcid.heap_bound(),
            Self::Hinfo(hinfo) => hinfo.heap_bound(),
            Self::Rp(rp) => sum([rp.mailbox.heap_bound(), rp.text.heap_bound()]),
            Self::Naptr(naptr) => naptr.heap_bound(),
            Self::Apl(apl) => apl.heap_bound(),
            Self::Caa(caa) => caa.heap_bound(),
            Self::Tlsa(tlsa) => tlsa.heap_bound(),
            Self::Sshfp(sshfp) => sshfp.heap_bound(),
            Self::Svcb(binding) | Self::Https(binding) => binding.heap_bound(),
            Self::Uri(uri) => uri.heap_bound(),
            Self::Zonemd(zonemd) => zonemd.heap_bound(),
            Self::Unknown(unknown) => bytes_bound(&unknown.data),
        }
    }

    /// The heap of the parts of this payload, for one that owns a list of them: the slots and the
    /// blocks of the items of an APL record, and of the keys of an SVCB or HTTPS record. An item can
    /// have two octets on the wire and take over 50 in memory, so a bound from the octets of a
    /// record alone undercounts these types.
    ///
    /// 0 for each other type: it owns a fixed number of blocks, which hold the octets of its fields.
    /// Each block counts at its length, as a copy of the payload has it, and rounded as in
    /// [`RData::heap_bound`]. So a payload and its copy have the same number. The spare room of a
    /// list that grew item by item is not in it, and is at most as much again.
    pub fn parts_bound(&self) -> usize {
        match self {
            Self::Apl(apl) => apl.parts_bound(),
            Self::Svcb(binding) | Self::Https(binding) => binding.parts_bound(),
            _ => 0,
        }
    }

    /// Take ownership, so the payload can outlive the packet it was read from.
    ///
    /// This walks the whole payload. A record owns its names and its bytes
    /// separately, so there is no single allocation that makes the rest owned.
    pub fn into_owned(self) -> RData<'static> {
        match self {
            Self::A(address) => RData::A(address),
            Self::Aaaa(address) => RData::Aaaa(address),
            Self::Ns(name) => RData::Ns(name.into_owned()),
            Self::Cname(name) => RData::Cname(name.into_owned()),
            Self::Dname(name) => RData::Dname(name.into_owned()),
            Self::Ptr(name) => RData::Ptr(name.into_owned()),
            Self::Soa(soa) => RData::Soa(soa.into_owned()),
            Self::Mx {
                preference,
                exchange,
            } => RData::Mx {
                preference,
                exchange: exchange.into_owned(),
            },
            Self::Txt(txt) => RData::Txt(txt.into_owned()),
            Self::MailName(mail) => RData::MailName(mail.into_owned()),
            Self::Minfo { rmailbx, emailbx } => RData::Minfo {
                rmailbx: rmailbx.into_owned(),
                emailbx: emailbx.into_owned(),
            },
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => RData::Srv {
                priority,
                weight,
                port,
                target: target.into_owned(),
            },
            Self::Dnskey(key) => RData::Dnskey(key.into_owned()),
            Self::Rrsig(sig) => RData::Rrsig(sig.into_owned()),
            Self::Ds(ds) => RData::Ds(ds.into_owned()),
            Self::Nsec(nsec) => RData::Nsec(nsec.into_owned()),
            Self::Nsec3(nsec3) => RData::Nsec3(nsec3.into_owned()),
            Self::Nsec3Param(param) => RData::Nsec3Param(param.into_owned()),
            Self::Dhcid(dhcid) => RData::Dhcid(dhcid.into_owned()),
            Self::Hinfo(hinfo) => RData::Hinfo(hinfo.into_owned()),
            Self::Rp(rp) => RData::Rp(rp.into_owned()),
            Self::Naptr(naptr) => RData::Naptr(naptr.into_owned()),
            Self::Apl(apl) => RData::Apl(apl),
            Self::Caa(caa) => RData::Caa(caa.into_owned()),
            Self::Tlsa(tlsa) => RData::Tlsa(tlsa.into_owned()),
            Self::Sshfp(sshfp) => RData::Sshfp(sshfp.into_owned()),
            Self::Svcb(binding) => RData::Svcb(binding.into_owned()),
            Self::Https(binding) => RData::Https(binding.into_owned()),
            Self::Uri(uri) => RData::Uri(uri.into_owned()),
            Self::Zonemd(zonemd) => RData::Zonemd(zonemd.into_owned()),
            Self::Unknown(unknown) => RData::Unknown(unknown.into_owned()),
        }
    }

    /// The type this payload belongs to.
    pub fn record_type(&self) -> RecordType {
        match self {
            Self::A(_) => RecordType::A,
            Self::Aaaa(_) => RecordType::AAAA,
            Self::Ns(_) => RecordType::NS,
            Self::Cname(_) => RecordType::CNAME,
            Self::Ptr(_) => RecordType::PTR,
            Self::Soa(_) => RecordType::SOA,
            Self::Mx { .. } => RecordType::MX,
            Self::Txt(_) => RecordType::TXT,
            Self::MailName(mail) => mail.record_type(),
            Self::Minfo { .. } => RecordType::MINFO,
            Self::Srv { .. } => RecordType::SRV,
            Self::Dnskey(_) => RecordType::DNSKEY,
            Self::Rrsig(_) => RecordType::RRSIG,
            Self::Ds(_) => RecordType::DS,
            Self::Nsec(_) => RecordType::NSEC,
            Self::Nsec3(_) => RecordType::NSEC3,
            Self::Nsec3Param(_) => RecordType::NSEC3PARAM,
            Self::Dname(_) => RecordType::DNAME,
            Self::Dhcid(_) => RecordType::DHCID,
            Self::Hinfo(_) => RecordType::HINFO,
            Self::Rp(_) => RecordType::RP,
            Self::Naptr(_) => RecordType::NAPTR,
            Self::Apl(_) => RecordType::APL,
            Self::Caa(_) => RecordType::CAA,
            Self::Tlsa(_) => RecordType::TLSA,
            Self::Sshfp(_) => RecordType::SSHFP,
            Self::Svcb(_) => RecordType::SVCB,
            Self::Https(_) => RecordType::HTTPS,
            Self::Uri(_) => RecordType::URI,
            Self::Zonemd(_) => RecordType::ZONEMD,
            Self::Unknown(unknown) => unknown.record_type(),
        }
    }

    /// Append the payload with every name written out in full.
    ///
    /// The caller writes RDLENGTH, because the length is known only once this has
    /// run.
    pub fn write(&self, out: &mut Vec<u8>) {
        self.write_compressed(out, &mut NameOffsets::disabled());
    }

    /// The octets that [`RData::write`] appends: the payload with every name in full. A pointer
    /// can make the payload shorter in a message, never longer, so a writer can bound a record by
    /// this before it copies a byte of it.
    pub fn wire_len(&self) -> usize {
        match self {
            Self::A(_) => 4,
            Self::Aaaa(_) => 16,
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) | Self::Dname(name) => {
                name.wire_len()
            }
            // The two names, then five numbers of four octets.
            Self::Soa(soa) => soa.mname.wire_len() + soa.rname.wire_len() + 20,
            Self::Mx { exchange, .. } => 2 + exchange.wire_len(),
            Self::Txt(txt) => txt.as_bytes().len(),
            Self::MailName(mail) => mail.name.wire_len(),
            Self::Minfo { rmailbx, emailbx } => rmailbx.wire_len() + emailbx.wire_len(),
            Self::Srv { target, .. } => 6 + target.wire_len(),
            Self::Dnskey(key) => key.wire_len(),
            Self::Rrsig(sig) => sig.wire_len(),
            Self::Ds(ds) => ds.wire_len(),
            Self::Nsec(nsec) => {
                nsec.next_domain_name.wire_len() + nsec.type_bit_maps.as_bytes().len()
            }
            Self::Nsec3(nsec3) => nsec3.wire_len(),
            Self::Nsec3Param(param) => param.wire_len(),
            Self::Dhcid(dhcid) => dhcid.data().len(),
            // Each string after its length byte.
            Self::Hinfo(hinfo) => 2 + hinfo.cpu().len() + hinfo.os().len(),
            Self::Rp(rp) => rp.mailbox.wire_len() + rp.text.wire_len(),
            Self::Naptr(naptr) => naptr.wire_len(),
            Self::Apl(apl) => apl.len(),
            Self::Caa(caa) => caa.wire_len(),
            Self::Tlsa(tlsa) => tlsa.wire_len(),
            Self::Sshfp(sshfp) => sshfp.wire_len(),
            Self::Svcb(binding) | Self::Https(binding) => binding.wire_len(),
            Self::Uri(uri) => uri.wire_len(),
            Self::Zonemd(zonemd) => zonemd.wire_len(),
            Self::Unknown(unknown) => unknown.data().len(),
        }
    }

    /// Append the payload, compressing the names the wire format allows.
    ///
    /// Only the types RFC 1035 defines can hold a compressed name in their
    /// payload. A receiver knows their layout, so it knows a pointer is a name
    /// and not data. For every later type, RFC 3597 section 4 forbids
    /// compression on write, because a receiver that does not know the type
    /// copies the payload byte for byte and a pointer inside it then aims at the
    /// wrong place. SRV is the type that makes this concrete here, and RFC 2782
    /// says the same about its target.
    pub(crate) fn write_compressed(&self, out: &mut Vec<u8>, offsets: &mut NameOffsets) {
        match self {
            Self::A(address) => out.extend_from_slice(&address.octets()),
            Self::Aaaa(address) => out.extend_from_slice(&address.octets()),
            Self::Ns(name) | Self::Cname(name) | Self::Ptr(name) => {
                name.write_compressed(out, offsets)
            }
            Self::Soa(soa) => {
                soa.mname.write_compressed(out, offsets);
                soa.rname.write_compressed(out, offsets);
                for field in [
                    soa.serial.value(),
                    soa.refresh,
                    soa.retry,
                    soa.expire,
                    soa.minimum,
                ] {
                    out.extend_from_slice(&field.to_be_bytes());
                }
            }
            Self::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                exchange.write_compressed(out, offsets);
            }
            Self::Txt(txt) => out.extend_from_slice(txt.as_bytes()),
            Self::MailName(mail) => mail.name.write_compressed(out, offsets),
            Self::Minfo { rmailbx, emailbx } => {
                rmailbx.write_compressed(out, offsets);
                emailbx.write_compressed(out, offsets);
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                out.extend_from_slice(&priority.to_be_bytes());
                out.extend_from_slice(&weight.to_be_bytes());
                out.extend_from_slice(&port.to_be_bytes());
                // Written in full, but still recorded: a later name that is
                // allowed a pointer can aim at it.
                target.write_uncompressed(out, offsets);
            }
            Self::Dnskey(key) => key.write(out),
            Self::Rrsig(sig) => sig.write(out),
            Self::Ds(ds) => ds.write(out),
            Self::Nsec(nsec) => {
                // In full, but recorded, as for SRV: a later name can aim at it.
                nsec.next_domain_name.write_uncompressed(out, offsets);
                out.extend_from_slice(nsec.type_bit_maps.as_bytes());
            }
            Self::Nsec3(nsec3) => nsec3.write(out),
            Self::Nsec3Param(param) => param.write(out),
            // In full, as RFC 6672 section 2.5 asks, but recorded, as for SRV.
            Self::Dname(name) => name.write_uncompressed(out, offsets),
            Self::Dhcid(dhcid) => out.extend_from_slice(dhcid.data()),
            Self::Hinfo(hinfo) => {
                for string in [hinfo.cpu(), hinfo.os()] {
                    // `Hinfo::new` holds each string to 255 bytes, so the length fits one byte.
                    out.push(u8::try_from(string.len()).unwrap_or(u8::MAX));
                    out.extend_from_slice(string);
                }
            }
            // RFC 3597 section 4 lets a receiver meet a compressed RP, and asks a sender of a type
            // newer than RFC 1035 to write its names in full.
            Self::Rp(rp) => {
                rp.mailbox.write(out);
                rp.text.write(out);
            }
            Self::Naptr(naptr) => naptr.write(out, |name, out| name.write(out)),
            Self::Apl(apl) => apl.write(out),
            Self::Caa(caa) => caa.write(out),
            Self::Tlsa(tlsa) => tlsa.write(out),
            Self::Sshfp(sshfp) => sshfp.write(out),
            Self::Svcb(binding) | Self::Https(binding) => binding.write(out),
            Self::Uri(uri) => uri.write(out),
            Self::Zonemd(zonemd) => zonemd.write(out),
            Self::Unknown(unknown) => out.extend_from_slice(unknown.data()),
        }
    }
}

/// Where the domain names sit inside the payload of a legacy type.
///
/// [RFC 3597 section 4](https://datatracker.ietf.org/doc/html/rfc3597#section-4)
/// asks a receiver to decompress RP, AFSDB, RT, SIG, PX, NXT, and NAPTR even
/// when it does not otherwise interpret them. SRV is on that list too, and this
/// crate parses SRV into a typed variant instead.
///
/// KX is not on the list, and this crate reads it anyway. Its payload is a
/// preference and one name ([RFC 2230 section 3.1](https://datatracker.ietf.org/doc/html/rfc2230#section-3.1)),
/// so there is no doubt about where the name sits, and reading it is better than
/// carrying a stale pointer. RFC 2230 section 3 forbids compressing a KX name,
/// so a KX record that needs this is already non-conformant.
///
/// The layout is only enough to find the names. Nothing else in the payload is
/// examined.
pub(crate) enum Legacy {
    /// `prefix` fixed bytes, then `names` names, then nothing.
    Fixed { prefix: usize, names: usize },
    /// SOA (RFC 1035 section 3.3.13): two names, then the five numbers of 20 bytes, then nothing.
    Soa,
    /// SIG and RRSIG: eighteen fixed bytes, the signer's name, then the signature.
    Sig,
    /// NXT: the next name, then a type bitmap.
    Nxt,
    /// NAPTR (RFC 3403 section 4.1): the order and the preference of 4 bytes, three character
    /// strings, then the replacement name, then nothing.
    Naptr,
}

/// The layout of a legacy type, or `None` for a type we leave alone.
///
/// Two lists. The first is the one RFC 3597 section 4 gives less SRV, RP and NAPTR: AFSDB, RT,
/// SIG, PX, NXT and KX, which have no typed variant, so they are opaque in every class. The second
/// is the types with a typed variant whose names the typed reader reads with a pointer: the eleven
/// types of RFC 1035 whose payload holds names (NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR, MINFO and
/// MX), SRV, RP and NAPTR of RFC 3597 section 4, and RRSIG, whose signer the typed reader reads as
/// it reads the target of an NS. They are typed in class IN, and
/// [`Message::parse_keeping_classes`] keeps them opaque in any other class, so their names are
/// written out in full there, and the canonical form lowercases them (RFC 4034 section 6.2), as the
/// typed writers do. An opaque value of these types comes from that reader alone, because
/// [`UnknownRdata::new`] refuses a typed type. DNAME has no layout: that reader keeps it by the
/// rule of its typed reader.
///
/// [`Message::parse_keeping_classes`]: crate::Message::parse_keeping_classes
pub(crate) fn legacy_layout(rtype: RecordType) -> Option<Legacy> {
    match rtype.value() {
        // NS, MD, MF, CNAME, MB, MG, MR, PTR: one name.
        2..=5 | 7..=9 | 12 => Some(Legacy::Fixed {
            prefix: 0,
            names: 1,
        }),
        6 => Some(Legacy::Soa),
        // MINFO: two names.
        14 => Some(Legacy::Fixed {
            prefix: 0,
            names: 2,
        }),
        // MX: a preference, then a host.
        15 => Some(Legacy::Fixed {
            prefix: 2,
            names: 1,
        }),
        18 | 21 | 36 => Some(Legacy::Fixed {
            prefix: 2,
            names: 1,
        }), // AFSDB, RT, KX: a number, then a host
        26 => Some(Legacy::Fixed {
            prefix: 2,
            names: 2,
        }), // PX: preference, then two names
        // RP: a mailbox, then the name of its TXT record.
        17 => Some(Legacy::Fixed {
            prefix: 0,
            names: 2,
        }),
        // SRV: a priority, a weight and a port, then the target.
        33 => Some(Legacy::Fixed {
            prefix: 6,
            names: 1,
        }),
        24 | 46 => Some(Legacy::Sig),
        30 => Some(Legacy::Nxt),
        35 => Some(Legacy::Naptr),
        _ => None,
    }
}

/// Rebuild the payload of a legacy type with its names written in full.
///
/// A compressed name inside an opaque payload keeps the offset it had in the
/// packet that arrived. In the packet we write, that offset means something
/// else, so the record resolves to the wrong name. Writing the name in full
/// removes the dependence on the offset.
///
/// Returns `Ok(None)` when the type has no known layout, and when the payload
/// matches its layout but held no pointer. The caller then borrows the bytes as
/// they arrived.
///
/// **A payload that does not match its layout is an error, not a fallback.**
/// Keeping bytes we could not read is not the safe answer here: an unresolved
/// pointer among them still means one thing in the packet that arrived and
/// another in the packet we write, so the record would change meaning as it
/// passed through. RFC 3597 section 4 puts these types in reach of a receiver,
/// so a payload we cannot read is malformed rather than opaque.
fn decompress_legacy(
    rtype: RecordType,
    message: &[u8],
    rdata: &Range<usize>,
) -> Result<Option<Vec<u8>>, ProtoError> {
    let Some(layout) = legacy_layout(rtype) else {
        return Ok(None);
    };
    let mut reader = Reader::new(message, rdata.clone())?;
    let mut out = Vec::with_capacity(rdata.len());
    walk_legacy(layout, &mut reader, &mut out, |reader, out| {
        reader.name()?.write(out);
        Ok(())
    })?;
    // The layout has to account for the payload exactly.
    reader.finish(rdata.start)?;

    // Identical bytes mean nothing was compressed, so the caller can borrow.
    let original = message.get(rdata.clone()).unwrap_or_default();
    Ok((out != original).then_some(out))
}

/// The payload of a legacy type with its names read, compressed or not, and written in full in
/// lowercase, and every other field as it came: `None` for a type with no layout. Two payloads that
/// differ only in how their names are compressed, or in the case of a name, give the same octets.
/// A payload that does not match its layout is an error.
pub(crate) fn canonical_legacy(
    rtype: RecordType,
    message: &[u8],
    rdata: &Range<usize>,
) -> Result<Option<Vec<u8>>, ProtoError> {
    let Some(layout) = legacy_layout(rtype) else {
        return Ok(None);
    };
    let mut reader = Reader::new(message, rdata.clone())?;
    let mut out = Vec::with_capacity(rdata.len());
    walk_legacy(layout, &mut reader, &mut out, |reader, out| {
        reader.name()?.write_canonical(out);
        Ok(())
    })?;
    reader.finish(rdata.start)?;
    Ok(Some(out))
}

/// Walk a legacy payload by its layout: copy each field that holds no name into `out`, and hand
/// each name to `name`, which reads it and writes it.
///
/// The parser rebuilds each name in full, and the canonical writer lowercases each one. One walk
/// serves both, so the two cannot read one layout two ways.
pub(crate) fn walk_legacy<'a>(
    layout: Legacy,
    reader: &mut Reader<'a>,
    out: &mut Vec<u8>,
    mut name: impl FnMut(&mut Reader<'a>, &mut Vec<u8>) -> Result<(), ProtoError>,
) -> Result<(), ProtoError> {
    match layout {
        Legacy::Fixed { prefix, names } => {
            out.extend_from_slice(reader.take(prefix)?);
            for _ in 0..names {
                name(reader, out)?;
            }
        }
        Legacy::Soa => {
            name(reader, out)?;
            name(reader, out)?;
            out.extend_from_slice(reader.take(20)?);
        }
        Legacy::Sig => {
            out.extend_from_slice(reader.take(18)?);
            name(reader, out)?;
            out.extend_from_slice(reader.rest());
        }
        Legacy::Nxt => {
            name(reader, out)?;
            out.extend_from_slice(reader.rest());
        }
        Legacy::Naptr => {
            out.extend_from_slice(reader.take(4)?);
            // Each character string as `Reader::character_string` reads it: a length byte, then
            // that many bytes.
            for _ in 0..3 {
                let length = reader.take(1)?;
                out.extend_from_slice(length);
                out.extend_from_slice(reader.take(usize::from(length[0]))?);
            }
            name(reader, out)?;
        }
    }
    Ok(())
}

/// Reads fields out of one record's RDATA.
///
/// Two different bounds apply, which is the whole reason this exists:
///
/// - Fixed-size fields read only inside the RDATA range. A read past it takes
///   the next record's bytes.
/// - Names read from the whole message, because a compression pointer aims
///   outside the range. The bytes a name occupies *in the stream* must still end
///   inside the range.
pub(crate) struct Reader<'a> {
    message: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(message: &'a [u8], rdata: Range<usize>) -> Result<Self, ProtoError> {
        if rdata.end > message.len() || rdata.start > rdata.end {
            return Err(ProtoError::UnexpectedEnd {
                offset: rdata.start,
                needed: rdata.end.saturating_sub(rdata.start),
                available: message.len().saturating_sub(rdata.start),
            });
        }
        Ok(Self {
            message,
            pos: rdata.start,
            end: rdata.end,
        })
    }

    pub(crate) fn remaining(&self) -> usize {
        self.end - self.pos
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8], ProtoError> {
        if self.remaining() < len {
            return Err(ProtoError::UnexpectedEnd {
                offset: self.pos,
                needed: len,
                available: self.remaining(),
            });
        }
        let taken = &self.message[self.pos..self.pos + len];
        self.pos += len;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let bytes = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }

    /// A name, which can be compressed and so can reach outside the payload.
    ///
    /// `parse_within` bounds the bytes read *before* any compression pointer to
    /// the payload, so a lying length byte cannot walk into the next record.
    /// After a pointer the name is outside the payload by design. That makes an
    /// "ends past the payload" check unnecessary rather than merely unlikely.
    fn name(&mut self) -> Result<Name<'a>, ProtoError> {
        let (name, end) = Name::parse_within(self.message, self.pos, self.end)?;
        self.pos = end;
        Ok(name)
    }

    /// A name that must be in full, with no compression pointer.
    ///
    /// A payload kept apart from its message has no message for a pointer to aim at. A pointer in
    /// it aims at the payload's own bytes, and reads a name that the sender never wrote. So the
    /// labels are walked first, and a pointer is refused before anything follows it.
    pub(crate) fn full_name(&mut self) -> Result<Name<'a>, ProtoError> {
        let mut at = self.pos;
        while at < self.end {
            let length = self.message[at];
            if length & label_kind::MASK == label_kind::POINTER {
                return Err(ProtoError::PointerInPayload { offset: at });
            }
            if length == 0 {
                break;
            }
            at += 1 + usize::from(length);
        }
        self.name()
    }

    /// One character string: a length byte, then that many bytes (RFC 1035 section 3.3).
    fn character_string(&mut self) -> Result<&'a [u8], ProtoError> {
        let len = usize::from(self.take(1)?[0]);
        self.take(len)
    }

    /// One or more character strings filling the rest of the payload.
    fn txt(&mut self) -> Result<TxtData<'a>, ProtoError> {
        let start = self.pos;
        if self.remaining() == 0 {
            // RFC 1035 section 3.3.14 requires at least one string. A single
            // zero byte is a legal empty string; zero bytes is not.
            return Err(ProtoError::UnexpectedEnd {
                offset: self.pos,
                needed: 1,
                available: 0,
            });
        }
        while self.remaining() > 0 {
            let len = self.take(1)?[0] as usize;
            self.take(len)?;
        }
        Ok(TxtData {
            bytes: Cow::Borrowed(&self.message[start..self.pos]),
        })
    }

    /// The remainder of the payload, for types we do not interpret.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        let bytes = &self.message[self.pos..self.end];
        self.pos = self.end;
        bytes
    }

    /// The fields must have consumed the payload exactly.
    pub(crate) fn finish(self, declared_start: usize) -> Result<(), ProtoError> {
        if self.pos == self.end {
            return Ok(());
        }
        Err(ProtoError::RdataLengthMismatch {
            offset: declared_start,
            declared: self.end - declared_start,
            used: self.pos - declared_start,
        })
    }
}

#[cfg(test)]
mod tests;
