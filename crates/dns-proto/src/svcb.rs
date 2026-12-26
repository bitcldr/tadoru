//! The data of an SVCB or HTTPS record ([RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460)
//! section 2.2).
//!
//! A priority, a target name, and a list of parameters in key order. [`RData::Svcb`] and
//! [`RData::Https`] hold it, and this module reads and writes it, in the wire form and in the
//! presentation form of section 2.1.

use core::fmt;
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use crate::text::{self, TextError, Word};
use crate::{Name, RData, RecordType, base64};

/// The key of `mandatory`, the keys a client must understand to use the record (RFC 9460
/// section 8).
const MANDATORY: u16 = 0;
/// The key of `alpn`, the protocols an endpoint speaks (RFC 9460 section 7.1).
const ALPN: u16 = 1;
/// The key of `no-default-alpn`, which has no value (RFC 9460 section 7.1).
const NO_DEFAULT_ALPN: u16 = 2;
/// The key of `port` (RFC 9460 section 7.2).
const PORT: u16 = 3;
/// The key of `ipv4hint` (RFC 9460 section 7.3).
const IPV4_HINT: u16 = 4;
/// The key of `ipv6hint` (RFC 9460 section 7.3).
const IPV6_HINT: u16 = 6;
/// The key of `dohpath`, the URI template of a DoH endpoint
/// ([RFC 9461](https://datatracker.ietf.org/doc/html/rfc9461) section 5).
const DOH_PATH: u16 = 7;

/// Why the data of an SVCB record cannot be read, or a value cannot be built.
///
/// Each one makes the record malformed, and RFC 9460 section 2.2 has a client drop the whole set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SvcbError {
    /// Shorter than the two octets of SvcPriority.
    #[error("the data is shorter than its priority")]
    TooShort,
    /// Longer than the 65535 octets that the RDLENGTH of a record holds.
    #[error("the data is longer than a record holds")]
    TooLong,
    /// The TargetName does not read, or it uses a compression pointer, which section 2.2 forbids.
    #[error("the target is not an uncompressed name")]
    Target,
    /// A parameter whose key, length or value runs past the end of the data.
    #[error("a parameter runs past the end of the data")]
    PastEnd,
    /// A key that is not greater than the key before it.
    #[error("key {key} is out of order")]
    OutOfOrder { key: u16 },
    /// The same key twice.
    #[error("key {key} appears twice")]
    Twice { key: u16 },
    /// A value that does not have the format of its key, such as a `port` of three octets.
    #[error("the value of key {key} does not have the format of its key")]
    Value { key: u16 },
    /// [`SvcParam::Unknown`] with a key that this crate reads into a typed variant. Its bytes would
    /// read back as another value.
    #[error("key {key} has a typed variant")]
    Typed { key: u16 },
    /// A `no-default-alpn` with no `alpn` beside it (RFC 9460 section 7.1.1).
    #[error("no-default-alpn needs alpn")]
    NoAlpn,
    /// A key that `mandatory` names and the record does not hold (RFC 9460 section 8).
    #[error("key {key} is mandatory, and the record does not hold it")]
    Unlisted { key: u16 },
}

/// One parameter, typed where this crate knows the key (RFC 9460 section 7, RFC 9461 section 5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SvcParam<'a> {
    /// The protocol identifiers of the endpoint, such as `dot` or `h2`.
    Alpn(Vec<Cow<'a, [u8]>>),
    /// The port of the endpoint, where it is not the default port of the protocol.
    Port(u16),
    /// IPv4 addresses of the target, so a client can connect before it asks for them.
    Ipv4Hint(Vec<Ipv4Addr>),
    /// IPv6 addresses of the target.
    Ipv6Hint(Vec<Ipv6Addr>),
    /// The URI template of a DoH endpoint, such as `/dns-query{?dns}`.
    DohPath(Cow<'a, str>),
    /// A key with no typed variant, with its value as it came.
    ///
    /// The keys `mandatory` and `no-default-alpn` land here too, and their values are still held
    /// to the format of their key.
    Unknown { key: u16, value: Cow<'a, [u8]> },
}

impl<'a> SvcParam<'a> {
    /// The SvcParamKey on the wire.
    pub fn key(&self) -> u16 {
        match self {
            Self::Alpn(_) => ALPN,
            Self::Port(_) => PORT,
            Self::Ipv4Hint(_) => IPV4_HINT,
            Self::Ipv6Hint(_) => IPV6_HINT,
            Self::DohPath(_) => DOH_PATH,
            Self::Unknown { key, .. } => *key,
        }
    }

    /// Read the value of `key`. Each typed key has one format, and a value that does not fit it
    /// is refused rather than kept as unknown.
    pub(crate) fn parse(key: u16, value: &'a [u8]) -> Result<Self, SvcbError> {
        let refused = SvcbError::Value { key };
        match key {
            ALPN => {
                // At least one identifier, each with a one-octet length that is not zero, and
                // together they fill the value exactly (section 7.1.1).
                let mut ids = Vec::new();
                let mut rest = value;
                while let [length, tail @ ..] = rest {
                    let length = usize::from(*length);
                    if length == 0 || length > tail.len() {
                        return Err(refused);
                    }
                    let (id, tail) = tail.split_at(length);
                    ids.push(Cow::Borrowed(id));
                    rest = tail;
                }
                if ids.is_empty() {
                    return Err(refused);
                }
                Ok(Self::Alpn(ids))
            }
            PORT => match value {
                [high, low] => Ok(Self::Port(u16::from_be_bytes([*high, *low]))),
                _ => Err(refused),
            },
            IPV4_HINT => {
                let (chunks, []) = value.as_chunks::<4>() else {
                    return Err(refused);
                };
                if chunks.is_empty() {
                    return Err(refused);
                }
                Ok(Self::Ipv4Hint(
                    chunks
                        .iter()
                        .map(|octets| Ipv4Addr::from(*octets))
                        .collect(),
                ))
            }
            IPV6_HINT => {
                let (chunks, []) = value.as_chunks::<16>() else {
                    return Err(refused);
                };
                if chunks.is_empty() {
                    return Err(refused);
                }
                Ok(Self::Ipv6Hint(
                    chunks
                        .iter()
                        .map(|octets| Ipv6Addr::from(*octets))
                        .collect(),
                ))
            }
            DOH_PATH => match std::str::from_utf8(value) {
                Ok(text) => Ok(Self::DohPath(Cow::Borrowed(text))),
                Err(_) => Err(refused),
            },
            key if untyped_fits(key, value) => Ok(Self::Unknown {
                key,
                value: Cow::Borrowed(value),
            }),
            _ => Err(refused),
        }
    }

    /// The octets of [`SvcParam::value`], counted without building it. Each sum saturates, so a
    /// list of identifiers that one slice holds many times cannot wrap the count.
    fn value_len(&self) -> usize {
        match self {
            Self::Alpn(ids) => ids.iter().fold(0usize, |sum, id| {
                sum.saturating_add(1).saturating_add(id.len())
            }),
            Self::Port(_) => 2,
            Self::Ipv4Hint(addresses) => addresses.len().saturating_mul(4),
            Self::Ipv6Hint(addresses) => addresses.len().saturating_mul(16),
            Self::DohPath(path) => path.len(),
            Self::Unknown { value, .. } => value.len(),
        }
    }

    /// The octets of the parameter on the wire: the key, the length and the value.
    fn wire_len(&self) -> usize {
        self.value_len().saturating_add(4)
    }

    /// The value on the wire, without the key and the length.
    fn value(&self) -> Cow<'_, [u8]> {
        #[cfg(test)]
        tests::VALUES_BUILT.with(|built| built.set(built.get() + 1));
        match self {
            Self::Alpn(ids) => {
                let mut value = Vec::new();
                for id in ids {
                    // `check` holds each identifier to 1..=255 octets.
                    value.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
                    value.extend_from_slice(id);
                }
                Cow::Owned(value)
            }
            Self::Port(port) => Cow::Owned(port.to_be_bytes().to_vec()),
            Self::Ipv4Hint(addresses) => {
                Cow::Owned(addresses.iter().flat_map(|a| a.octets()).collect())
            }
            Self::Ipv6Hint(addresses) => {
                Cow::Owned(addresses.iter().flat_map(|a| a.octets()).collect())
            }
            Self::DohPath(path) => Cow::Borrowed(path.as_bytes()),
            Self::Unknown { value, .. } => Cow::Borrowed(value),
        }
    }

    /// Refuse a value that the writer would write as bytes the reader does not read back as the
    /// same value.
    fn check(&self) -> Result<(), SvcbError> {
        let key = self.key();
        let fits = match self {
            Self::Alpn(ids) => {
                !ids.is_empty() && ids.iter().all(|id| (1..=255).contains(&id.len()))
            }
            Self::Port(_) => true,
            Self::Ipv4Hint(addresses) => !addresses.is_empty(),
            Self::Ipv6Hint(addresses) => !addresses.is_empty(),
            Self::DohPath(_) => true,
            Self::Unknown { key, value } => {
                if matches!(*key, ALPN | PORT | IPV4_HINT | IPV6_HINT | DOH_PATH) {
                    return Err(SvcbError::Typed { key: *key });
                }
                untyped_fits(*key, value)
            }
        };
        if !fits || u16::try_from(self.value_len()).is_err() {
            return Err(SvcbError::Value { key });
        }
        Ok(())
    }

    /// Take ownership, so the parameter can outlive the packet it was read from.
    pub fn into_owned(self) -> SvcParam<'static> {
        match self {
            Self::Alpn(ids) => SvcParam::Alpn(
                ids.into_iter()
                    .map(|id| Cow::Owned(id.into_owned()))
                    .collect(),
            ),
            Self::Port(port) => SvcParam::Port(port),
            Self::Ipv4Hint(addresses) => SvcParam::Ipv4Hint(addresses),
            Self::Ipv6Hint(addresses) => SvcParam::Ipv6Hint(addresses),
            Self::DohPath(path) => SvcParam::DohPath(Cow::Owned(path.into_owned())),
            Self::Unknown { key, value } => SvcParam::Unknown {
                key,
                value: Cow::Owned(value.into_owned()),
            },
        }
    }
}

/// Whether `value` has the format of `key`, for a key with no typed variant.
///
/// `mandatory` is a list of two-octet keys in strictly rising order, at least one, and never
/// itself. `no-default-alpn` is empty (RFC 9460 sections 7.1.1 and 8). Any other key takes any
/// value.
fn untyped_fits(key: u16, value: &[u8]) -> bool {
    match key {
        MANDATORY => {
            let (pairs, []) = value.as_chunks::<2>() else {
                return false;
            };
            let keys: Vec<u16> = pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect();
            !keys.is_empty()
                && keys.first() != Some(&MANDATORY)
                && keys.windows(2).all(|pair| pair[0] < pair[1])
        }
        NO_DEFAULT_ALPN => value.is_empty(),
        _ => true,
    }
}

/// `start` and each of `lens` added, where the sum stays inside the 65,535 octets of RDLENGTH.
/// `None` as soon as it passes them, or where an addition would wrap, as it can on a 32-bit
/// target, where many values that borrow one large slice add up past `usize::MAX`. It stops at the
/// first length past the bound, so the work is bounded too.
fn bounded_len(start: usize, lens: impl IntoIterator<Item = usize>) -> Option<usize> {
    let most = usize::from(u16::MAX);
    let mut sum = start;
    for len in lens {
        sum = sum.checked_add(len).filter(|&sum| sum <= most)?;
    }
    (sum <= most).then_some(sum)
}

/// Refuse a record that is not self-consistent: a `mandatory` that names a key the record does not
/// hold, and a `no-default-alpn` with no `alpn` (RFC 9460 sections 7.1.1 and 8).
///
/// Self-consistency is a rule of ServiceMode (section 2.4.3). A record in AliasMode, priority 0,
/// is exempt, because a client ignores its keys (section 2.4.2).
///
/// `params` rise by key, which the reader and [`ServiceBinding::new`] hold, and so do the keys of
/// `mandatory`, which [`untyped_fits`] holds. So one walk over both lists finds each listed key,
/// and the work is linear in the data. A search of every parameter for each listed key was
/// quadratic: 10,000 parameters, all listed, took 50 million steps for one record of a reply.
/// A listed key out of order is reported as unlisted, so a list that breaks the
/// order fails closed.
fn consistent(priority: u16, params: &[SvcParam<'_>]) -> Result<(), SvcbError> {
    if priority == 0 {
        return Ok(());
    }
    let holds = |key: u16| params.binary_search_by_key(&key, SvcParam::key).is_ok();
    if holds(NO_DEFAULT_ALPN) && !holds(ALPN) {
        return Err(SvcbError::NoAlpn);
    }
    let Some(SvcParam::Unknown { value, .. }) = params.first().filter(|p| p.key() == MANDATORY)
    else {
        return Ok(());
    };
    let (pairs, _) = value.as_chunks::<2>();
    let mut keys = params.iter().map(SvcParam::key).peekable();
    for pair in pairs {
        let listed = u16::from_be_bytes(*pair);
        while keys
            .next_if(|key| {
                step();
                *key < listed
            })
            .is_some()
        {}
        if keys.next_if_eq(&listed).is_none() {
            return Err(SvcbError::Unlisted { key: listed });
        }
    }
    Ok(())
}

/// One step of the walk of [`consistent`], which a test counts.
#[cfg(test)]
fn step() {
    tests::STEPS.with(|steps| steps.set(steps.get() + 1));
}

#[cfg(not(test))]
fn step() {}

/// One SVCB record's data: a priority, a target, and its parameters in key order.
///
/// The fields are private, and [`ServiceBinding::new`] sorts the parameters and refuses a key
/// twice. So a value with its keys out of order cannot exist, and the writer cannot send one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServiceBinding<'a> {
    priority: u16,
    target: Name<'a>,
    params: Vec<SvcParam<'a>>,
}

impl<'a> ServiceBinding<'a> {
    /// The data for `target` at `priority`, with `params` sorted by key.
    ///
    /// A key twice and a value that does not fit its key are refused, with the errors the reader
    /// gives for the same faults on the wire.
    pub fn new(
        priority: u16,
        target: Name<'a>,
        mut params: Vec<SvcParam<'a>>,
    ) -> Result<Self, SvcbError> {
        params.sort_by_key(SvcParam::key);
        for pair in params.windows(2) {
            if let [first, second] = pair
                && first.key() == second.key()
            {
                return Err(SvcbError::Twice { key: first.key() });
            }
        }
        for param in &params {
            param.check()?;
        }
        consistent(priority, &params)?;
        let lens = params.iter().map(SvcParam::wire_len);
        if bounded_len(2 + target.wire_len(), lens).is_none() {
            return Err(SvcbError::TooLong);
        }
        Ok(Self {
            priority,
            target,
            params,
        })
    }

    /// Read the RDATA of an SVCB or HTTPS record: `data` is the payload and nothing around it.
    ///
    /// The keys must rise strictly, and each typed key must hold a value of its format. A key
    /// this crate does not know is kept as [`SvcParam::Unknown`], so data that reads writes back
    /// as the same octets (RFC 3597).
    pub fn parse(data: &'a [u8]) -> Result<Self, SvcbError> {
        if data.len() > usize::from(u16::MAX) {
            return Err(SvcbError::TooLong);
        }
        let [high, low, ..] = data else {
            return Err(SvcbError::TooShort);
        };
        let priority = u16::from_be_bytes([*high, *low]);
        let (target, end) = Name::parse(data, 2).map_err(|_| SvcbError::Target)?;
        // A name that ends in a pointer takes fewer octets of the data than it holds.
        if end - 2 != target.wire_len() {
            return Err(SvcbError::Target);
        }

        let mut params: Vec<SvcParam<'a>> = Vec::new();
        let mut rest = &data[end..];
        while !rest.is_empty() {
            let [key_high, key_low, length_high, length_low, tail @ ..] = rest else {
                return Err(SvcbError::PastEnd);
            };
            let key = u16::from_be_bytes([*key_high, *key_low]);
            let length = usize::from(u16::from_be_bytes([*length_high, *length_low]));
            let Some((value, tail)) = tail.split_at_checked(length) else {
                return Err(SvcbError::PastEnd);
            };
            if let Some(previous) = params.last().map(SvcParam::key) {
                if key == previous {
                    return Err(SvcbError::Twice { key });
                }
                if key < previous {
                    return Err(SvcbError::OutOfOrder { key });
                }
            }
            params.push(SvcParam::parse(key, value)?);
            rest = tail;
        }
        consistent(priority, &params)?;
        Ok(Self {
            priority,
            target,
            params,
        })
    }

    /// The octets that [`Self::write`] appends: the length of the data with every name in full.
    pub(crate) fn wire_len(&self) -> usize {
        // `new` and `parse` hold the whole to 65,535 octets, so the sum saturates only for a value
        // that no constructor makes.
        self.params
            .iter()
            .fold(2 + self.target.wire_len(), |sum, param| {
                sum.saturating_add(param.wire_len())
            })
    }

    /// Append the RDATA: the priority, the target in full, then each parameter in key order.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.priority.to_be_bytes());
        self.target.write(out);
        for param in &self.params {
            let value = param.value();
            out.extend_from_slice(&param.key().to_be_bytes());
            // `new` and `parse` hold each value to the 16-bit length field.
            out.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(&value);
        }
    }

    /// SvcPriority: 0 is AliasMode, and from 1 a lower value is preferred (section 2.4.1).
    pub fn priority(&self) -> u16 {
        self.priority
    }

    /// TargetName: the endpoint, or the alias in AliasMode.
    pub fn target(&self) -> &Name<'a> {
        &self.target
    }

    /// The parameters, in key order.
    pub fn params(&self) -> &[SvcParam<'a>] {
        &self.params
    }

    /// Which rule of RFC 9460 or RFC 9461 the data breaks, of those that a value can hold, or
    /// `None`.
    ///
    /// The wire reader and [`ServiceBinding::new`] refuse keys out of order, a key twice, and a
    /// `mandatory` or a `no-default-alpn` that does not fit, so no value holds those. key65535 is
    /// reserved as no key (RFC 9460 section 14.3.2), and a `dohpath` is a relative template that
    /// holds the variable `dns` (RFC 9461 section 5).
    pub fn rule_broken(&self) -> Option<&'static str> {
        if self.params.iter().any(|param| param.key() == INVALID_KEY) {
            return Some("key65535 is reserved, and names no key");
        }
        self.params.iter().find_map(|param| match param {
            SvcParam::DohPath(path) => dohpath_fault(path),
            _ => None,
        })
    }

    /// The bytes on the heap that the data points at, for the cache's memory bound.
    pub(crate) fn heap_size(&self) -> usize {
        let param = |param: &SvcParam<'_>| match param {
            SvcParam::Alpn(ids) => {
                ids.len() * size_of::<Cow<'_, [u8]>>()
                    + ids.iter().map(|id| id.len()).sum::<usize>()
            }
            SvcParam::Port(_) => 0,
            SvcParam::Ipv4Hint(addresses) => addresses.len() * size_of::<Ipv4Addr>(),
            SvcParam::Ipv6Hint(addresses) => addresses.len() * size_of::<Ipv6Addr>(),
            SvcParam::DohPath(path) => path.len(),
            SvcParam::Unknown { value, .. } => value.len(),
        };
        self.target.wire_len()
            + self.params.len() * size_of::<SvcParam<'_>>()
            + self.params.iter().map(param).sum::<usize>()
    }

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> ServiceBinding<'static> {
        ServiceBinding {
            priority: self.priority,
            target: self.target.into_owned(),
            params: self.params.into_iter().map(SvcParam::into_owned).collect(),
        }
    }
}

/// The key of `ech`, the configuration of Encrypted Client Hello, which RFC 9460 section 14.3.2
/// registers. Its value has no typed variant, and the presentation form writes it in base64.
const ECH: u16 = 5;
/// The key that RFC 9460 section 14.3.2 reserves as no key at all.
const INVALID_KEY: u16 = 65535;

/// The name of each key that has one in the presentation form (RFC 9460 section 14.3.2, RFC 9461
/// section 5). Every other key is `keyNNNNN`.
const KEY_NAMES: [(&str, u16); 8] = [
    ("mandatory", MANDATORY),
    ("alpn", ALPN),
    ("no-default-alpn", NO_DEFAULT_ALPN),
    ("port", PORT),
    ("ipv4hint", IPV4_HINT),
    ("ech", ECH),
    ("ipv6hint", IPV6_HINT),
    ("dohpath", DOH_PATH),
];

/// The name of a key in the presentation form.
fn key_name(key: u16) -> Cow<'static, str> {
    match KEY_NAMES.iter().find(|(_, known)| *known == key) {
        Some((name, _)) => Cow::Borrowed(name),
        None => Cow::Owned(format!("key{key}")),
    }
}

/// A key from its name in the presentation form, and whether the name was `keyNNNNN`. The value
/// of such a key is the wire form of the value, whatever the key (RFC 9460 section 2.1), and its
/// digits carry no leading zero.
fn key_of(name: &str) -> Option<(u16, bool)> {
    if let Some((_, key)) = KEY_NAMES.iter().find(|(known, _)| *known == name) {
        return Some((*key, false));
    }
    let digits = name.strip_prefix("key")?;
    let plain = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    match plain {
        true => digits.parse::<u16>().ok().map(|key| (key, true)),
        false => None,
    }
}

/// The items of a list value, split at each comma that no backslash escapes, with each escape of
/// the list read (RFC 9460 Appendix A.1). `bytes` is the value with the escapes of its character
/// string already read.
///
/// `wire_of` gives the octets that one item takes on the wire, at least one. Each item is counted
/// as it closes, and the list is refused as soon as its items pass the 65,535 octets of the data of
/// a record. So a value of commas alone holds at most that many items, and not one for each of its
/// octets of text. It is refused where a backslash ends the value or escapes another byte too.
fn value_list(
    bytes: &[u8],
    wire_of: impl Fn(&[u8]) -> usize,
) -> Result<Vec<Vec<u8>>, &'static str> {
    const BACKSLASH: &str = "a backslash ends the value";
    let mut items = Vec::new();
    let mut item = Vec::new();
    let mut wire = 0_usize;
    let mut close = |item: Vec<u8>, items: &mut Vec<Vec<u8>>| {
        wire = wire.saturating_add(wire_of(&item));
        if wire > RData::MAX_LEN {
            return Err("the list holds more than the 65,535 octets of the data of a record");
        }
        items.push(item);
        Ok(())
    };
    let mut rest = bytes.iter();
    while let Some(&byte) = rest.next() {
        match byte {
            // A list escapes a comma and a backslash, and nothing else.
            b'\\' => match rest.next().ok_or(BACKSLASH)? {
                &escaped @ (b',' | b'\\') => item.push(escaped),
                _ => return Err(BACKSLASH),
            },
            b',' => close(core::mem::take(&mut item), &mut items)?,
            other => item.push(other),
        }
    }
    close(item, &mut items)?;
    Ok(items)
}

/// Whether a value reads back written bare: printable, and with nothing that ends a word, starts
/// a quote or an escape, or splits a list.
fn reads_bare(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !b"\"\\,;()".contains(byte))
}

/// Which rule of RFC 9461 section 5 a `dohpath` breaks, or `None`. The template is relative and
/// expands into the path of a request, so it starts with `/`. Each expression closes, and one of
/// them holds the variable `dns`.
fn dohpath_fault(template: &str) -> Option<&'static str> {
    if !template.starts_with('/') {
        return Some("a dohpath starts with /, as the path of a request does");
    }
    let mut open = false;
    for byte in template.bytes() {
        match (byte, open) {
            (b'{', false) => open = true,
            (b'}', true) => open = false,
            (b'{' | b'}', _) => return Some("a dohpath closes each { with a }"),
            _ => {}
        }
    }
    if open {
        return Some("a dohpath closes each { with a }");
    }
    match names_dns(template) {
        true => None,
        false => Some("a dohpath holds the variable dns"),
    }
}

/// Whether a URI template holds the variable `dns` in one of its expressions (RFC 6570 section
/// 2.2): an operator, then names, each with a modifier after it.
fn names_dns(template: &str) -> bool {
    template
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}').map(|(expression, _)| expression))
        .any(|expression| {
            let names = expression
                .strip_prefix(['+', '#', '.', '/', ';', '?', '&'])
                .unwrap_or(expression);
            names
                .split(',')
                .any(|spec| spec.split([':', '*']).next() == Some("dns"))
        })
}

/// The most octets that the text of one value holds, once the escapes of its character string are
/// read.
///
/// The text of a list is longer than its wire form. A numbered key in `mandatory`, `key65535,`, is
/// 9 octets of text for 2 on the wire, the most of any item: an address of IPv4 is at most 16 for
/// 4, one of IPv6 40 for 16, and an `alpn` id 2 for each of its octets and its comma. A named key
/// can take more, `no-default-alpn,` is 16 for 2, but there are eight of them, and a value that
/// reads names each once, so they add a fixed amount under a hundred. So a value that `Display`
/// writes holds at most 4.5 octets of text for each octet of the wire and that fixed amount, under
/// 5 times the most data of a record. The bound of the data itself, 65,535 octets, holds after the
/// read, in [`ServiceBinding::new`], and a list stops at it as it is read ([`value_list`]). A bound
/// of 65,535 on the text refused a `mandatory` of 10,000 keys, 20,000 octets on the wire, which
/// `Display` wrote.
const MAX_VALUE_TEXT: usize = 5 * RData::MAX_LEN;

/// One parameter from its word: `key`, `key=value`, or `key="value"` as one paired word.
fn param_of(word: &Word) -> Result<SvcParam<'static>, TextError> {
    if word.quoted() {
        return Err(TextError::QuotedWord);
    }
    let text = word.text();
    let bad = |problem: &'static str| TextError::BadParam {
        word: text::preview(text),
        problem,
    };
    let (name, value) = match text.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (text, None),
    };
    let (key, generic) =
        key_of(name).ok_or_else(|| bad("the key is none that RFC 9460 names, nor keyNNNNN"))?;
    // RFC 9460 sections 7.2, 7.3 and 8 keep escapes out of these values, so a reader stays simple.
    let plain = matches!(key, MANDATORY | PORT | IPV4_HINT | IPV6_HINT);
    if plain && !generic && value.is_some_and(|value| value.contains('\\')) {
        return Err(bad("the value of this key takes no escape"));
    }
    let raw = match value {
        Some(value) => text::bytes_of(&Word::new(value, false), MAX_VALUE_TEXT).map_err(
            |error| match error {
                TextError::BadName { .. } => bad("an escape in the value does not read"),
                other => other,
            },
        )?,
        None => Vec::new(),
    };
    let wire = |raw: &[u8]| {
        SvcParam::parse(key, raw)
            .map(SvcParam::into_owned)
            .map_err(|_| bad("the value does not have the format of its key"))
    };
    if generic {
        return wire(&raw);
    }
    // What an item of each list takes on the wire: an `alpn` id its length octet and at least one
    // more, a key 2 octets, and an address 4 or 16.
    let list = |wire_of: fn(&[u8]) -> usize| value_list(&raw, wire_of).map_err(bad);
    let utf8 = |bytes: Vec<u8>| String::from_utf8(bytes).map_err(|_| bad("the value is not UTF-8"));
    match key {
        MANDATORY => {
            let mut keys = list(|_| 2)?
                .into_iter()
                .map(|item| {
                    let name = utf8(item)?;
                    key_of(&name)
                        .map(|(key, _)| key)
                        .ok_or_else(|| bad("mandatory names a key that is none"))
                })
                .collect::<Result<Vec<u16>, TextError>>()?;
            keys.sort_unstable();
            if keys.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(bad("mandatory names a key twice"));
            }
            let value: Vec<u8> = keys.iter().flat_map(|key| key.to_be_bytes()).collect();
            wire(&value)
        }
        ALPN => Ok(SvcParam::Alpn(
            list(|id| 1 + id.len().max(1))?
                .into_iter()
                .map(Cow::Owned)
                .collect(),
        )),
        PORT => {
            let digits = utf8(raw)?;
            match digits.bytes().all(|byte| byte.is_ascii_digit()) {
                true => digits
                    .parse()
                    .map(SvcParam::Port)
                    .map_err(|_| bad("a port is 0 to 65535")),
                false => Err(bad("a port is 0 to 65535")),
            }
        }
        IPV4_HINT => list(|_| 4)?
            .into_iter()
            .map(|item| {
                utf8(item)?
                    .parse()
                    .map_err(|_| bad("an address does not read"))
            })
            .collect::<Result<Vec<Ipv4Addr>, TextError>>()
            .map(SvcParam::Ipv4Hint),
        IPV6_HINT => list(|_| 16)?
            .into_iter()
            .map(|item| {
                utf8(item)?
                    .parse()
                    .map_err(|_| bad("an address does not read"))
            })
            .collect::<Result<Vec<Ipv6Addr>, TextError>>()
            .map(SvcParam::Ipv6Hint),
        ECH => {
            let bytes = base64::read(&utf8(raw)?).ok_or_else(|| bad("the value is not base64"))?;
            wire(&bytes)
        }
        DOH_PATH => Ok(SvcParam::DohPath(Cow::Owned(utf8(raw)?))),
        // `no-default-alpn`, which takes no value, as the wire reader of its key holds.
        _ => wire(&raw),
    }
}

impl ServiceBinding<'static> {
    /// Read the presentation form of RFC 9460 section 2.1: the priority, the target, and the
    /// parameters in any order, each `key`, `key=value` or `key="value"`. [`ServiceBinding::new`]
    /// puts the keys in order and refuses what the wire reader refuses.
    pub(crate) fn from_words(
        rtype: RecordType,
        words: &[Word],
        origin: &Name<'_>,
    ) -> Result<Self, TextError> {
        let [priority, target, params @ ..] = words else {
            return Err(TextError::MissingWords { rtype });
        };
        let priority = text::small_number_of::<u16>(priority)?;
        let target = text::name_of(target, origin)?;
        let params = params
            .iter()
            .map(param_of)
            .collect::<Result<Vec<_>, TextError>>()?;
        ServiceBinding::new(priority, target, params)
            .map_err(|error| TextError::Binding { rtype, error })
    }
}

/// The presentation form of RFC 9460 section 2.1: the priority, the target, then each parameter in
/// key order.
impl fmt::Display for ServiceBinding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.priority, self.target)?;
        for param in &self.params {
            write!(f, " {param}")?;
        }
        Ok(())
    }
}

/// One parameter in the presentation form: its key, then `=` and its value where it has one. A
/// value is bare where every byte of it reads bare, and quoted with escapes otherwise.
impl fmt::Display for SvcParam<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&key_name(self.key()))?;
        match self {
            Self::Alpn(ids) if ids.iter().all(|id| reads_bare(id)) => {
                let ids: Vec<String> = ids
                    .iter()
                    .map(|id| String::from_utf8_lossy(id).into_owned())
                    .collect();
                write!(f, "={}", ids.join(","))
            }
            Self::Alpn(ids) => {
                // A comma or a backslash of an identifier is escaped once for the list (Appendix
                // A.1), and the quoting escapes each backslash once more.
                let mut list = Vec::new();
                for (at, id) in ids.iter().enumerate() {
                    if at > 0 {
                        list.push(b',');
                    }
                    for &byte in id.iter() {
                        if matches!(byte, b',' | b'\\') {
                            list.push(b'\\');
                        }
                        list.push(byte);
                    }
                }
                f.write_str("=")?;
                crate::rdata::write_quoted(f, &list)
            }
            Self::Port(port) => write!(f, "={port}"),
            Self::Ipv4Hint(addresses) => {
                let addresses: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                write!(f, "={}", addresses.join(","))
            }
            Self::Ipv6Hint(addresses) => {
                let addresses: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                write!(f, "={}", addresses.join(","))
            }
            Self::DohPath(path) => {
                f.write_str("=")?;
                crate::rdata::write_quoted(f, path.as_bytes())
            }
            Self::Unknown {
                key: MANDATORY,
                value,
            } => {
                let (pairs, _) = value.as_chunks::<2>();
                let names: Vec<Cow<'static, str>> = pairs
                    .iter()
                    .map(|pair| key_name(u16::from_be_bytes(*pair)))
                    .collect();
                write!(f, "={}", names.join(","))
            }
            Self::Unknown { key: ECH, value } => {
                f.write_str("=")?;
                base64::write(f, value)
            }
            Self::Unknown { value, .. } if value.is_empty() => Ok(()),
            Self::Unknown { value, .. } => {
                f.write_str("=")?;
                crate::rdata::write_quoted(f, value)
            }
        }
    }
}

impl ServiceBinding<'_> {
    /// The blocks of the keys and of what each one holds, each at its length.
    pub(crate) fn parts_bound(&self) -> usize {
        use crate::heap::{heap_block, items_bound, sum};
        let param = |param: &SvcParam<'_>| match param {
            SvcParam::Alpn(ids) => sum([
                items_bound::<Cow<'_, [u8]>>(ids.len()),
                sum(ids.iter().map(|id| heap_block(id.len()))),
            ]),
            SvcParam::Port(_) => 0,
            SvcParam::Ipv4Hint(addresses) => items_bound::<Ipv4Addr>(addresses.len()),
            SvcParam::Ipv6Hint(addresses) => items_bound::<Ipv6Addr>(addresses.len()),
            SvcParam::DohPath(path) => heap_block(path.len()),
            SvcParam::Unknown { value, .. } => heap_block(value.len()),
        };
        sum([
            items_bound::<SvcParam<'_>>(self.params.len()),
            sum(self.params.iter().map(param)),
        ])
    }

    /// An upper bound on the heap that the data holds: the target, the vector of keys at its
    /// capacity, and what each key holds, each id of `alpn` its own block.
    pub(crate) fn heap_bound(&self) -> usize {
        use crate::heap::{bytes_bound, items_bound, sum, text_bound};
        let param = |param: &SvcParam<'_>| match param {
            SvcParam::Alpn(ids) => sum([
                items_bound::<Cow<'_, [u8]>>(ids.capacity()),
                sum(ids.iter().map(bytes_bound)),
            ]),
            SvcParam::Port(_) => 0,
            SvcParam::Ipv4Hint(addresses) => items_bound::<Ipv4Addr>(addresses.capacity()),
            SvcParam::Ipv6Hint(addresses) => items_bound::<Ipv6Addr>(addresses.capacity()),
            SvcParam::DohPath(path) => text_bound(path),
            SvcParam::Unknown { value, .. } => bytes_bound(value),
        };
        sum([
            self.target.heap_bound(),
            items_bound::<SvcParam<'_>>(self.params.capacity()),
            sum(self.params.iter().map(param)),
        ])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// `example.com.` and `foo.example.com.` and `foo.example.org.` on the wire.
    const EXAMPLE_COM: &[u8] = b"\x07example\x03com\x00";
    const FOO_EXAMPLE_COM: &[u8] = b"\x03foo\x07example\x03com\x00";
    const FOO_EXAMPLE_ORG: &[u8] = b"\x03foo\x07example\x03org\x00";

    fn joined(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    thread_local! {
        /// The steps of the walk of [`consistent`] on this thread, so a test holds it to a linear
        /// count.
        pub(super) static STEPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    thread_local! {
        /// The calls of [`SvcParam::value`] on this thread, so a test can see that a count of
        /// octets built no value. Each thread counts its own, so tests that run at once do not
        /// mix their counts.
        pub(super) static VALUES_BUILT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// The calls of [`SvcParam::value`] that `run` makes on this thread.
    fn values_built(run: impl FnOnce()) -> usize {
        let before = VALUES_BUILT.with(core::cell::Cell::get);
        run();
        VALUES_BUILT.with(core::cell::Cell::get) - before
    }

    /// The sum of the lengths stays inside 65,535, and stops at the first part past it, or at an
    /// addition that wraps. On this 64-bit host the wrap comes from a part of `usize::MAX`; on a
    /// 32-bit target many values that borrow one large slice reach it.
    #[test]
    fn the_length_of_a_binding_is_bounded_and_never_wraps() {
        assert_eq!(bounded_len(2, [100, 200]), Some(302));
        assert_eq!(bounded_len(2, [65_533]), Some(65_535));
        assert_eq!(bounded_len(2, [65_534]), None);
        assert_eq!(bounded_len(2, [65_000, 600]), None);
        assert_eq!(bounded_len(10, [usize::MAX, 1]), None);
        assert_eq!(bounded_len(65_536, []), None);
    }

    /// Many distinct keys, each with a value of 65,000 octets that borrows one slice, are refused
    /// as too long. The control is one such value with no other, which fits.
    #[test]
    fn many_large_values_are_refused_as_too_long() {
        let value = vec![0u8; 65_000];
        let params = |keys: core::ops::RangeInclusive<u16>| {
            keys.map(|key| SvcParam::Unknown {
                key,
                value: Cow::Borrowed(&value[..]),
            })
            .collect::<Vec<_>>()
        };
        let many = ServiceBinding::new(1, Name::root(), params(10..=40));
        assert!(matches!(many, Err(SvcbError::TooLong)), "{:?}", many.err());
        assert!(ServiceBinding::new(1, Name::root(), params(10..=10)).is_ok());
    }

    /// The length of each kind of value, counted without building it, by hand: two identifiers of 2
    /// and 3 octets take 7, a port 2, two IPv4 hints 8, one IPv6 hint 16, a path its octets, and an
    /// unknown value its octets. Each is the length of the value that `write` builds. The count,
    /// the check of a value and `ServiceBinding::new` call `value` not once, and the control,
    /// `write`, calls it once for each parameter. Break: count `self.value().len()` in `value_len`.
    #[test]
    fn the_length_of_each_value_is_counted_without_building_it() {
        let params = [
            (
                SvcParam::Alpn(vec![Cow::Borrowed(&b"h2"[..]), Cow::Borrowed(&b"dot"[..])]),
                7,
            ),
            (SvcParam::Port(853), 2),
            (
                SvcParam::Ipv4Hint(vec![Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST]),
                8,
            ),
            (SvcParam::Ipv6Hint(vec![Ipv6Addr::LOCALHOST]), 16),
            (SvcParam::DohPath(Cow::Borrowed("/dns-query{?dns}")), 16),
            (
                SvcParam::Unknown {
                    key: 9,
                    value: Cow::Borrowed(&b"abc"[..]),
                },
                3,
            ),
        ];
        for (param, len) in &params {
            let counted = values_built(|| {
                assert_eq!(param.value_len(), *len, "{param:?}");
                assert_eq!(param.wire_len(), len + 4, "{param:?}");
                assert_eq!(param.check(), Ok(()), "{param:?}");
            });
            assert_eq!(counted, 0, "{param:?}");
            assert_eq!(values_built(|| assert_eq!(param.value().len(), *len)), 1);
        }
        let params: Vec<SvcParam<'_>> = params.into_iter().map(|(param, _)| param).collect();
        let count = params.len();
        let mut binding = None;
        let built = values_built(|| binding = ServiceBinding::new(1, Name::root(), params).ok());
        assert_eq!(built, 0);
        let binding = binding.expect("the parameters make a binding");
        let mut out = Vec::new();
        assert_eq!(values_built(|| binding.write(&mut out)), count);
        assert_eq!(out.len(), binding.wire_len());
    }

    /// The vectors of RFC 9460 Appendix D, each with its presentation form, its octets, and the
    /// length that the appendix prints.
    fn vectors() -> Vec<(&'static str, Vec<u8>, usize)> {
        vec![
            // Figure 2, AliasMode.
            ("alias", joined(&[b"\x00\x00", FOO_EXAMPLE_COM]), 19),
            // Figure 3: `1 .`
            ("root", b"\x00\x01\x00".to_vec(), 3),
            // Figure 4: `16 foo.example.com. port=53`
            (
                "port",
                joined(&[b"\x00\x10", FOO_EXAMPLE_COM, b"\x00\x03\x00\x02\x00\x35"]),
                25,
            ),
            // Figure 5: `1 foo.example.com. key667=hello`
            (
                "key667",
                joined(&[b"\x00\x01", FOO_EXAMPLE_COM, b"\x02\x9b\x00\x05hello"]),
                28,
            ),
            // Figure 6: `1 foo.example.com. key667="hello\210qoo"`
            (
                "key667_escaped",
                joined(&[
                    b"\x00\x01",
                    FOO_EXAMPLE_COM,
                    b"\x02\x9b\x00\x09hello\xd2qoo",
                ]),
                32,
            ),
            // Figure 7: `1 foo.example.com. ipv6hint="2001:db8::1,2001:db8::53:1"`
            (
                "ipv6hint",
                joined(&[
                    b"\x00\x01",
                    FOO_EXAMPLE_COM,
                    b"\x00\x06\x00\x20",
                    b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01",
                    b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x53\x00\x01",
                ]),
                55,
            ),
            // Figure 8: `1 example.com. ipv6hint="2001:db8:122:344::192.0.2.33"`
            (
                "ipv6hint_mapped",
                joined(&[
                    b"\x00\x01",
                    EXAMPLE_COM,
                    b"\x00\x06\x00\x10",
                    b"\x20\x01\x0d\xb8\x01\x22\x03\x44\x00\x00\x00\x00\xc0\x00\x02\x21",
                ]),
                35,
            ),
            // Figure 9: `16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn
            // ipv4hint=192.0.2.1`
            (
                "mandatory",
                joined(&[
                    b"\x00\x10",
                    FOO_EXAMPLE_ORG,
                    b"\x00\x00\x00\x04\x00\x01\x00\x04",
                    b"\x00\x01\x00\x09\x02h2\x05h3-19",
                    b"\x00\x04\x00\x04\xc0\x00\x02\x01",
                ]),
                48,
            ),
            // Figure 10: `16 foo.example.org. alpn="f\\\\oo\\,bar,h2"`
            (
                "alpn_escaped",
                joined(&[
                    b"\x00\x10",
                    FOO_EXAMPLE_ORG,
                    b"\x00\x01\x00\x0c\x08f\\oo,bar\x02h2",
                ]),
                35,
            ),
        ]
    }

    fn rewritten(binding: &ServiceBinding<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        binding.write(&mut out);
        out
    }

    #[test]
    fn the_vectors_of_rfc_9460_read_and_write_back_to_the_same_bytes() {
        for (label, bytes, length) in vectors() {
            assert_eq!(bytes.len(), length, "{label}");
            let binding = ServiceBinding::parse(&bytes).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(rewritten(&binding), bytes, "{label}");
        }
    }

    /// The typed values of figure 9 read as the appendix prints them.
    #[test]
    fn the_keys_of_figure_9_read_as_their_values() {
        let (_, bytes, _) = vectors().remove(7);
        let binding = ServiceBinding::parse(&bytes).unwrap();
        assert_eq!(binding.priority(), 16);
        assert_eq!(
            binding.target(),
            &Name::from_text("foo.example.org.").unwrap()
        );
        assert_eq!(
            binding.params(),
            [
                SvcParam::Unknown {
                    key: 0,
                    value: Cow::Borrowed(b"\x00\x01\x00\x04".as_slice()),
                },
                SvcParam::Alpn(vec![
                    Cow::Borrowed(b"h2".as_slice()),
                    Cow::Borrowed(b"h3-19")
                ]),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
            ]
        );
    }

    #[test]
    fn a_value_built_with_keys_out_of_order_writes_them_in_order() {
        let binding = ServiceBinding::new(
            1,
            Name::from_text("dns.example.net.").unwrap(),
            vec![
                SvcParam::DohPath(Cow::Borrowed("/dns-query{?dns}")),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 168, 1, 2)]),
                SvcParam::Port(8443),
                SvcParam::Alpn(vec![Cow::Borrowed(b"h2".as_slice())]),
            ],
        )
        .unwrap();
        let keys: Vec<u16> = binding.params().iter().map(SvcParam::key).collect();
        assert_eq!(keys, [1, 3, 4, 7]);
        let bytes = rewritten(&binding);
        assert_eq!(ServiceBinding::parse(&bytes).unwrap(), binding);
    }

    #[test]
    fn a_key_twice_is_refused_on_the_wire_and_in_the_constructor() {
        let bytes = joined(&[
            b"\x00\x01",
            FOO_EXAMPLE_COM,
            b"\x00\x03\x00\x02\x00\x35",
            b"\x00\x03\x00\x02\x00\x36",
        ]);
        assert_eq!(
            ServiceBinding::parse(&bytes),
            Err(SvcbError::Twice { key: 3 })
        );
        assert_eq!(
            ServiceBinding::new(
                1,
                Name::root(),
                vec![SvcParam::Port(53), SvcParam::Port(54)]
            ),
            Err(SvcbError::Twice { key: 3 })
        );
    }

    #[test]
    fn keys_out_of_order_are_refused() {
        let bytes = joined(&[
            b"\x00\x01",
            FOO_EXAMPLE_COM,
            b"\x00\x03\x00\x02\x00\x35",
            b"\x00\x01\x00\x03\x02h2",
        ]);
        assert_eq!(
            ServiceBinding::parse(&bytes),
            Err(SvcbError::OutOfOrder { key: 1 })
        );
    }

    #[test]
    fn a_length_past_the_end_is_refused() {
        for tail in [
            b"\x00\x03\x00\x03\x00\x35".as_slice(),
            b"\x00\x03\x00",
            b"\x00",
        ] {
            let bytes = joined(&[b"\x00\x01", FOO_EXAMPLE_COM, tail]);
            assert_eq!(
                ServiceBinding::parse(&bytes),
                Err(SvcbError::PastEnd),
                "{tail:?}"
            );
        }
    }

    #[test]
    fn data_too_short_for_its_priority_or_target_is_refused() {
        assert_eq!(ServiceBinding::parse(b""), Err(SvcbError::TooShort));
        let mut longest = b"\x00\x01\x00\x00\x09\xff\xf8".to_vec();
        longest.resize(65_535, 0);
        assert!(ServiceBinding::parse(&longest).is_ok());
        longest.push(0);
        assert_eq!(ServiceBinding::parse(&longest), Err(SvcbError::TooLong));
        assert_eq!(ServiceBinding::parse(b"\x00"), Err(SvcbError::TooShort));
        assert_eq!(ServiceBinding::parse(b"\x00\x01"), Err(SvcbError::Target));
        assert_eq!(
            ServiceBinding::parse(b"\x00\x01\x03foo"),
            Err(SvcbError::Target)
        );
    }

    /// Section 2.2 writes the TargetName uncompressed, so a pointer is refused even where it
    /// points at a name inside the data.
    #[test]
    fn a_compressed_target_is_refused() {
        assert_eq!(
            ServiceBinding::parse(b"\x00\x01\xc0\x00"),
            Err(SvcbError::Target)
        );
        assert_eq!(
            ServiceBinding::parse(b"\x00\x01\x01a\xc0\x00"),
            Err(SvcbError::Target)
        );
    }

    #[test]
    fn a_typed_value_of_the_wrong_format_is_refused() {
        for (key, value) in [
            (ALPN, b"".as_slice()),
            (ALPN, b"\x00"),
            (ALPN, b"\x03h2"),
            (ALPN, b"\x02h2\x00"),
            (PORT, b"\x35"),
            (PORT, b"\x00\x00\x35"),
            (IPV4_HINT, b""),
            (IPV4_HINT, b"\xc0\x00\x02"),
            (IPV6_HINT, b""),
            (IPV6_HINT, &[0; 15]),
            (DOH_PATH, b"/\xff"),
            (MANDATORY, b""),
            (MANDATORY, b"\x00"),
            (MANDATORY, b"\x00\x00"),
            (MANDATORY, b"\x00\x03\x00\x01"),
            (MANDATORY, b"\x00\x03\x00\x03"),
            (NO_DEFAULT_ALPN, b"A"),
        ] {
            let mut bytes = joined(&[b"\x00\x01", FOO_EXAMPLE_COM]);
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            bytes.extend_from_slice(value);
            assert_eq!(
                ServiceBinding::parse(&bytes),
                Err(SvcbError::Value { key }),
                "{key} {value:?}"
            );
        }
    }

    /// A `no-default-alpn` with no `alpn` is refused, and one beside an `alpn` reads.
    #[test]
    fn no_default_alpn_needs_an_alpn() {
        let alone = joined(&[b"\x00\x01", FOO_EXAMPLE_COM, b"\x00\x02\x00\x00"]);
        assert_eq!(ServiceBinding::parse(&alone), Err(SvcbError::NoAlpn));
        let beside = joined(&[
            b"\x00\x01",
            FOO_EXAMPLE_COM,
            b"\x00\x01\x00\x03\x02h3\x00\x02\x00\x00",
        ]);
        let binding = ServiceBinding::parse(&beside).unwrap();
        let mut written = Vec::new();
        binding.write(&mut written);
        assert_eq!(written, beside);
    }

    /// A record in AliasMode is no ServiceMode record, so it need not be self-consistent (RFC 9460
    /// sections 2.4.2 and 2.4.3): a client ignores its keys.
    #[test]
    fn a_record_in_alias_mode_need_not_be_self_consistent() {
        let unlisted = joined(&[b"\x00\x00", FOO_EXAMPLE_COM, b"\x00\x00\x00\x02\x00\x03"]);
        let alone = joined(&[b"\x00\x00", FOO_EXAMPLE_COM, b"\x00\x02\x00\x00"]);
        for bytes in [unlisted, alone] {
            let binding = ServiceBinding::parse(&bytes).unwrap();
            assert_eq!(rewritten(&binding), bytes);
        }
        let mandatory = SvcParam::Unknown {
            key: MANDATORY,
            value: Cow::Borrowed(b"\x00\x03".as_slice()),
        };
        assert!(ServiceBinding::new(0, Name::root(), vec![mandatory.clone()]).is_ok());
        assert_eq!(
            ServiceBinding::new(1, Name::root(), vec![mandatory]),
            Err(SvcbError::Unlisted { key: PORT })
        );
    }

    /// The data of a record of priority 1, the root target, `count` empty parameters of the keys
    /// 1000 and up, and a `mandatory` that lists them all.
    fn long_mandatory(count: u16) -> Vec<u8> {
        let mut bytes = b"\x00\x01\x00\x00\x00".to_vec();
        bytes.extend_from_slice(&(count * 2).to_be_bytes());
        for key in 1000..1000 + count {
            bytes.extend_from_slice(&key.to_be_bytes());
        }
        for key in 1000..1000 + count {
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(b"\x00\x00");
        }
        bytes
    }

    /// The steps of the walk of `consistent` that `run` makes on this thread.
    fn steps(run: impl FnOnce()) -> usize {
        let before = STEPS.with(core::cell::Cell::get);
        run();
        STEPS.with(core::cell::Cell::get) - before
    }

    /// A `mandatory` that lists each of 10,000 keys of a record of 60,007 octets is checked in one
    /// walk of both lists: at most a step for each parameter and each listed key, 20,001 in all. A
    /// search of every parameter for each listed key took about 50 million. The
    /// reader and the constructor each walk once, and a last key that the record lacks is still
    /// found.
    #[test]
    fn a_long_mandatory_is_checked_in_linear_steps() {
        let bytes = long_mandatory(10_000);
        assert_eq!(bytes.len(), 60_007);
        let mut parsed = None;
        let read = steps(|| parsed = Some(ServiceBinding::parse(&bytes).unwrap()));
        assert!((10_000..=20_001).contains(&read), "{read} steps");
        let binding = parsed.unwrap();
        assert_eq!(binding.params().len(), 10_001);
        let built = steps(|| {
            let again = ServiceBinding::new(1, Name::root(), binding.params().to_vec());
            assert_eq!(again.as_ref(), Ok(&binding));
        });
        assert!((10_000..=20_001).contains(&built), "{built} steps");

        // The last parameter gone, and its key still listed: refused, in a linear walk too.
        let mut short = bytes.clone();
        short.truncate(short.len() - 4);
        let mut refused = None;
        let walked = steps(|| refused = Some(ServiceBinding::parse(&short)));
        assert_eq!(refused, Some(Err(SvcbError::Unlisted { key: 10_999 })));
        assert!(walked <= 20_001, "{walked} steps");
        // The text form of the record reads back to the same record: the value of its
        // `mandatory` is 80,999 octets of text for 20,000 on the wire.
        let written = binding.to_string();
        let words: Vec<Word> = written
            .split(' ')
            .map(|word| Word::new(word, false))
            .collect();
        let again = ServiceBinding::from_words(RecordType::SVCB, &words, &Name::root()).unwrap();
        assert_eq!(again, binding);
        // A key in the middle gone: refused with that key.
        let mut gap = bytes[..7 + 20_000].to_vec();
        for key in (1000..11_000_u16).filter(|key| *key != 5000) {
            gap.extend_from_slice(&key.to_be_bytes());
            gap.extend_from_slice(b"\x00\x00");
        }
        assert_eq!(
            ServiceBinding::parse(&gap),
            Err(SvcbError::Unlisted { key: 5000 })
        );
    }

    /// The words of `text`, cut at each blank, for a line of no quote.
    fn bare_words(text: &str) -> Vec<Word> {
        text.split(' ').map(|word| Word::new(word, false)).collect()
    }

    /// An HTTPS record whose `ipv4hint` fills the data, 16,382 addresses in 65,535 octets, writes a
    /// text of about 236,000 octets that reads back to the same record.
    #[test]
    fn a_full_ipv4hint_reads_back_from_its_text() {
        let addresses: Vec<Ipv4Addr> = (0..16_382_u32)
            .map(|at| Ipv4Addr::from(0xFFFF_0000 | at))
            .collect();
        let binding =
            ServiceBinding::new(1, Name::root(), vec![SvcParam::Ipv4Hint(addresses)]).unwrap();
        let mut wire = Vec::new();
        binding.write(&mut wire);
        assert_eq!(wire.len(), 65_535);
        let written = binding.to_string();
        assert!(written.len() > 230_000, "{} octets", written.len());
        let again =
            ServiceBinding::from_words(RecordType::HTTPS, &bare_words(&written), &Name::root())
                .unwrap();
        assert_eq!(again, binding);
    }

    /// The text of one value holds 327,675 octets at most: one more is too long, and at the bound
    /// the value is too long for the length of its parameter. A list stops at the 65,535 octets of
    /// the data as it is read, so `alpn` of 327,675 commas is refused before it holds an item for
    /// each, and so is a `mandatory` of 32,768 keys.
    #[test]
    fn a_value_is_bounded_in_its_text_and_a_list_in_its_items() {
        let read = |params: String| {
            ServiceBinding::from_words(
                RecordType::SVCB,
                &bare_words(&format!("0 . {params}")),
                &Name::root(),
            )
        };
        assert_eq!(
            read(format!("key65000={}", "a".repeat(327_676))),
            Err(TextError::StringTooLong {
                bytes: 327_676,
                limit: 327_675
            })
        );
        assert_eq!(
            read(format!("key65000={}", "a".repeat(327_675))),
            Err(TextError::Binding {
                rtype: RecordType::SVCB,
                error: SvcbError::Value { key: 65000 }
            })
        );
        let longer = "the list holds more than the 65,535 octets of the data of a record";
        let refused = |params: String| match read(params) {
            Err(TextError::BadParam { problem, .. }) => problem,
            other => panic!("{other:?}"),
        };
        assert_eq!(refused(format!("alpn={}", ",".repeat(327_675))), longer);
        let keys: Vec<String> = (1..=32_768_u32).map(|key| format!("key{key}")).collect();
        assert_eq!(refused(format!("mandatory={}", keys.join(","))), longer);
        // The control: 32,767 keys fit the list, and the record, in AliasMode so no key need be
        // there, is too long only as a whole.
        let keys: Vec<String> = (1..=32_767_u32).map(|key| format!("key{key}")).collect();
        assert_eq!(
            read(format!("mandatory={}", keys.join(","))),
            Err(TextError::Binding {
                rtype: RecordType::SVCB,
                error: SvcbError::TooLong
            })
        );
    }

    /// A `mandatory` that names a key the record does not hold is refused on the wire and in the
    /// constructor. One that names keys the record holds reads.
    #[test]
    fn a_mandatory_key_must_be_in_the_record() {
        let bytes = joined(&[b"\x00\x01", FOO_EXAMPLE_COM, b"\x00\x00\x00\x02\x00\x03"]);
        assert_eq!(
            ServiceBinding::parse(&bytes),
            Err(SvcbError::Unlisted { key: PORT })
        );
        let mandatory = |keys: &'static [u8]| SvcParam::Unknown {
            key: MANDATORY,
            value: Cow::Borrowed(keys),
        };
        assert_eq!(
            ServiceBinding::new(1, Name::root(), vec![mandatory(b"\x00\x03")]),
            Err(SvcbError::Unlisted { key: PORT })
        );
        let held = ServiceBinding::new(
            1,
            Name::root(),
            vec![SvcParam::Port(53), mandatory(b"\x00\x03")],
        )
        .unwrap();
        let mut bytes = Vec::new();
        held.write(&mut bytes);
        assert_eq!(ServiceBinding::parse(&bytes).unwrap(), held);
    }

    #[test]
    fn the_constructor_refuses_a_value_the_reader_would_refuse() {
        let built = |param| ServiceBinding::new(1, Name::root(), vec![param]);
        assert_eq!(
            built(SvcParam::Alpn(Vec::new())),
            Err(SvcbError::Value { key: ALPN })
        );
        assert_eq!(
            built(SvcParam::Alpn(vec![Cow::Borrowed(b"".as_slice())])),
            Err(SvcbError::Value { key: ALPN })
        );
        assert_eq!(
            built(SvcParam::Alpn(vec![Cow::Owned(vec![b'a'; 256])])),
            Err(SvcbError::Value { key: ALPN })
        );
        assert_eq!(
            built(SvcParam::Ipv4Hint(Vec::new())),
            Err(SvcbError::Value { key: IPV4_HINT })
        );
        assert_eq!(
            built(SvcParam::Ipv6Hint(Vec::new())),
            Err(SvcbError::Value { key: IPV6_HINT })
        );
        assert_eq!(
            built(SvcParam::Unknown {
                key: 9,
                value: Cow::Owned(vec![0; 65_536]),
            }),
            Err(SvcbError::Value { key: 9 })
        );
        assert_eq!(
            built(SvcParam::Unknown {
                key: 9,
                value: Cow::Owned(vec![0; 65_535 - 6]),
            }),
            Err(SvcbError::TooLong)
        );
        assert!(
            built(SvcParam::Unknown {
                key: 9,
                value: Cow::Owned(vec![0; 65_535 - 7]),
            })
            .is_ok()
        );
        assert_eq!(
            built(SvcParam::Unknown {
                key: PORT,
                value: Cow::Borrowed(b"\x00\x35".as_slice()),
            }),
            Err(SvcbError::Typed { key: PORT })
        );
        assert_eq!(
            built(SvcParam::Unknown {
                key: NO_DEFAULT_ALPN,
                value: Cow::Borrowed(b"A".as_slice()),
            }),
            Err(SvcbError::Value {
                key: NO_DEFAULT_ALPN
            })
        );
        assert_eq!(
            built(SvcParam::Unknown {
                key: MANDATORY,
                value: Cow::Borrowed(b"\x00".as_slice()),
            }),
            Err(SvcbError::Value { key: MANDATORY })
        );
    }

    #[test]
    fn data_read_from_a_buffer_outlives_it_once_owned() {
        let (_, bytes, _) = vectors().remove(7);
        let owned = ServiceBinding::parse(&bytes).unwrap().into_owned();
        let mut written = Vec::new();
        owned.write(&mut written);
        drop(bytes);
        assert_eq!(ServiceBinding::parse(&written).unwrap(), owned);
    }

    /// The seeds of the `svcb_parse` fuzz target are the vectors above:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds`.
    #[test]
    fn seeds_for_the_svcb_parse_target() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/svcb_parse");
        // The long `mandatory` of the walk in linear steps, so a campaign starts from the largest
        // record that the check of self-consistency walks.
        let long = ("mandatory_long", long_mandatory(10_000));
        let seeds = vectors()
            .into_iter()
            .map(|(label, bytes, _)| (label, bytes));
        for (label, bytes) in seeds.chain([long]) {
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &bytes).unwrap();
            }
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                bytes,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto seeds"
            );
        }
    }
}
