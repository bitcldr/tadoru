//! The data of an SVCB or HTTPS record ([RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460)
//! section 2.2).
//!
//! A priority, a target name, and a list of parameters in key order. The record still rides as
//! [`RData::Unknown`](crate::RData::Unknown) with its type, and this module reads and writes the
//! bytes inside it. See `docs/08-encrypted-transports/08-discovery-of-designated-resolvers.md`.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use thiserror::Error;

use crate::Name;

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
    fn parse(key: u16, value: &'a [u8]) -> Result<Self, SvcbError> {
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

    /// The value on the wire, without the key and the length.
    fn value(&self) -> Cow<'_, [u8]> {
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
        if !fits || u16::try_from(self.value().len()).is_err() {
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

/// Refuse a record that is not self-consistent: a `mandatory` that names a key the record does not
/// hold, and a `no-default-alpn` with no `alpn` (RFC 9460 sections 7.1.1 and 8).
fn consistent(params: &[SvcParam<'_>]) -> Result<(), SvcbError> {
    let holds = |key: u16| params.iter().any(|param| param.key() == key);
    if holds(NO_DEFAULT_ALPN) && !holds(ALPN) {
        return Err(SvcbError::Value {
            key: NO_DEFAULT_ALPN,
        });
    }
    let Some(SvcParam::Unknown { value, .. }) = params.first().filter(|p| p.key() == MANDATORY)
    else {
        return Ok(());
    };
    let (pairs, _) = value.as_chunks::<2>();
    for pair in pairs {
        let listed = u16::from_be_bytes(*pair);
        if !holds(listed) {
            return Err(SvcbError::Value { key: MANDATORY });
        }
    }
    Ok(())
}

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
        consistent(&params)?;
        let built = Self {
            priority,
            target,
            params,
        };
        let length = 2
            + built.target.wire_len()
            + built
                .params
                .iter()
                .map(|param| 4 + param.value().len())
                .sum::<usize>();
        if length > usize::from(u16::MAX) {
            return Err(SvcbError::TooLong);
        }
        Ok(built)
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
        consistent(&params)?;
        Ok(Self {
            priority,
            target,
            params,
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

    /// Take ownership, so the data can outlive the packet it was read from.
    pub fn into_owned(self) -> ServiceBinding<'static> {
        ServiceBinding {
            priority: self.priority,
            target: self.target.into_owned(),
            params: self.params.into_iter().map(SvcParam::into_owned).collect(),
        }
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
        assert_eq!(
            ServiceBinding::parse(&alone),
            Err(SvcbError::Value {
                key: NO_DEFAULT_ALPN
            })
        );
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

    /// A `mandatory` that names a key the record does not hold is refused on the wire and in the
    /// constructor. One that names keys the record holds reads.
    #[test]
    fn a_mandatory_key_must_be_in_the_record() {
        let bytes = joined(&[b"\x00\x01", FOO_EXAMPLE_COM, b"\x00\x00\x00\x02\x00\x03"]);
        assert_eq!(
            ServiceBinding::parse(&bytes),
            Err(SvcbError::Value { key: MANDATORY })
        );
        let mandatory = |keys: &'static [u8]| SvcParam::Unknown {
            key: MANDATORY,
            value: Cow::Borrowed(keys),
        };
        assert_eq!(
            ServiceBinding::new(1, Name::root(), vec![mandatory(b"\x00\x03")]),
            Err(SvcbError::Value { key: MANDATORY })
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
        for (label, bytes, _) in vectors() {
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
