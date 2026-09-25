//! The EDNS Client Subnet option (RFC 7871 section 6).
//!
//! Part of a client's address, carried in an OPT record, so the server that answers can choose an
//! answer near that client. See `docs/05-recursive-resolver/08-ecs.md`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// The option code (RFC 7871 section 6).
pub const CLIENT_SUBNET: u16 = 8;

/// Why an option cannot be read. Each one is a FORMERR (RFC 7871 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SubnetError {
    /// Shorter than its four fixed octets.
    #[error("the option is shorter than its fixed fields")]
    TooShort,
    /// A FAMILY other than 1 or 2, which has no defined format.
    #[error("family {0} has no defined format")]
    UnknownFamily(u16),
    /// A SOURCE or SCOPE longer than the address of its family.
    #[error("a prefix length of {0} is longer than the address")]
    LengthPastAddress(u8),
    /// More or fewer address octets than SOURCE needs.
    #[error("the address has {octets} octets where its source length needs {needed}")]
    WrongOctets { octets: usize, needed: usize },
    /// A bit set past SOURCE, which the sender must have truncated.
    #[error("the address has a bit set past its source length")]
    BitsPastSource,
}

/// One EDNS Client Subnet option: a family, the bits of the address meant, the bits the answer
/// covers, and the address truncated to the first.
///
/// The fields are private and the constructors check them, so a value of this type always holds an
/// address with no bit set past its source length. Writing one then needs no second check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientSubnet {
    address: IpAddr,
    source: u8,
    scope: u8,
}

impl ClientSubnet {
    /// The option for `address`, truncated to `source` bits, with SCOPE 0 as a query needs. A
    /// `source` past the width of the address is held to the width.
    pub fn new(address: IpAddr, source: u8) -> Self {
        let source = source.min(width_of(address));
        Self {
            address: mask(address, source),
            source,
            scope: 0,
        }
    }

    /// The same, answered with `scope` bits, held to the width of the address.
    #[must_use]
    pub fn with_scope(mut self, scope: u8) -> Self {
        self.scope = scope.min(width_of(self.address));
        self
    }

    /// Read the value of an option of code [`CLIENT_SUBNET`].
    ///
    /// Every rule of section 6 that makes an option unreadable is an error here: an unknown
    /// family, a length past the address, too few or too many octets, and a bit set past SOURCE.
    /// A SCOPE that is not zero is legal in an answer, so it is the reader of a query that refuses
    /// one, with [`ClientSubnet::scope`].
    pub fn parse(value: &[u8]) -> Result<Self, SubnetError> {
        let [family_high, family_low, source, scope, address @ ..] = value else {
            return Err(SubnetError::TooShort);
        };
        let family = u16::from_be_bytes([*family_high, *family_low]);
        let width = match family {
            1 => 32,
            2 => 128,
            other => return Err(SubnetError::UnknownFamily(other)),
        };
        for length in [*source, *scope] {
            if length > width {
                return Err(SubnetError::LengthPastAddress(length));
            }
        }
        let needed = usize::from(source.div_ceil(8));
        if address.len() != needed {
            return Err(SubnetError::WrongOctets {
                octets: address.len(),
                needed,
            });
        }
        let address = match family {
            1 => {
                let mut octets = [0u8; 4];
                octets[..needed].copy_from_slice(address);
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            _ => {
                let mut octets = [0u8; 16];
                octets[..needed].copy_from_slice(address);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        if mask(address, *source) != address {
            return Err(SubnetError::BitsPastSource);
        }
        Ok(Self {
            address,
            source: *source,
            scope: *scope,
        })
    }

    /// The value on the wire: FAMILY, SOURCE, SCOPE, and the octets SOURCE covers.
    pub fn to_value(&self) -> Vec<u8> {
        let family: u16 = match self.address {
            IpAddr::V4(_) => 1,
            IpAddr::V6(_) => 2,
        };
        let octets = match self.address {
            IpAddr::V4(four) => four.octets().to_vec(),
            IpAddr::V6(six) => six.octets().to_vec(),
        };
        let needed = usize::from(self.source.div_ceil(8));
        let mut value = Vec::with_capacity(4 + needed);
        value.extend_from_slice(&family.to_be_bytes());
        value.push(self.source);
        value.push(self.scope);
        value.extend_from_slice(&octets[..needed]);
        value
    }

    /// The address, truncated to [`ClientSubnet::source`] bits.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// SOURCE PREFIX-LENGTH: how many leftmost bits of the address are meant.
    pub fn source(&self) -> u8 {
        self.source
    }

    /// SCOPE PREFIX-LENGTH: how many bits the answer covers. Zero in a query.
    pub fn scope(&self) -> u8 {
        self.scope
    }

    /// Whether the address is IPv6, which is FAMILY 2.
    pub fn is_ipv6(&self) -> bool {
        self.address.is_ipv6()
    }
}

/// How many bits an address of this family holds.
fn width_of(address: IpAddr) -> u8 {
    match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// `address` with every bit past the first `bits` cleared.
fn mask(address: IpAddr, bits: u8) -> IpAddr {
    match address {
        IpAddr::V4(four) => {
            let kept = match bits {
                0 => 0,
                bits => u32::MAX << (32 - u32::from(bits.min(32))),
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(four) & kept))
        }
        IpAddr::V6(six) => {
            let kept = match bits {
                0 => 0,
                bits => u128::MAX << (128 - u32::from(bits.min(128))),
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(six) & kept))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_well_formed_option_round_trips() {
        for (address, source) in [
            ("192.0.2.77", 24),
            ("192.0.2.77", 20),
            ("192.0.2.77", 32),
            ("2001:db8:1234:5678::1", 56),
            ("2001:db8:1234:5678::1", 48),
            ("2001:db8::1", 128),
        ] {
            let option = ClientSubnet::new(ip(address), source).with_scope(source / 2);
            let read = ClientSubnet::parse(&option.to_value()).unwrap();
            assert_eq!(read, option, "{address}/{source}");
        }
    }

    #[test]
    fn the_address_is_truncated_to_its_source() {
        let option = ClientSubnet::new(ip("192.0.2.77"), 24);
        assert_eq!(option.address(), ip("192.0.2.0"));
        assert_eq!(option.to_value(), [0, 1, 24, 0, 192, 0, 2]);
        let odd = ClientSubnet::new(ip("192.0.2.255"), 20);
        assert_eq!(
            odd.to_value(),
            [0, 1, 20, 0, 192, 0, 0],
            "padded to the octet"
        );
    }

    #[test]
    fn a_source_of_zero_carries_no_address_octets() {
        let option = ClientSubnet::new(ip("192.0.2.77"), 0);
        assert_eq!(option.to_value(), [0, 1, 0, 0]);
        assert_eq!(ClientSubnet::parse(&[0, 2, 0, 0]).unwrap().source(), 0);
    }

    #[test]
    fn bits_set_past_the_source_are_refused() {
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 20, 0, 192, 0, 15]),
            Err(SubnetError::BitsPastSource)
        );
    }

    #[test]
    fn too_few_and_too_many_octets_are_refused() {
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 24, 0, 192, 0]),
            Err(SubnetError::WrongOctets {
                octets: 2,
                needed: 3
            })
        );
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 24, 0, 192, 0, 2, 0]),
            Err(SubnetError::WrongOctets {
                octets: 4,
                needed: 3
            })
        );
    }

    #[test]
    fn an_unknown_family_and_a_long_length_are_refused() {
        assert_eq!(
            ClientSubnet::parse(&[0, 3, 0, 0]),
            Err(SubnetError::UnknownFamily(3))
        );
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 33, 0, 1, 2, 3, 4, 5]),
            Err(SubnetError::LengthPastAddress(33))
        );
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 0, 40]),
            Err(SubnetError::LengthPastAddress(40))
        );
        assert_eq!(ClientSubnet::parse(&[0, 1, 0]), Err(SubnetError::TooShort));
    }

    /// A SCOPE in a query is the reader's to refuse, so the option itself reads.
    #[test]
    fn a_scope_is_read_as_it_arrived() {
        assert_eq!(
            ClientSubnet::parse(&[0, 1, 24, 16, 192, 0, 2])
                .unwrap()
                .scope(),
            16
        );
    }
}
