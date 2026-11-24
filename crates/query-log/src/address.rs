//! An address as `queries` holds it from version 20: its bytes, 4 for IPv4 and 16 for IPv6.
//!
//! The length gives the family. An IPv4-mapped IPv6 address keeps its 16 bytes, so a read gives
//! back the `IpAddr` that the row was written with.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusqlite::ToSql;
use rusqlite::types::{ToSqlOutput, ValueRef};

/// The longest text of an IPv4 address, `255.255.255.255`. The measure of a redaction writes it as
/// a number in its statement (`room::redaction::HOUR_KEYS`), and a test holds the two together.
#[cfg(test)]
pub(crate) const V4_TEXT: u64 = 15;

/// The longest text of an IPv6 address, eight groups of four digits and seven colons. Held with
/// its statement as [`V4_TEXT`] is.
#[cfg(test)]
pub(crate) const V6_TEXT: u64 = 39;

/// The bytes of one address, with no allocation, which the writer binds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Packed {
    bytes: [u8; 16],
    len: u8,
}

impl Packed {
    pub(crate) fn of(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(v4) => {
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                Self { bytes, len: 4 }
            }
            IpAddr::V6(v6) => Self {
                bytes: v6.octets(),
                len: 16,
            },
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl ToSql for Packed {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Blob(self.bytes())))
    }
}

/// The address of stored bytes, or `None` for a length that is neither 4 nor 16.
pub(crate) fn unpacked(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        return Some(IpAddr::V4(Ipv4Addr::from(v4)));
    }
    <[u8; 16]>::try_from(bytes)
        .ok()
        .map(|v6| IpAddr::V6(Ipv6Addr::from(v6)))
}

/// The address of a column of `queries`: a blob of 4 or 16 bytes. Any other value reads as no
/// address, as a text that did not parse did before version 20.
pub(crate) fn read(value: ValueRef<'_>) -> Option<IpAddr> {
    match value {
        ValueRef::Blob(bytes) => unpacked(bytes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// Each family comes back as it went in, an IPv4-mapped address as IPv6. Break: pack a mapped
    /// address as its 4 bytes, and it reads back as IPv4.
    #[test]
    fn an_address_comes_back_as_it_went_in() {
        for text in [
            "192.0.2.7",
            "0.0.0.0",
            "255.255.255.255",
            "2001:db8::1",
            "::",
            "::ffff:192.0.2.7",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let address: IpAddr = text.parse().unwrap();
            let packed = Packed::of(address);
            assert_eq!(packed.bytes().len(), if address.is_ipv4() { 4 } else { 16 });
            assert_eq!(unpacked(packed.bytes()), Some(address), "{text}");
        }
        assert_eq!(unpacked(&[1, 2, 3]), None);
        assert_eq!(unpacked(&[0; 5]), None);
    }

    /// The bounds of the text are the longest texts that `Display` writes. Break: 38 for IPv6.
    #[test]
    fn the_bounds_of_the_text_are_the_longest_texts() {
        let v4: IpAddr = "255.255.255.255".parse().unwrap();
        let v6: IpAddr = "1111:2222:3333:4444:5555:6666:7777:8888".parse().unwrap();
        let mapped: IpAddr = "::ffff:255.255.255.255".parse().unwrap();
        assert_eq!(v4.to_string().len() as u64, V4_TEXT);
        assert_eq!(v6.to_string().len() as u64, V6_TEXT);
        assert!(mapped.to_string().len() as u64 <= V6_TEXT);
        assert!(
            crate::room::redaction::HOUR_KEYS
                .contains(&format!("WHEN 4 THEN {V4_TEXT} WHEN 16 THEN {V6_TEXT}"))
        );
    }
}
