//! The reader of the PROXY protocol header of HAProxy, versions 1 and 2
//! (`08-encrypted-transports/07-proxy-protocol.md`).
//!
//! A load balancer puts the header in front of the data it relays, to name the client. This file
//! reads it and nothing else: no IO and no async code, the same rule as `dns-proto`. It never asks
//! for an octet past the header, so the first octet of the DNS message or of the TLS handshake
//! stays in the socket for the code that reads it next.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The 12 octets that start a version 2 header (section 2.2).
const SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// The fixed part of a version 2 header: the signature, the version and command, the family and
/// transport, and the length.
const V2_FIXED: usize = 16;

/// The longest version 1 line, CR LF included (section 2.1).
const V1_LONGEST: usize = 107;

/// The longest header this reader takes, of either version.
pub const LONGEST: usize = 512;

/// What a PROXY header says, after it was read in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Header {
    /// The sender relayed a client. `source` is that client, `destination` the address the client
    /// reached on the sender.
    Proxied {
        source: SocketAddr,
        destination: SocketAddr,
    },
    /// The sender spoke for itself: version 2 `LOCAL`, version 1 `UNKNOWN`, or an address family
    /// with no IP address in it.
    Local,
}

/// How far the reader got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// The header is not complete. Read exactly `more` octets, then call again.
    Incomplete { more: usize },
    /// The header is complete and took `length` octets of the input.
    Complete { header: Header, length: usize },
}

/// What the header arrived over. A version 2 header names its transport, and it must be this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// TCP, plain or under TLS.
    Stream,
    /// UDP. Each datagram carries its own header.
    Datagram,
}

/// Why a header was refused. Each reason is a label of `dns_proxy_header_failures_total`, and the
/// detail says which rule the header broke, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The input does not start a PROXY header at all.
    Missing(&'static str),
    /// The header breaks a rule of its version.
    Malformed(&'static str),
    /// The header is well formed, and it names something this reader does not take.
    Unsupported(&'static str),
    /// The header is longer than the reader takes.
    TooLong,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(detail) => write!(f, "no PROXY header: {detail}"),
            Self::Malformed(detail) => write!(f, "a malformed PROXY header: {detail}"),
            Self::Unsupported(detail) => write!(f, "an unsupported PROXY header: {detail}"),
            Self::TooLong => write!(
                f,
                "a PROXY header longer than {LONGEST} octets, or a version 1 line past \
                 {V1_LONGEST}"
            ),
        }
    }
}

impl std::error::Error for Refusal {}

impl Refusal {
    /// The `reason` label of the metric.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Missing(_) => "missing",
            Self::Malformed(_) => "malformed",
            Self::Unsupported(_) => "unsupported",
            Self::TooLong => "too_long",
        }
    }
}

/// How the start of what a source outside `proxy_protocol_from` sent compares with a PROXY header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// The input starts with the version 2 signature or with `PROXY `. No DNS message does: the
    /// signature reads as a message with 0x0A51 answers and no question, and `PROXY ` as opcode
    /// 9, which is unassigned.
    Header,
    /// The input is shorter than either start and could still become one.
    Unclear,
    /// The input starts neither way.
    NotAHeader,
}

/// How `input` starts, for the check of a source that the list does not name
/// (`08-encrypted-transports/07-proxy-protocol.md`). A datagram arrives whole, so `Unclear` means
/// a datagram too short to be either.
pub fn start(input: &[u8]) -> Start {
    const V1: &[u8] = b"PROXY ";
    if input.starts_with(&SIGNATURE) || input.starts_with(V1) {
        return Start::Header;
    }
    if SIGNATURE.starts_with(input) || V1.starts_with(input) {
        return Start::Unclear;
    }
    Start::NotAHeader
}

/// Read a header from the start of `input`, which arrived over `carrier`. `input` holds every
/// octet read so far, and no more than the last call asked for.
pub fn read(input: &[u8], carrier: Carrier) -> Result<Read, Refusal> {
    match input.first() {
        None => Ok(Read::Incomplete { more: 1 }),
        Some(b'P') => version_1(input, carrier),
        Some(0x0D) => version_2(input, carrier),
        Some(_) => Err(Refusal::Missing("the first octet starts neither version")),
    }
}

/// Version 1: one line of text that ends in CR LF (section 2.1). The reader takes one octet at a
/// time, so it never reads past the line feed.
fn version_1(input: &[u8], carrier: Carrier) -> Result<Read, Refusal> {
    const PREFIX: &[u8] = b"PROXY ";
    let checked = input.len().min(PREFIX.len());
    if input[..checked] != PREFIX[..checked] {
        return Err(Refusal::Missing("the line does not start with PROXY"));
    }
    // Only a whole prefix makes it a version 1 header, so a datagram that breaks the prefix later
    // is missing a header, the same as when it is read whole. Found by the fuzz target.
    if carrier == Carrier::Datagram && input.len() >= PREFIX.len() {
        return Err(Refusal::Unsupported("version 1 has no form for UDP"));
    }
    // The line ends at the first line feed, wherever the input ends, so octets after it never
    // hide a line past the bound.
    let Some(end) = input.iter().position(|octet| *octet == b'\n') else {
        if input.len() >= V1_LONGEST {
            return Err(Refusal::TooLong);
        }
        return Ok(Read::Incomplete { more: 1 });
    };
    let length = end + 1;
    if length > V1_LONGEST {
        return Err(Refusal::TooLong);
    }
    let line = input[..length]
        .strip_suffix(b"\r\n")
        .ok_or(Refusal::Malformed(
            "a line feed with no carriage return before it",
        ))?;
    let fields = line.get(PREFIX.len()..).unwrap_or_default();
    // With UNKNOWN, the receiver ignores the rest of the line, whatever its octets are.
    if fields == b"UNKNOWN" || fields.starts_with(b"UNKNOWN ") {
        return Ok(Read::Complete {
            header: Header::Local,
            length,
        });
    }
    let text =
        std::str::from_utf8(fields).map_err(|_| Refusal::Malformed("the line is not US-ASCII"))?;
    Ok(Read::Complete {
        header: v1_fields(text)?,
        length,
    })
}

/// The fields of a version 1 line after `PROXY `.
fn v1_fields(fields: &str) -> Result<Header, Refusal> {
    let mut parts = fields.split(' ');
    let protocol = parts.next().unwrap_or_default();
    let (Some(source), Some(destination), Some(source_port), Some(destination_port), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(Refusal::Malformed(
            "version 1 needs five fields, one space apart",
        ));
    };
    let address = |text: &str| -> Result<IpAddr, Refusal> {
        let address = match protocol {
            "TCP4" => text.parse::<Ipv4Addr>().map(IpAddr::V4),
            "TCP6" => text.parse::<Ipv6Addr>().map(IpAddr::V6),
            _ => {
                return Err(Refusal::Unsupported(
                    "a protocol other than TCP4, TCP6 or UNKNOWN",
                ));
            }
        };
        address
            .map(unmapped)
            .map_err(|_| Refusal::Malformed("an address that is not of its protocol"))
    };
    let port = |text: &str| -> Result<u16, Refusal> {
        // A decimal number with no sign and no leading zero, so one port has one spelling.
        let plain = !text.is_empty()
            && text.bytes().all(|octet| octet.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        plain
            .then(|| text.parse::<u16>().ok())
            .flatten()
            .ok_or(Refusal::Malformed(
                "a port that is not a number from 0 to 65535",
            ))
    };
    proxied(
        SocketAddr::new(address(source)?, port(source_port)?),
        SocketAddr::new(address(destination)?, port(destination_port)?),
    )
}

/// Version 2: the binary form (section 2.2). The reader asks for the 16 fixed octets, then for the
/// length that they name.
fn version_2(input: &[u8], carrier: Carrier) -> Result<Read, Refusal> {
    let checked = input.len().min(SIGNATURE.len());
    if input[..checked] != SIGNATURE[..checked] {
        return Err(Refusal::Missing(
            "the octets are not the version 2 signature",
        ));
    }
    if input.len() < V2_FIXED {
        return Ok(Read::Incomplete {
            more: V2_FIXED - input.len(),
        });
    }
    let version = input[12] >> 4;
    let command = input[12] & 0x0F;
    if version != 2 {
        return Err(Refusal::Unsupported("a version other than 2"));
    }
    if command > 1 {
        return Err(Refusal::Unsupported("a command other than LOCAL or PROXY"));
    }
    let length = usize::from(u16::from_be_bytes([input[14], input[15]]));
    let total = V2_FIXED + length;
    if total > LONGEST {
        return Err(Refusal::TooLong);
    }
    if input.len() < total {
        return Ok(Read::Incomplete {
            more: total - input.len(),
        });
    }
    let rest = &input[V2_FIXED..total];
    // LOCAL: the receiver ignores the family, the transport, the addresses and every TLV.
    if command == 0 {
        return Ok(Read::Complete {
            header: Header::Local,
            length: total,
        });
    }
    let family = input[13] >> 4;
    let transport = input[13] & 0x0F;
    match (transport, carrier) {
        (1, Carrier::Stream) | (2, Carrier::Datagram) => {}
        (1 | 2, _) => return Err(Refusal::Unsupported("a transport other than the carrier's")),
        _ => {
            return Err(Refusal::Unsupported(
                "a transport other than STREAM or DGRAM",
            ));
        }
    }
    let (header, block) = match family {
        // UNSPEC and UNIX name no IP address, so the load balancer stands for the client.
        0 => (Header::Local, 0),
        3 => (Header::Local, 216),
        1 => (v2_addresses::<4>(rest)?, 12),
        2 => (v2_addresses::<16>(rest)?, 36),
        _ => {
            return Err(Refusal::Unsupported(
                "a family other than UNSPEC, INET, INET6 or UNIX",
            ));
        }
    };
    let tlvs = rest.get(block..).ok_or(Refusal::Malformed(
        "the length is shorter than the address block",
    ))?;
    check_tlvs(tlvs)?;
    Ok(Read::Complete {
        header,
        length: total,
    })
}

/// The two addresses and ports of a version 2 address block of `N`-octet addresses.
fn v2_addresses<const N: usize>(rest: &[u8]) -> Result<Header, Refusal> {
    let short = Refusal::Malformed("the length is shorter than the address block");
    let octets = |at: usize| -> Result<[u8; N], Refusal> {
        rest.get(at..at + N)
            .and_then(|slice| <[u8; N]>::try_from(slice).ok())
            .ok_or(short)
    };
    let ip = |octets: [u8; N]| -> IpAddr {
        match <[u8; 4]>::try_from(&octets[..]) {
            Ok(v4) if N == 4 => IpAddr::V4(Ipv4Addr::from(v4)),
            _ => {
                let mut v6 = [0u8; 16];
                v6.copy_from_slice(&octets[..16.min(N)]);
                unmapped(IpAddr::V6(Ipv6Addr::from(v6)))
            }
        }
    };
    let port = |at: usize| -> Result<u16, Refusal> {
        rest.get(at..at + 2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .ok_or(short)
    };
    proxied(
        SocketAddr::new(ip(octets(0)?), port(2 * N)?),
        SocketAddr::new(ip(octets(N)?), port(2 * N + 2)?),
    )
}

/// A relayed client, where its address is one that a client rule can name. An IPv4 address in the
/// deprecated compatible form, `::192.0.2.1`, is in a space that no rule names, because the
/// configuration refuses both IPv6 spellings of an IPv4 address. `::` and `::1` mean themselves.
fn proxied(source: SocketAddr, destination: SocketAddr) -> Result<Header, Refusal> {
    // The source is unmapped already, so only the compatible form is left. The rule is `dns-proto`'s,
    // which the HTTP header reads too.
    if dns_proto::ip_net::embeds_ipv4_address(source.ip()) {
        return Err(Refusal::Unsupported(
            "a source in the IPv4-compatible IPv6 form",
        ));
    }
    Ok(Header::Proxied {
        source,
        destination,
    })
}

/// Each TLV entry must fit inside the length: a type octet, a two-octet length and the value. The
/// reader keeps none of them.
fn check_tlvs(mut tlvs: &[u8]) -> Result<(), Refusal> {
    while !tlvs.is_empty() {
        let (Some(high), Some(low)) = (tlvs.get(1), tlvs.get(2)) else {
            return Err(Refusal::Malformed("a TLV entry cut off in its header"));
        };
        let end = 3 + usize::from(u16::from_be_bytes([*high, *low]));
        tlvs = tlvs
            .get(end..)
            .ok_or(Refusal::Malformed("a TLV entry longer than the header"))?;
    }
    Ok(())
}

/// An IPv4 address written as an IPv6 mapped address, in its IPv4 form, so a selector that names
/// the client in IPv4 form matches it.
fn unmapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Feed `input` the way a caller does: as many octets as the last call asked for.
    fn feed(input: &[u8], carrier: Carrier) -> Result<(Header, usize), Refusal> {
        let mut taken = 0;
        loop {
            match read(&input[..taken], carrier)? {
                Read::Incomplete { more } => {
                    assert!(taken + more <= input.len(), "asked past the input");
                    taken += more;
                }
                Read::Complete { header, length } => {
                    assert_eq!(length, taken, "a header that names octets it never read");
                    return Ok((header, length));
                }
            }
        }
    }

    fn proxied(source: &str, destination: &str) -> Header {
        Header::Proxied {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
        }
    }

    fn v2(command: u8, family_transport: u8, body: &[u8]) -> Vec<u8> {
        let mut out = SIGNATURE.to_vec();
        out.push(0x20 | command);
        out.push(family_transport);
        out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        out.extend(body);
        out
    }

    fn inet_body() -> Vec<u8> {
        let mut body = vec![192, 0, 2, 1, 198, 51, 100, 7];
        body.extend(56324u16.to_be_bytes());
        body.extend(853u16.to_be_bytes());
        body
    }

    /// The version 1 examples of section 2.1, and the rest of the line ignored after UNKNOWN.
    #[test]
    fn version_1_reads_the_examples_of_the_text() {
        let line = b"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n";
        assert_eq!(
            feed(line, Carrier::Stream),
            Ok((proxied("192.168.0.1:56324", "192.168.0.11:443"), line.len()))
        );
        let line = b"PROXY TCP6 2001:db8::1 2001:db8::2 4000 853\r\n";
        assert_eq!(
            feed(line, Carrier::Stream).unwrap().0,
            proxied("[2001:db8::1]:4000", "[2001:db8::2]:853")
        );
        for line in [
            &b"PROXY UNKNOWN\r\n"[..],
            b"PROXY UNKNOWN ffff:f...f:ffff 1 2 3\r\n",
            b"PROXY UNKNOWN \xff\x00\r\n",
        ] {
            assert_eq!(feed(line, Carrier::Stream).unwrap().0, Header::Local);
        }
    }

    /// The reader stops at the line feed: the octet after it is never asked for.
    #[test]
    fn version_1_stops_at_the_line_feed() {
        let mut input = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n".to_vec();
        let length = input.len();
        input.extend(b"\x00\x1d");
        assert_eq!(feed(&input, Carrier::Stream).unwrap().1, length);
    }

    /// The refusals of version 1: no UDP form, a line past 107, a bare line feed, a wrong field.
    #[test]
    fn version_1_refuses_what_breaks_a_rule() {
        let refused = |line: &[u8], carrier| feed(line, carrier).unwrap_err().label();
        let line = b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n";
        assert_eq!(refused(line, Carrier::Datagram), "unsupported");
        let mut long = b"PROXY UNKNOWN ".to_vec();
        long.resize(120, b'x');
        assert_eq!(refused(&long, Carrier::Stream), "too_long");
        assert_eq!(refused(b"PROXY UNKNOWN\n", Carrier::Stream), "malformed");
        assert_eq!(refused(b"PROXI TCP4", Carrier::Stream), "missing");
        assert_eq!(
            refused(b"PROXY UDP4 1.2.3.4 1.2.3.4 1 2\r\n", Carrier::Stream),
            "unsupported"
        );
        for line in [
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 1\r\n"[..],
            b"PROXY TCP4 192.0.2.1  192.0.2.2 1 2\r\n",
            b"PROXY TCP4 2001:db8::1 192.0.2.2 1 2\r\n",
            b"PROXY TCP6 192.0.2.1 2001:db8::2 1 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 65536 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 01 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 +1 2\r\n",
            b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2 3\r\n",
        ] {
            assert_eq!(refused(line, Carrier::Stream), "malformed", "{line:?}");
        }
    }

    /// Version 2 with PROXY over INET and INET6, the transport matching the carrier.
    #[test]
    fn version_2_reads_both_families() {
        let header = v2(1, 0x11, &inet_body());
        assert_eq!(
            feed(&header, Carrier::Stream),
            Ok((proxied("192.0.2.1:56324", "198.51.100.7:853"), 28))
        );
        let datagram = v2(1, 0x12, &inet_body());
        assert_eq!(
            feed(&datagram, Carrier::Datagram).unwrap().0,
            proxied("192.0.2.1:56324", "198.51.100.7:853")
        );
        let mut body = Vec::new();
        body.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        body.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        body.extend(4000u16.to_be_bytes());
        body.extend(853u16.to_be_bytes());
        assert_eq!(
            feed(&v2(1, 0x21, &body), Carrier::Stream).unwrap().0,
            proxied("[2001:db8::1]:4000", "[2001:db8::2]:853")
        );
    }

    /// A mapped IPv6 address becomes its IPv4 form, in both versions.
    #[test]
    fn a_mapped_address_reads_as_ipv4() {
        let mut body = Vec::new();
        body.extend("::ffff:192.0.2.1".parse::<Ipv6Addr>().unwrap().octets());
        body.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        body.extend(1u16.to_be_bytes());
        body.extend(2u16.to_be_bytes());
        let Header::Proxied { source, .. } = feed(&v2(1, 0x21, &body), Carrier::Stream).unwrap().0
        else {
            panic!("no client");
        };
        assert_eq!(source, "192.0.2.1:1".parse().unwrap());
        let line = b"PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 1 2\r\n";
        let Header::Proxied { source, .. } = feed(line, Carrier::Stream).unwrap().0 else {
            panic!("no client");
        };
        assert_eq!(source, "192.0.2.1:1".parse().unwrap());
    }

    /// LOCAL ignores the family, the transport, the addresses and the TLV entries, so odd octets
    /// there still get through. UNSPEC and UNIX with PROXY name no client.
    #[test]
    fn local_and_families_without_an_address_name_no_client() {
        let local = v2(0, 0xFF, &[0xAA; 9]);
        assert_eq!(feed(&local, Carrier::Stream), Ok((Header::Local, 25)));
        assert_eq!(
            feed(&v2(1, 0x01, &[]), Carrier::Stream).unwrap().0,
            Header::Local
        );
        assert_eq!(
            feed(&v2(1, 0x31, &[0; 216]), Carrier::Stream).unwrap().0,
            Header::Local
        );
    }

    /// TLV entries that fit the length are walked and dropped. One that runs past it is refused.
    #[test]
    fn tlv_entries_must_fit_the_length() {
        let mut body = inet_body();
        body.extend([0x04, 0x00, 0x04, 0, 0, 0, 0]);
        body.extend([0xE0, 0x00, 0x00]);
        assert!(feed(&v2(1, 0x11, &body), Carrier::Stream).is_ok());
        let mut body = inet_body();
        body.extend([0x04, 0x00, 0x09, 0, 0]);
        assert_eq!(
            feed(&v2(1, 0x11, &body), Carrier::Stream)
                .unwrap_err()
                .label(),
            "malformed"
        );
        let mut body = inet_body();
        body.extend([0x04, 0x00]);
        assert_eq!(
            feed(&v2(1, 0x11, &body), Carrier::Stream)
                .unwrap_err()
                .label(),
            "malformed"
        );
    }

    /// The refusals of version 2, each before an octet past the header is read.
    #[test]
    fn version_2_refuses_what_breaks_a_rule() {
        let label = |input: &[u8], carrier| feed(input, carrier).unwrap_err().label();
        let mut wrong_version = v2(1, 0x11, &inet_body());
        wrong_version[12] = 0x11;
        assert_eq!(label(&wrong_version, Carrier::Stream), "unsupported");
        assert_eq!(
            label(&v2(2, 0x11, &inet_body()), Carrier::Stream),
            "unsupported"
        );
        assert_eq!(
            label(&v2(1, 0x12, &inet_body()), Carrier::Stream),
            "unsupported"
        );
        assert_eq!(
            label(&v2(1, 0x11, &inet_body()), Carrier::Datagram),
            "unsupported"
        );
        assert_eq!(
            label(&v2(1, 0x10, &inet_body()), Carrier::Stream),
            "unsupported"
        );
        assert_eq!(
            label(&v2(1, 0x41, &inet_body()), Carrier::Stream),
            "unsupported"
        );
        assert_eq!(label(&v2(1, 0x11, &[0; 6]), Carrier::Stream), "malformed");
        assert_eq!(
            label(&v2(1, 0x21, &inet_body()), Carrier::Stream),
            "malformed"
        );
        let mut signature = v2(1, 0x11, &inet_body());
        signature[7] = 0x00;
        assert_eq!(label(&signature, Carrier::Stream), "missing");
        assert_eq!(label(b"\x16\x03\x01", Carrier::Stream), "missing");
    }

    /// A length past 512 is refused from the 16 fixed octets, before its octets are asked for.
    #[test]
    fn a_long_header_is_refused_before_its_octets_are_read() {
        let mut fixed = SIGNATURE.to_vec();
        fixed.extend([0x21, 0x11]);
        fixed.extend(497u16.to_be_bytes());
        assert_eq!(read(&fixed, Carrier::Stream), Err(Refusal::TooLong));
        let mut fixed = SIGNATURE.to_vec();
        fixed.extend([0x21, 0x11]);
        fixed.extend(496u16.to_be_bytes());
        assert_eq!(
            read(&fixed, Carrier::Stream),
            Ok(Read::Incomplete { more: 496 })
        );
    }

    /// Every prefix of a header asks for what is missing, never for an octet past the header,
    /// for both versions and for a version 2 header of the full 512 octets.
    #[test]
    fn every_prefix_asks_for_what_is_missing() {
        let mut longest = inet_body();
        longest.extend([0xEE, 0x01, 0xE1]);
        longest.resize(longest.len() + 0x01E1, 0);
        let headers = [
            v2(1, 0x11, &inet_body()),
            v2(1, 0x11, &longest),
            b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n".to_vec(),
        ];
        assert_eq!(headers[1].len(), LONGEST);
        for header in &headers {
            for taken in 0..header.len() {
                match read(&header[..taken], Carrier::Stream).unwrap() {
                    Read::Incomplete { more } => {
                        assert!(taken + more <= header.len(), "asked past the header");
                        assert!(taken + more <= LONGEST, "asked past 512");
                    }
                    Read::Complete { .. } => panic!("complete at {taken}"),
                }
            }
            assert!(read(header, Carrier::Stream).is_ok());
        }
    }

    /// Octets after the line feed of version 1 do not count, and do not hide a long line.
    #[test]
    fn octets_after_the_line_do_not_count() {
        let mut input = b"PROXY UNKNOWN\r\n".to_vec();
        input.extend([b' '; 200]);
        assert_eq!(
            read(&input, Carrier::Stream),
            Ok(Read::Complete {
                header: Header::Local,
                length: 15
            })
        );
        let mut long = b"PROXY UNKNOWN ".to_vec();
        long.resize(110, b' ');
        long.extend(b"\r\n");
        assert_eq!(read(&long, Carrier::Stream), Err(Refusal::TooLong));
    }

    /// A source in the IPv4-compatible form is refused in both versions, and `::1` is not. A word
    /// that only starts with UNKNOWN is not UNKNOWN.
    #[test]
    fn a_compatible_source_and_a_longer_word_are_refused() {
        let line = b"PROXY TCP6 ::192.0.2.1 2001:db8::2 1 2\r\n";
        assert_eq!(
            feed(line, Carrier::Stream).unwrap_err().label(),
            "unsupported"
        );
        // `::1`, `::` and a native IPv6 source pass through unchanged.
        for source in ["::1", "::", "2001:db8::1"] {
            let line = format!("PROXY TCP6 {source} 2001:db8::2 1 2\r\n");
            let (header, _) = feed(line.as_bytes(), Carrier::Stream).unwrap();
            assert_eq!(
                header,
                proxied(&format!("[{source}]:1"), "[2001:db8::2]:2"),
                "{source}"
            );
        }
        let mut body = Vec::new();
        body.extend("::192.0.2.1".parse::<Ipv6Addr>().unwrap().octets());
        body.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        body.extend(1u16.to_be_bytes());
        body.extend(2u16.to_be_bytes());
        assert_eq!(
            feed(&v2(1, 0x21, &body), Carrier::Stream)
                .unwrap_err()
                .label(),
            "unsupported"
        );
        assert_eq!(
            feed(b"PROXY UNKNOWNX\r\n", Carrier::Stream)
                .unwrap_err()
                .label(),
            "malformed"
        );
    }

    /// A datagram is a version 1 header only once its whole prefix is there, so the refusal of a
    /// datagram does not depend on how many octets the reader saw.
    #[test]
    fn a_datagram_is_version_1_only_with_the_whole_prefix() {
        assert_eq!(
            read(b"P", Carrier::Datagram),
            Ok(Read::Incomplete { more: 1 })
        );
        assert_eq!(
            read(b"P\xffe", Carrier::Datagram).unwrap_err().label(),
            "missing"
        );
        assert_eq!(
            read(b"PROXY ", Carrier::Datagram).unwrap_err().label(),
            "unsupported"
        );
    }

    /// The writer of `testing.rs` writes the layout of the text, octet for octet, so the seeds it
    /// writes do not rest on the reader alone.
    #[test]
    fn the_writer_writes_the_layout_of_the_text() {
        use crate::testing::{proxy_v1, proxy_v2};
        let four = proxied("192.0.2.1:56324", "198.51.100.7:853");
        assert_eq!(
            proxy_v1(four),
            b"PROXY TCP4 192.0.2.1 198.51.100.7 56324 853\r\n"
        );
        assert_eq!(proxy_v1(Header::Local), b"PROXY UNKNOWN\r\n");
        assert_eq!(
            proxy_v2(four, Carrier::Datagram, b"\x04\x00\x00"),
            [
                // The signature.
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
                0x21, // version 2, PROXY
                0x12, // INET, DGRAM
                0x00, 0x0F, // 12 octets of addresses and 3 of one TLV entry
                192, 0, 2, 1, 198, 51, 100, 7, // source, destination
                0xDC, 0x04, 0x03, 0x55, // 56324, 853
                0x04, 0x00, 0x00, // a NOOP entry with no value
            ]
        );
        assert_eq!(
            proxy_v2(Header::Local, Carrier::Stream, b""),
            [
                0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00,
                0x00, 0x00,
            ]
        );
    }

    /// What the writer of `testing.rs` writes, `read` gives back, in both versions and over both
    /// carriers. The octets after the header stay unread.
    #[test]
    fn read_gives_back_what_the_writer_wrote() {
        use crate::testing::{proxy_v1, proxy_v2};
        let headers = [
            proxied("192.0.2.1:56324", "198.51.100.7:853"),
            proxied("[2001:db8::1]:4000", "[2001:db8::2]:53"),
            proxied("[::1]:1", "[::]:0"),
            Header::Local,
        ];
        let after = b"\x12\x34\x01\x00";
        for header in headers {
            let mut input = proxy_v1(header);
            let length = input.len();
            input.extend(after);
            assert_eq!(
                feed(&input, Carrier::Stream),
                Ok((header, length)),
                "{header:?}"
            );
            for carrier in [Carrier::Stream, Carrier::Datagram] {
                for tlvs in [&b""[..], b"\x04\x00\x03abc"] {
                    let mut input = proxy_v2(header, carrier, tlvs);
                    let length = input.len();
                    input.extend(after);
                    assert_eq!(
                        feed(&input, carrier),
                        Ok((header, length)),
                        "{header:?} over {carrier:?}"
                    );
                }
            }
        }
    }

    /// The seeds of the `proxy_header` fuzz target, written by the writer of `testing.rs`:
    /// `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p server seeds`. The first octet of a seed is the
    /// carrier the target reads it over, 0 for a stream and 1 for a datagram. A DNS query follows
    /// each header, so the target sees octets past the header that it must leave unread.
    #[test]
    fn seeds_for_the_proxy_header_target() {
        use crate::testing::{proxy_v1, proxy_v2};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/proxy_header");
        let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                      \x07example\x04test\x00\x00\x01\x00\x01";
        let four = proxied("192.0.2.1:56324", "198.51.100.7:853");
        let six = proxied("[2001:db8::1]:4000", "[2001:db8::2]:53");
        // A NOOP entry (type 0x04) that fills the header to exactly 512 octets.
        let mut filler = vec![0x04];
        filler.extend(
            u16::try_from(LONGEST - V2_FIXED - 12 - 3)
                .unwrap()
                .to_be_bytes(),
        );
        filler.resize(LONGEST - V2_FIXED - 12, 0);
        let seeds: [(&str, u8, Vec<u8>); 8] = [
            ("v1_tcp4", 0, proxy_v1(four)),
            ("v1_tcp6", 0, proxy_v1(six)),
            ("v1_unknown", 0, proxy_v1(Header::Local)),
            ("v2_inet_stream", 0, proxy_v2(four, Carrier::Stream, b"")),
            (
                "v2_inet6_datagram",
                1,
                proxy_v2(six, Carrier::Datagram, b""),
            ),
            ("v2_local", 0, proxy_v2(Header::Local, Carrier::Stream, b"")),
            (
                "v2_tlvs",
                0,
                proxy_v2(four, Carrier::Stream, b"\x04\x00\x03abc\x01\x00\x02h2"),
            ),
            ("v2_longest", 1, proxy_v2(four, Carrier::Datagram, &filler)),
        ];
        for (label, carrier, header) in &seeds {
            let mut seed = vec![*carrier];
            seed.extend(header);
            seed.extend(query);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join(label), &seed).unwrap();
            }
            // The checked-in seeds hold the layout: a writer and a reader that change together
            // pass the round trip, and they fail here.
            assert_eq!(
                std::fs::read(dir.join(label)).unwrap(),
                seed,
                "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p server seeds"
            );
            let over = if *carrier == 0 {
                Carrier::Stream
            } else {
                Carrier::Datagram
            };
            assert_eq!(feed(&seed[1..], over).unwrap().1, header.len(), "{label}");
        }
        assert_eq!(seeds[7].2.len(), LONGEST);
    }

    /// The start of what an unlisted source sent: a whole signature or `PROXY ` is a header, a
    /// short prefix of either is unclear, and a DNS message is neither.
    #[test]
    fn the_start_of_a_header_is_told_apart_from_dns() {
        assert_eq!(start(&SIGNATURE), Start::Header);
        assert_eq!(start(b"PROXY TCP4"), Start::Header);
        assert_eq!(start(&SIGNATURE[..5]), Start::Unclear);
        assert_eq!(start(b"PRO"), Start::Unclear);
        assert_eq!(start(b""), Start::Unclear);
        assert_eq!(start(b"\x12\x34\x01\x00"), Start::NotAHeader);
        assert_eq!(start(b"PROXX"), Start::NotAHeader);
    }
}
