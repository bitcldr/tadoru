//! The twelve-byte DNS message header (RFC 1035 section 4.1.1).

use crate::{Flags, MessageKind, Opcode, ProtoError};

/// The fixed-size header every DNS message starts with.
///
/// The section counts are promises the sender makes, not facts: a hostile
/// message can claim sixty-five thousand answers in a twenty-byte body. Code
/// that walks sections must trust the remaining bytes, never these numbers.
///
/// For that reason the counts are readable but not publicly writable. `Message`
/// sets them from the sections it actually holds, so a header can never claim
/// records that are not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Chosen by the client, echoed by the server. Part of the anti-spoofing defense of the
    /// resolver.
    pub id: u16,
    pub flags: Flags,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
}

impl Header {
    /// Wire length of a header, always.
    pub const LEN: usize = 12;

    /// Read a header from the start of `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, ProtoError> {
        let bytes: &[u8; Self::LEN] = buf
            .get(..Self::LEN)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(ProtoError::UnexpectedEnd {
                offset: 0,
                needed: Self::LEN,
                available: buf.len(),
            })?;

        Ok(Self {
            id: u16::from_be_bytes([bytes[0], bytes[1]]),
            flags: Flags::from_wire(u16::from_be_bytes([bytes[2], bytes[3]])),
            qdcount: u16::from_be_bytes([bytes[4], bytes[5]]),
            ancount: u16::from_be_bytes([bytes[6], bytes[7]]),
            nscount: u16::from_be_bytes([bytes[8], bytes[9]]),
            arcount: u16::from_be_bytes([bytes[10], bytes[11]]),
        })
    }

    /// Append this header to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_wire().to_be_bytes());
        out.extend_from_slice(&self.qdcount.to_be_bytes());
        out.extend_from_slice(&self.ancount.to_be_bytes());
        out.extend_from_slice(&self.nscount.to_be_bytes());
        out.extend_from_slice(&self.arcount.to_be_bytes());
    }

    /// QDCOUNT: questions the sender promises. In practice one.
    pub const fn qdcount(&self) -> u16 {
        self.qdcount
    }

    /// ANCOUNT: answer records the sender promises.
    pub const fn ancount(&self) -> u16 {
        self.ancount
    }

    /// NSCOUNT: records in the authority section.
    ///
    /// The name says NS, but the section is not limited to NS records: a
    /// negative answer carries the zone's SOA record here. The field keeps the
    /// RFC name; this comment carries the warning.
    pub const fn nscount(&self) -> u16 {
        self.nscount
    }

    /// ARCOUNT: records in the additional section, including the EDNS OPT
    /// pseudo-record.
    pub const fn arcount(&self) -> u16 {
        self.arcount
    }

    /// Overwrite the counts from the sections a message actually holds. Called
    /// by `Message` on serialization; crate-private so no outside caller can
    /// desynchronize the header from its content.
    #[allow(dead_code)]
    pub(crate) fn set_counts(&mut self, qd: u16, an: u16, ns: u16, ar: u16) {
        self.qdcount = qd;
        self.ancount = an;
        self.nscount = ns;
        self.arcount = ar;
    }

    /// A header carrying only an identifier and flags, with every count zero.
    /// `Message` builds one of these and fills the counts from its sections.
    pub(crate) fn from_parts(id: u16, flags: Flags) -> Self {
        Self {
            id,
            flags,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// A header for a new query. The caller must append exactly one question;
    /// `Message` enforces that when it serializes.
    pub fn query(id: u16, opcode: Opcode) -> Self {
        Self {
            id,
            flags: Flags::query(opcode),
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// A response header for `query`: same identifier and sanitized flags.
    ///
    /// **All section counts start at zero, including the question count.**
    ///
    /// The query's count is a claim about bytes this parser can have failed to
    /// read. A copied count promises questions the response does not carry. That
    /// is what happens on a malformed query answered with FORMERR.
    ///
    /// `Message` raises the count when it echoes a parsed question.
    pub fn response_to(query: &Self) -> Self {
        Self {
            id: query.id,
            flags: Flags::response_to(query.flags),
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// True when this header describes a response.
    pub const fn is_response(&self) -> bool {
        matches!(self.flags.kind(), MessageKind::Response)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A real `dig google.com` query, captured byte for byte. `dig` sets both
    /// RD and AD by default, which is why the flags word is 0x0120.
    const QUERY: [u8; Header::LEN] = [
        0x12, 0x34, // id
        0x01, 0x20, // flags: RD and AD set, Z clear
        0x00, 0x01, // one question
        0x00, 0x00, // no answers
        0x00, 0x00, // no authority records
        0x00, 0x01, // one additional record (the OPT record)
    ];

    #[test]
    fn parses_a_real_query() {
        let header = Header::parse(&QUERY).unwrap();
        assert_eq!(header.id, 0x1234);
        assert_eq!(header.flags.kind(), MessageKind::Query);
        assert_eq!(header.flags.opcode(), Opcode::QUERY);
        assert!(header.flags.recursion_desired());
        assert!(header.flags.authentic_data(), "dig sets AD by default");
        assert!(!header.flags.authoritative());
        assert!(!header.flags.truncated());
        assert!(!header.flags.recursion_available());
        assert!(!header.flags.checking_disabled());
        assert_eq!(header.qdcount(), 1);
        assert_eq!(header.ancount(), 0);
        assert_eq!(header.nscount(), 0);
        assert_eq!(header.arcount(), 1);
    }

    #[test]
    fn write_reproduces_the_input_bytes() {
        let mut out = Vec::new();
        Header::parse(&QUERY).unwrap().write(&mut out);
        assert_eq!(out, QUERY);
    }

    #[test]
    fn trailing_bytes_after_a_header_are_left_alone() {
        let mut buf = QUERY.to_vec();
        buf.extend_from_slice(b"question section goes here");
        assert_eq!(Header::parse(&buf).unwrap(), Header::parse(&QUERY).unwrap());
    }

    #[test]
    fn every_short_buffer_is_rejected() {
        for len in 0..Header::LEN {
            let error = Header::parse(&QUERY[..len]).unwrap_err();
            assert_eq!(
                error,
                ProtoError::UnexpectedEnd {
                    offset: 0,
                    needed: Header::LEN,
                    available: len,
                }
            );
        }
    }

    #[test]
    fn round_trips_arbitrary_headers() {
        // Field order matters as much as field values: distinct numbers in
        // every count catch a transposed pair.
        let header = Header {
            id: 0xABCD,
            flags: Flags::from_wire(0x8180),
            qdcount: 1,
            ancount: 2,
            nscount: 3,
            arcount: 4,
        };

        let mut out = Vec::new();
        header.write(&mut out);
        assert_eq!(out.len(), Header::LEN);
        assert_eq!(Header::parse(&out).unwrap(), header);
    }

    #[test]
    fn reserved_bit_is_dropped_on_parse() {
        let mut buf = QUERY;
        buf[3] |= 0x40; // set Z
        let header = Header::parse(&buf).unwrap();

        let mut out = Vec::new();
        header.write(&mut out);
        assert_eq!(out[3] & 0x40, 0, "Z must not be echoed back");
    }

    #[test]
    fn response_echoes_the_identifier_but_no_counts() {
        let query = Header::parse(&QUERY).unwrap();
        let response = Header::response_to(&query);

        assert_eq!(response.id, query.id);
        assert!(response.is_response());

        // Every count starts at zero, including questions: the query's counts
        // describe bytes we cannot have parsed. `Message` raises them as it
        // adds sections.
        assert_eq!(response.qdcount(), 0);
        assert_eq!(response.ancount(), 0);
        assert_eq!(response.nscount(), 0);
        assert_eq!(response.arcount(), 0);
    }

    /// A hostile query claims counts far beyond what its body can hold. The
    /// response must not repeat the claim.
    #[test]
    fn response_to_a_lying_query_promises_nothing() {
        let mut buf = QUERY;
        buf[4] = 0xFF; // qdcount high byte
        buf[5] = 0xFF; // qdcount low byte
        buf[6] = 0xFF; // ancount high byte
        buf[7] = 0xFF;

        let query = Header::parse(&buf).unwrap();
        assert_eq!(query.qdcount(), 0xFFFF, "the claim is parsed as-is");

        let response = Header::response_to(&query);
        assert_eq!(response.qdcount(), 0);
        assert_eq!(response.ancount(), 0);

        let mut out = Vec::new();
        response.write(&mut out);
        assert_eq!(&out[4..12], &[0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn set_counts_replaces_every_count() {
        let mut header = Header::query(1, Opcode::QUERY);
        header.set_counts(1, 2, 3, 4);
        assert_eq!(
            (
                header.qdcount(),
                header.ancount(),
                header.nscount(),
                header.arcount()
            ),
            (1, 2, 3, 4)
        );
    }
}
