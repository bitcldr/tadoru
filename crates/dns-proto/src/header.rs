//! The twelve-byte DNS message header (RFC 1035 section 4.1.1).

use crate::{Flags, MessageKind, Opcode, ProtoError};

/// The fixed-size header every DNS message starts with.
///
/// The section counts are promises the sender makes, not facts: a hostile
/// message can claim sixty-five thousand answers in a twenty-byte body. Code
/// that walks sections must trust the remaining bytes, never these numbers.
/// `Message` is responsible for keeping them consistent with the sections it
/// actually holds when serializing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Chosen by the client, echoed by the server. Part of the anti-spoofing
    /// story in phase 05.
    pub id: u16,
    pub flags: Flags,
    /// Questions. In practice always one.
    pub qd_count: u16,
    /// Records in the answer section.
    pub an_count: u16,
    /// Records in the authority section.
    pub ns_count: u16,
    /// Records in the additional section, including the OPT pseudo-record.
    pub ar_count: u16,
}

impl Header {
    /// Wire length of a header, always.
    pub const LEN: usize = 12;

    /// Read a header from the start of `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, ProtoError> {
        let bytes: &[u8; Self::LEN] =
            buf.get(..Self::LEN)
                .and_then(|slice| slice.try_into().ok())
                .ok_or(ProtoError::UnexpectedEnd {
                    offset: 0,
                    needed: Self::LEN,
                    available: buf.len(),
                })?;

        Ok(Self {
            id: u16::from_be_bytes([bytes[0], bytes[1]]),
            flags: Flags::from_wire(u16::from_be_bytes([bytes[2], bytes[3]])),
            qd_count: u16::from_be_bytes([bytes[4], bytes[5]]),
            an_count: u16::from_be_bytes([bytes[6], bytes[7]]),
            ns_count: u16::from_be_bytes([bytes[8], bytes[9]]),
            ar_count: u16::from_be_bytes([bytes[10], bytes[11]]),
        })
    }

    /// Append this header to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_wire().to_be_bytes());
        out.extend_from_slice(&self.qd_count.to_be_bytes());
        out.extend_from_slice(&self.an_count.to_be_bytes());
        out.extend_from_slice(&self.ns_count.to_be_bytes());
        out.extend_from_slice(&self.ar_count.to_be_bytes());
    }

    /// A query header with one question.
    pub fn query(id: u16, opcode: Opcode) -> Self {
        Self {
            id,
            flags: Flags::query(opcode),
            qd_count: 1,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        }
    }

    /// A response header for `query`: same identifier, sanitized flags, and
    /// the question echoed back. Section counts start at zero because the
    /// server has not added records yet.
    pub fn response_to(query: &Self) -> Self {
        Self {
            id: query.id,
            flags: Flags::response_to(query.flags),
            qd_count: query.qd_count,
            an_count: 0,
            ns_count: 0,
            ar_count: 0,
        }
    }

    /// True when this header describes a response.
    pub const fn is_response(&self) -> bool {
        matches!(self.flags.kind(), MessageKind::Response)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A real `dig google.com` query, captured byte for byte.
    const QUERY: [u8; Header::LEN] = [
        0x12, 0x34, // id
        0x01, 0x20, // flags: RD set, Z clear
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
        assert_eq!(header.qd_count, 1);
        assert_eq!(header.an_count, 0);
        assert_eq!(header.ns_count, 0);
        assert_eq!(header.ar_count, 1);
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
            qd_count: 1,
            an_count: 2,
            ns_count: 3,
            ar_count: 4,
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
    fn response_echoes_the_identifier_and_question_count() {
        let query = Header::parse(&QUERY).unwrap();
        let response = Header::response_to(&query);

        assert_eq!(response.id, query.id);
        assert_eq!(response.qd_count, query.qd_count);
        assert!(response.is_response());
        assert_eq!(response.an_count, 0);
        // The query's additional record does not carry over: the server
        // decides its own additional section.
        assert_eq!(response.ar_count, 0);
    }
}
