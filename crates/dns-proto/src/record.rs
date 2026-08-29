//! Resource records (RFC 1035 section 4.1.3).

use crate::{Class, Name, ProtoError, RData, RecordType, Ttl};

/// One resource record: a name, how long it may be cached, and a payload.
///
/// There is deliberately no `record_type` field. The type is a property of the
/// payload, and storing it separately would let the two disagree - a header
/// claiming A over a payload holding a name. [`Record::record_type`] derives it
/// from the payload instead (ADR-011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    pub name: Name<'a>,
    pub class: Class,
    /// The 32-bit field that sits where a TTL sits, already canonical.
    ///
    /// Private because it is not always a TTL. For the EDNS OPT pseudo-record it
    /// carries the extended response code, the EDNS version, and the DO flag
    /// ([RFC 6891 section 6.1.3](https://datatracker.ietf.org/doc/html/rfc6891#section-6.1.3)).
    /// Applying the RFC 2181 rule to that word would zero the whole thing
    /// whenever the extended response code reached 128, silently destroying the
    /// version and flags with it. Read it through [`Record::ttl`], which refuses
    /// to answer for OPT.
    ttl_field: u32,
    pub rdata: RData<'a>,
}

impl<'a> Record<'a> {
    /// Bytes between the name and the payload: TYPE, CLASS, TTL, RDLENGTH.
    const FIXED_LEN: usize = 10;

    /// Where RDLENGTH sits inside that block, used when backfilling it.
    const RDLENGTH_OFFSET: usize = 8;

    /// Read a record starting at `start` in `message`.
    ///
    /// Returns the record and the offset just past it.
    pub fn parse(message: &'a [u8], start: usize) -> Result<(Self, usize), ProtoError> {
        let (name, after_name) = Name::parse(message, start)?;

        let fields = message
            .get(after_name..after_name + Self::FIXED_LEN)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: Self::FIXED_LEN,
                available: message.len().saturating_sub(after_name),
            })?;

        let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));
        let class = Class::new(u16::from_be_bytes([fields[2], fields[3]]));
        // Canonicalized here, once, so the stored value is always what we would
        // write. Leaving it raw and normalizing on write instead made two
        // records that mean the same thing compare unequal while producing
        // identical bytes - a fuzz finding. OPT keeps its raw word because that
        // field is EDNS metadata, not a lifetime.
        let raw_ttl = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let ttl_field = if rtype.is_pseudo() {
            raw_ttl
        } else {
            Ttl::from_wire(raw_ttl).seconds()
        };
        let rdlength = u16::from_be_bytes([fields[8], fields[9]]) as usize;

        let rdata_start = after_name + Self::FIXED_LEN;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > message.len() {
            return Err(ProtoError::UnexpectedEnd {
                offset: rdata_start,
                needed: rdlength,
                available: message.len().saturating_sub(rdata_start),
            });
        }

        let rdata = RData::parse(message, rtype, rdata_start..rdata_end)?;

        Ok((
            Self {
                name,
                class,
                ttl_field,
                rdata,
            },
            rdata_end,
        ))
    }

    /// Build an ordinary record. OPT is not constructible this way, because its
    /// field is EDNS metadata rather than a lifetime; the EDNS layer builds
    /// those.
    pub fn new(name: Name<'a>, class: Class, ttl: Ttl, rdata: RData<'a>) -> Self {
        Self {
            name,
            class,
            ttl_field: ttl.seconds(),
            rdata,
        }
    }

    /// The record's type, taken from its payload.
    pub fn record_type(&self) -> RecordType {
        self.rdata.record_type()
    }

    /// How long this record may be cached, with the RFC 2181 section 8 rule
    /// applied.
    ///
    /// `None` for the OPT pseudo-record, whose field is not a lifetime at all.
    /// Returning an option rather than a wrong number means a cache cannot store
    /// EDNS metadata as a duration by accident.
    pub fn ttl(&self) -> Option<Ttl> {
        if self.record_type().is_pseudo() {
            return None;
        }
        // Already canonical: `parse` and `new` are the only ways in, and both
        // apply the rule.
        Some(Ttl::from_wire(self.ttl_field))
    }

    /// The raw 32-bit field, for the EDNS layer to decode when this is an OPT
    /// record.
    // Used by the EDNS layer once it lands (04-edns.md).
    #[allow(dead_code)]
    pub(crate) fn ttl_field(&self) -> u32 {
        self.ttl_field
    }

    /// Append the record, with every name written out in full.
    ///
    /// RDLENGTH is reserved and then backfilled from what the payload actually
    /// produced. It is never carried over from a parsed value, because a name
    /// that arrived compressed expands when written and the old length would be
    /// too small.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.name.write(out);
        out.extend_from_slice(&self.record_type().value().to_be_bytes());
        out.extend_from_slice(&self.class.value().to_be_bytes());
        out.extend_from_slice(&self.ttl_field.to_be_bytes());

        let rdlength_at = out.len();
        out.extend_from_slice(&[0, 0]);

        let rdata_at = out.len();
        self.rdata.write(out);
        let rdlength = out.len() - rdata_at;

        let Ok(rdlength) = u16::try_from(rdlength) else {
            // Undo the partial record so the caller is not left with a mangled
            // buffer it might still send.
            out.truncate(rdlength_at - Self::RDLENGTH_OFFSET - self.name.wire_len());
            return Err(ProtoError::RdataTooLong { len: rdlength });
        };

        out[rdlength_at..rdlength_at + 2].copy_from_slice(&rdlength.to_be_bytes());
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::TxtData;
    use std::net::Ipv4Addr;

    /// An answer record as it appears in a real response: the name compressed to
    /// the question at offset 12, then A / IN / 300 / 4 bytes of address.
    fn response_with_answer() -> (Vec<u8>, usize) {
        let mut message = vec![0u8; 12];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01"); // question
        let answer_at = message.len();
        message.extend_from_slice(b"\xC0\x0C"); // name: pointer to 12
        message.extend_from_slice(&RecordType::A.value().to_be_bytes());
        message.extend_from_slice(&Class::IN.value().to_be_bytes());
        message.extend_from_slice(&300u32.to_be_bytes());
        message.extend_from_slice(&4u16.to_be_bytes());
        message.extend_from_slice(&[93, 184, 216, 34]);
        (message, answer_at)
    }

    #[test]
    fn parses_a_real_answer_record() {
        let (message, answer_at) = response_with_answer();
        let (record, end) = Record::parse(&message, answer_at).unwrap();

        assert_eq!(record.name.to_string(), "example.com.");
        assert_eq!(record.record_type(), RecordType::A);
        assert_eq!(record.class, Class::IN);
        assert_eq!(record.ttl(), Ttl::new(300));
        assert_eq!(record.rdata, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(end, message.len());
    }

    /// The type is not stored, so what gets written must come from the payload.
    /// Comparing `record_type()` with `rdata.record_type()` would only restate
    /// the implementation; this checks the bytes on the wire instead.
    #[test]
    fn the_written_type_comes_from_the_payload() {
        let record = Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(300).expect("inside the limit"),
            RData::Mx {
                preference: 10,
                exchange: Name::root(),
            },
        );

        let mut out = Vec::new();
        record.write(&mut out).unwrap();

        // name is one byte (root), then TYPE.
        assert_eq!(
            &out[1..3],
            &[0x00, 0x0F],
            "MX is 15, written from the payload"
        );
        assert_eq!(record.record_type(), RecordType::MX);
    }

    /// The case RDLENGTH backfilling exists for: the parsed record declares 4
    /// bytes of payload and a 2-byte compressed name, but writing expands the
    /// name, so the written record is longer than the one read.
    #[test]
    fn writing_expands_a_compressed_name_and_fixes_rdlength() {
        let mut message = vec![0u8; 12];
        message.extend_from_slice(b"\x07example\x03com\x00\x00\x0F\x00\x01"); // question, MX
        let answer_at = message.len();
        message.extend_from_slice(b"\xC0\x0C"); // name -> 12
        message.extend_from_slice(&RecordType::MX.value().to_be_bytes());
        message.extend_from_slice(&Class::IN.value().to_be_bytes());
        message.extend_from_slice(&300u32.to_be_bytes());
        message.extend_from_slice(&9u16.to_be_bytes()); // RDLENGTH as sent
        message.extend_from_slice(b"\x00\x0A\x04mail\xC0\x0C"); // preference + compressed

        let (record, _) = Record::parse(&message, answer_at).unwrap();

        let mut out = Vec::new();
        record.write(&mut out).unwrap();

        // Name expands from 2 bytes to 13, payload from 9 to 20.
        let written_rdlength = u16::from_be_bytes([out[13 + 8], out[13 + 9]]);
        assert_eq!(written_rdlength, 20, "RDLENGTH must describe what we wrote");
        assert_eq!(out.len(), 13 + Record::FIXED_LEN + 20);

        // And the rewritten record parses back to an equal value.
        let (reparsed, end) = Record::parse(&out, 0).unwrap();
        assert_eq!(reparsed, record);
        assert_eq!(end, out.len());
    }

    #[test]
    fn round_trips_an_uncompressed_record() {
        let mut original = Vec::new();
        original.extend_from_slice(b"\x03www\x07example\x03com\x00");
        original.extend_from_slice(&RecordType::A.value().to_be_bytes());
        original.extend_from_slice(&Class::IN.value().to_be_bytes());
        original.extend_from_slice(&3600u32.to_be_bytes());
        original.extend_from_slice(&4u16.to_be_bytes());
        original.extend_from_slice(&[10, 0, 0, 1]);

        let (record, end) = Record::parse(&original, 0).unwrap();
        assert_eq!(end, original.len());

        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        assert_eq!(out, original, "no compression means byte-identical output");
    }

    /// RFC 2181 section 8: a TTL with the top bit set means zero, and we must not
    /// echo the original value back.
    #[test]
    fn a_ttl_with_the_top_bit_set_becomes_zero() {
        let mut message = Vec::new();
        message.extend_from_slice(b"\x03com\x00");
        message.extend_from_slice(&RecordType::A.value().to_be_bytes());
        message.extend_from_slice(&Class::IN.value().to_be_bytes());
        message.extend_from_slice(&0x8000_012Cu32.to_be_bytes());
        message.extend_from_slice(&4u16.to_be_bytes());
        message.extend_from_slice(&[1, 2, 3, 4]);

        let (record, _) = Record::parse(&message, 0).unwrap();
        assert_eq!(record.ttl(), Some(Ttl::ZERO));

        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        assert_eq!(
            &out[5 + 4..5 + 8],
            &[0, 0, 0, 0],
            "the clamped TTL is written"
        );
    }

    #[test]
    fn rejects_an_rdlength_past_the_end_of_the_message() {
        let mut message = Vec::new();
        message.extend_from_slice(b"\x03com\x00");
        message.extend_from_slice(&RecordType::A.value().to_be_bytes());
        message.extend_from_slice(&Class::IN.value().to_be_bytes());
        message.extend_from_slice(&300u32.to_be_bytes());
        message.extend_from_slice(&999u16.to_be_bytes()); // claims 999 bytes
        message.extend_from_slice(&[1, 2, 3, 4]); // supplies 4

        assert_eq!(
            Record::parse(&message, 0).unwrap_err(),
            ProtoError::UnexpectedEnd {
                offset: 15,
                needed: 999,
                available: 4,
            }
        );
    }

    #[test]
    fn rejects_a_record_missing_its_fixed_fields() {
        let (message, answer_at) = response_with_answer();
        for len in (answer_at + 2)..(answer_at + 2 + Record::FIXED_LEN) {
            assert!(
                Record::parse(&message[..len], answer_at).is_err(),
                "length {len} must be rejected"
            );
        }
    }

    /// A question-only type as a record type is refused by the payload parser,
    /// and the record parser must not paper over it.
    #[test]
    fn rejects_a_question_only_type() {
        let mut message = Vec::new();
        message.extend_from_slice(b"\x03com\x00");
        message.extend_from_slice(&RecordType::ANY.value().to_be_bytes());
        message.extend_from_slice(&Class::IN.value().to_be_bytes());
        message.extend_from_slice(&300u32.to_be_bytes());
        message.extend_from_slice(&0u16.to_be_bytes());

        assert_eq!(
            Record::parse(&message, 0).unwrap_err(),
            ProtoError::QuestionOnlyRecordType {
                offset: 15,
                rtype: RecordType::ANY,
            }
        );
    }

    #[test]
    fn an_unknown_type_survives_a_round_trip() {
        let mut original = Vec::new();
        original.extend_from_slice(b"\x03com\x00");
        original.extend_from_slice(&64000u16.to_be_bytes());
        original.extend_from_slice(&Class::IN.value().to_be_bytes());
        original.extend_from_slice(&300u32.to_be_bytes());
        original.extend_from_slice(&4u16.to_be_bytes());
        original.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let (record, _) = Record::parse(&original, 0).unwrap();
        assert_eq!(record.record_type(), RecordType::new(64000));

        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        assert_eq!(out, original);
    }

    /// An OPT pseudo-record reuses the TTL field for the extended response
    /// code, the EDNS version, and the DO flag. Reading it as a TTL and applying
    /// the RFC 2181 rule would zero the whole word once the extended code
    /// reached 128, taking version and flags with it.
    #[test]
    fn opt_metadata_is_not_treated_as_a_ttl() {
        // Extended RCODE 0x80, version 0, DO set: the top bit is set, so the
        // RFC 2181 rule would destroy this if it were applied.
        const METADATA: u32 = 0x8000_8000;

        let mut message = Vec::new();
        message.push(0); // OPT owner name is always root
        message.extend_from_slice(&RecordType::OPT.value().to_be_bytes());
        message.extend_from_slice(&1232u16.to_be_bytes()); // CLASS is the payload size
        message.extend_from_slice(&METADATA.to_be_bytes());
        message.extend_from_slice(&0u16.to_be_bytes());

        let (record, _) = Record::parse(&message, 0).unwrap();

        assert_eq!(record.record_type(), RecordType::OPT);
        assert_eq!(record.ttl(), None, "OPT has no cache lifetime to report");
        assert_eq!(record.ttl_field(), METADATA, "the metadata survives intact");

        let mut out = Vec::new();
        record.write(&mut out).unwrap();
        assert_eq!(out, message, "and is written back byte for byte");
    }

    /// Records are appended, so writing into a buffer that already holds a
    /// header and a question must not disturb what is there or miscompute where
    /// RDLENGTH goes.
    #[test]
    fn writes_into_a_non_empty_buffer() {
        let (message, answer_at) = response_with_answer();
        let (record, _) = Record::parse(&message, answer_at).unwrap();

        let mut out = b"already here".to_vec();
        let prefix_len = out.len();
        record.write(&mut out).unwrap();

        assert_eq!(&out[..prefix_len], b"already here");
        let (reparsed, end) = Record::parse(&out[prefix_len..], 0).unwrap();
        assert_eq!(reparsed, record);
        assert_eq!(end, out.len() - prefix_len);
    }

    /// A payload too large for the 16-bit RDLENGTH field must fail rather than
    /// write a truncated length, and must leave the buffer as it found it.
    #[test]
    fn refuses_a_payload_that_does_not_fit_rdlength() {
        // 258 strings of 255 bytes each: 66048 bytes, just over the 65535 limit.
        let mut encoded = Vec::new();
        for _ in 0..258 {
            encoded.push(255u8);
            encoded.extend(std::iter::repeat_n(b'x', 255));
        }
        assert!(encoded.len() > u16::MAX as usize);

        let record = Record::new(
            Name::root(),
            Class::IN,
            Ttl::new(300).expect("inside the limit"),
            RData::Txt(TxtData::new(&encoded).expect("valid encoding")),
        );

        let mut out = b"untouched".to_vec();
        let error = record.write(&mut out).unwrap_err();

        assert_eq!(error, ProtoError::RdataTooLong { len: encoded.len() });
        assert_eq!(out, b"untouched", "a failed write must roll back");
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\x00\x00\x01\x00\x01\x00\x00\x00\x00\x00\x00",
            b"\xC0\x00\x00\x01\x00\x01\x00\x00\x01\x2C\x00\x04\x01\x02\x03\x04",
            b"\x03com\x00\x00\x01\x00\x01\xFF\xFF\xFF\xFF\xFF\xFF",
            &response_with_answer().0,
        ];

        for message in corpus {
            for start in 0..=message.len() {
                if let Ok((record, _)) = Record::parse(message, start) {
                    let mut out = Vec::new();
                    let _ = record.write(&mut out);
                }
            }
        }
    }
}
