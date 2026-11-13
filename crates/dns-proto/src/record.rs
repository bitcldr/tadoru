//! Resource records (RFC 1035 section 4.1.3).

use core::ops::Range;

use crate::compress::NameOffsets;
use crate::{Class, Name, ProtoError, RData, RecordType, Ttl};

/// One resource record: a name, how long it can be cached, and a payload.
///
/// There is deliberately no `record_type` field. The type is a property of the
/// payload. A separate field lets the two disagree, so that a header claims A
/// over a payload that holds a name. [`Record::record_type`] derives the type
/// from the payload instead (ADR-011).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    pub name: Name<'a>,
    pub class: Class,
    /// How long this record can be cached, already canonical.
    ///
    /// Always a lifetime. OPT is the one type whose word in this position means
    /// something else, and a `Record` can never be an OPT record. See
    /// [`Record::parse`].
    pub ttl: Ttl,
    pub rdata: RData<'a>,
}

/// One line of a master file (RFC 1035 section 5.1): the owner, the TTL, the class, the type and
/// the payload, each apart by a space.
impl core::fmt::Display for Record<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} {} {} {} {}",
            self.name,
            self.ttl,
            self.class,
            self.rdata.record_type(),
            self.rdata
        )
    }
}

/// A reader of the payload of a record: the message, the class, the type and the range of the
/// payload in the message.
type ReadPayload<'a> =
    fn(&'a [u8], Class, RecordType, Range<usize>) -> Result<RData<'a>, ProtoError>;

impl<'a> Record<'a> {
    /// Bytes between the name and the payload: TYPE, CLASS, TTL, RDLENGTH.
    const FIXED_LEN: usize = 10;

    /// Read a record starting at `start` in `message`.
    ///
    /// Returns the record and the offset just past it.
    pub fn parse(message: &'a [u8], start: usize) -> Result<(Self, usize), ProtoError> {
        Self::parse_with(message, start, |message, _, rtype, rdata| {
            RData::parse(message, rtype, rdata)
        })
    }

    /// Read a record as [`Record::parse`] does, but for the payload of a class other than IN, which
    /// is kept opaque and not read by its type. See [`crate::Message::parse_keeping_classes`].
    pub fn parse_keeping_classes(
        message: &'a [u8],
        start: usize,
    ) -> Result<(Self, usize), ProtoError> {
        Self::parse_with(message, start, |message, class, rtype, rdata| {
            match class == Class::IN {
                true => RData::parse(message, rtype, rdata),
                false => RData::parse_kept(message, rtype, rdata),
            }
        })
    }

    /// The steps of [`Record::parse`], where `payload` reads the payload of the class and the type
    /// in its range. The two readers of a record differ in `payload` alone, so the order and the
    /// errors of every other step are the same in both (decision 501).
    fn parse_with(
        message: &'a [u8],
        start: usize,
        payload: ReadPayload<'a>,
    ) -> Result<(Self, usize), ProtoError> {
        let (name, after_name) = Name::parse(message, start)?;

        let fields = message
            .get(after_name..after_name + Self::FIXED_LEN)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: Self::FIXED_LEN,
                available: message.len().saturating_sub(after_name),
            })?;

        let rtype = RecordType::new(u16::from_be_bytes([fields[0], fields[1]]));

        // OPT is not a resource record. Its word in the TTL position is EDNS
        // metadata. Read as a lifetime, that word becomes zero as soon as the
        // extended response code reaches 128.
        //
        // This refusal means a `Record` always holds a real TTL. It also gives
        // the answer and authority sections their OPT check at no cost.
        // `Message` routes the one legal OPT to `Edns` before this runs.
        if rtype.is_pseudo() {
            return Err(ProtoError::MisplacedOptRecord { offset: start });
        }

        let class = Class::new(u16::from_be_bytes([fields[2], fields[3]]));
        // Canonicalized here, once, so the stored value is always what we write.
        // A raw value normalized at write time made two records that mean the
        // same thing compare unequal while producing identical bytes. A fuzz run
        // found that.
        let ttl = Ttl::from_wire(u32::from_be_bytes([
            fields[4], fields[5], fields[6], fields[7],
        ]));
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

        let rdata = payload(message, class, rtype, rdata_start..rdata_end)?;

        Ok((
            Self {
                name,
                class,
                ttl,
                rdata,
            },
            rdata_end,
        ))
    }

    /// Build a record.
    pub fn new(name: Name<'a>, class: Class, ttl: Ttl, rdata: RData<'a>) -> Self {
        Self {
            name,
            class,
            ttl,
            rdata,
        }
    }

    /// Take ownership, so the record can outlive the packet it was read from.
    pub fn into_owned(self) -> Record<'static> {
        Record {
            name: self.name.into_owned(),
            class: self.class,
            ttl: self.ttl,
            rdata: self.rdata.into_owned(),
        }
    }

    /// The record's type, taken from its payload.
    pub fn record_type(&self) -> RecordType {
        self.rdata.record_type()
    }

    /// The octets that [`Record::write`] appends: the record with every name in full. Compression
    /// can only make it shorter.
    pub fn wire_len(&self) -> usize {
        self.name.wire_len() + Self::FIXED_LEN + self.rdata.wire_len()
    }

    /// An upper bound on the heap that this record holds: its owner and its payload
    /// ([`RData::heap_bound`]). The record itself sits where its holder keeps it.
    pub fn heap_bound(&self) -> usize {
        self.name
            .heap_bound()
            .saturating_add(self.rdata.heap_bound())
    }

    /// Append the record, with every name written out in full.
    ///
    /// RDLENGTH is reserved and then backfilled from what the payload produced.
    /// It is never carried over from a parsed value. A name that arrived
    /// compressed expands when written, which makes the old length too small.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.write_compressed(out, &mut NameOffsets::disabled())
    }

    /// Append the record, compressing names against `offsets`.
    ///
    /// On failure the record is removed again, from both the buffer and the
    /// table. A pointer to a name inside a record that is no longer there aims
    /// at whatever takes its place.
    pub(crate) fn write_compressed(
        &self,
        out: &mut Vec<u8>,
        offsets: &mut NameOffsets,
    ) -> Result<(), ProtoError> {
        let checkpoint = offsets.checkpoint(out);
        self.name.write_compressed(out, offsets);
        out.extend_from_slice(&self.record_type().value().to_be_bytes());
        out.extend_from_slice(&self.class.value().to_be_bytes());
        out.extend_from_slice(&self.ttl.seconds().to_be_bytes());

        let rdlength_at = out.len();
        out.extend_from_slice(&[0, 0]);

        let rdata_at = out.len();
        self.rdata.write_compressed(out, offsets);
        let rdlength = out.len() - rdata_at;

        let Ok(rdlength) = u16::try_from(rdlength) else {
            // Undo the partial record so the caller is not left with a mangled
            // buffer it can still send.
            offsets.rewind(out, checkpoint);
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

    /// An answer record as it appears in a real response. The name is compressed
    /// to the question at offset 12, then A / IN / 300 / 4 bytes of address.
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
        assert_eq!(record.ttl, Ttl::new(300).unwrap());
        assert_eq!(record.rdata, RData::A(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(end, message.len());
    }

    /// The type is not stored, so the written type must come from the payload.
    /// A comparison of `record_type()` with `rdata.record_type()` only restates
    /// the implementation. This test reads the bytes on the wire instead.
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

    /// The case RDLENGTH backfilling exists for. The parsed record declares 4
    /// bytes of payload and a 2-byte compressed name. Writing expands the name,
    /// so the written record is longer than the one read.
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
        assert_eq!(record.ttl, Ttl::ZERO);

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

    /// OPT is not a resource record, so parsing one as a record is refused. That
    /// refusal lets `Record::ttl` be a plain `Ttl` instead of a raw word with two
    /// meanings. It also rejects an OPT record placed in the answer or authority
    /// section, where none can appear.
    #[test]
    fn refuses_an_opt_pseudo_record() {
        let mut message = Vec::new();
        message.push(0x00); // root owner name
        message.extend_from_slice(&[0x00, 0x29]); // TYPE 41
        message.extend_from_slice(&[0x10, 0x00]); // payload size
        message.extend_from_slice(&[0x80, 0x00, 0x80, 0x00]); // metadata
        message.extend_from_slice(&[0x00, 0x00]); // RDLENGTH

        assert_eq!(
            Record::parse(&message, 0).unwrap_err(),
            ProtoError::MisplacedOptRecord { offset: 0 }
        );
    }

    /// Records are appended. A write into a buffer that already holds a header
    /// and a question must not disturb them. It must also put RDLENGTH in the
    /// right place.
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

    /// A payload too large for the 16-bit RDLENGTH field must fail instead of
    /// writing a truncated length. It must also leave the buffer as it found
    /// it.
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

    /// A failed record must leave neither bytes nor offsets behind. A stale
    /// offset would let the next record point into space the failed one no
    /// longer occupies.
    #[test]
    fn a_failed_record_leaves_no_offset_behind() {
        let mut encoded = Vec::new();
        for _ in 0..258 {
            encoded.push(255u8);
            encoded.extend(std::iter::repeat_n(b'x', 255));
        }

        let wire = b"\x07example\x03com\x00";
        let name = Name::parse(wire, 0).expect("a valid name").0;

        // A different name, so the failed record has an offset of its own to
        // leave behind. The same name would be written as a pointer and record
        // nothing.
        let other = Name::parse(b"\x05other\x07example\x03com\x00", 0)
            .expect("a valid name")
            .0;
        let oversized = Record::new(
            other,
            Class::IN,
            Ttl::new(300).expect("inside the limit"),
            RData::Txt(TxtData::new(&encoded).expect("valid encoding")),
        );
        let ordinary = Record::new(
            name,
            Class::IN,
            Ttl::new(300).expect("inside the limit"),
            RData::A(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        );

        // An earlier record, so the test can tell a rollback that removes too
        // much from one that removes the right amount.
        let mut out = Vec::new();
        let mut offsets = NameOffsets::new(0);
        ordinary
            .write_compressed(&mut out, &mut offsets)
            .expect("an ordinary record fits");
        let kept = offsets.suffix_count();
        assert!(kept > 0, "the first record recorded its name");
        let after_first = out.len();

        assert!(oversized.write_compressed(&mut out, &mut offsets).is_err());
        assert_eq!(out.len(), after_first, "the failed record is gone");
        assert_eq!(
            offsets.suffix_count(),
            kept,
            "the failed record left an offset behind"
        );

        // The first record is still a target, so the third points at it.
        ordinary
            .write_compressed(&mut out, &mut offsets)
            .expect("an ordinary record fits");
        assert_eq!(
            &out[after_first..after_first + 2],
            &NameOffsets::pointer(0),
            "the surviving name is still a target"
        );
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

    /// A record writes one master file line, with the TTL it carries.
    #[test]
    fn a_record_writes_one_master_file_line() {
        let record = Record {
            name: Name::from_text("example.com").unwrap(),
            class: Class::IN,
            ttl: Ttl::new(212).unwrap(),
            rdata: RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
        };
        assert_eq!(record.to_string(), "example.com. 212 IN A 192.0.2.1");
    }
}
