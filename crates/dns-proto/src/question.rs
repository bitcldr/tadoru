//! The question section (RFC 1035 section 4.1.2).

use crate::compress::NameOffsets;
use crate::{Class, Name, ProtoError, RecordType};

/// What a message is asking about: a name, a type, and a class.
///
/// The type and class fields are QTYPE and QCLASS, which are **supersets** of
/// the record TYPE and CLASS. Values such as AXFR and ANY are legal here and
/// nowhere else. Nothing in this type rejects them, because the restriction
/// belongs to records, and `RData::parse` enforces it there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Question<'a> {
    pub name: Name<'a>,
    pub qtype: RecordType,
    pub qclass: Class,
}

impl<'a> Question<'a> {
    /// Bytes after the name: QTYPE and QCLASS.
    const FIXED_LEN: usize = 4;

    /// Read a question starting at `start` in `message`.
    ///
    /// Returns the question and the offset just past it, which is where the next
    /// section begins.
    pub fn parse(message: &'a [u8], start: usize) -> Result<(Self, usize), ProtoError> {
        let (name, after_name) = Name::parse(message, start)?;

        let fields = message
            .get(after_name..after_name + Self::FIXED_LEN)
            .ok_or(ProtoError::UnexpectedEnd {
                offset: after_name,
                needed: Self::FIXED_LEN,
                available: message.len().saturating_sub(after_name),
            })?;

        let question = Self {
            name,
            qtype: RecordType::new(u16::from_be_bytes([fields[0], fields[1]])),
            qclass: Class::new(u16::from_be_bytes([fields[2], fields[3]])),
        };

        Ok((question, after_name + Self::FIXED_LEN))
    }

    /// Take ownership, so the question can outlive the packet it was read from.
    pub fn into_owned(self) -> Question<'static> {
        Question {
            name: self.name.into_owned(),
            qtype: self.qtype,
            qclass: self.qclass,
        }
    }

    /// Append the question, with the name written out in full.
    pub fn write(&self, out: &mut Vec<u8>) {
        self.write_compressed(out, &mut NameOffsets::disabled());
    }

    /// Append the question, compressing the name against `offsets`.
    ///
    /// A question is written first, so its name never finds an earlier copy.
    /// The table still records it, and the records that answer the question
    /// point at it.
    pub(crate) fn write_compressed(&self, out: &mut Vec<u8>, offsets: &mut NameOffsets) {
        self.name.write_compressed(out, offsets);
        out.extend_from_slice(&self.qtype.value().to_be_bytes());
        out.extend_from_slice(&self.qclass.value().to_be_bytes());
    }

    /// Wire length when written uncompressed.
    pub fn wire_len(&self) -> usize {
        self.name.wire_len() + Self::FIXED_LEN
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The question from a real `dig example.com A`, as it sits at offset 12 of a
    /// message. The trailing byte must be left alone.
    const QUESTION: &[u8] = b"\x07example\x03com\x00\x00\x01\x00\x01!";

    #[test]
    fn parses_a_real_question() {
        let (question, end) = Question::parse(QUESTION, 0).unwrap();

        assert_eq!(question.name.to_string(), "example.com.");
        assert_eq!(question.qtype, RecordType::A);
        assert_eq!(question.qclass, Class::IN);
        assert_eq!(end, 17, "past QCLASS, not past the trailing byte");
        assert_eq!(question.wire_len(), 17);
    }

    #[test]
    fn write_reproduces_the_input_bytes() {
        let (question, end) = Question::parse(QUESTION, 0).unwrap();
        let mut out = Vec::new();
        question.write(&mut out);
        assert_eq!(out, &QUESTION[..end]);
    }

    /// The fixture above uses A and IN, which are both 1, so it passes even when
    /// the two fields are written in the wrong order. This test pins each field
    /// to its own offset with distinct values.
    #[test]
    fn type_and_class_occupy_their_own_positions() {
        let mut message = b"\x03com\x00".to_vec();
        message.extend_from_slice(&[0x00, 0x0F]); // MX
        message.extend_from_slice(&[0x00, 0x03]); // CH

        let (question, _) = Question::parse(&message, 0).unwrap();
        assert_eq!(question.qtype, RecordType::MX);
        assert_eq!(question.qclass, Class::CH);

        let mut out = Vec::new();
        question.write(&mut out);
        assert_eq!(&out[5..7], &[0x00, 0x0F], "type comes first");
        assert_eq!(&out[7..9], &[0x00, 0x03], "class comes second");
    }

    /// A question's name can be compressed in theory. The returned offset must
    /// still be the position after the pointer, not after the name it points
    /// at.
    #[test]
    fn follows_a_compressed_name() {
        let mut message = vec![0u8; 12];
        message.extend_from_slice(b"\x07example\x03com\x00"); // 12..25
        let start = message.len();
        message.extend_from_slice(b"\xC0\x0C\x00\x0F\x00\x01"); // pointer, MX, IN

        let (question, end) = Question::parse(&message, start).unwrap();
        assert_eq!(question.name.to_string(), "example.com.");
        assert_eq!(question.qtype, RecordType::MX);
        assert_eq!(end, start + 6);
    }

    /// Question-only types are the whole point of QTYPE. A zone transfer request
    /// is a question of type AXFR, so parsing must accept what records reject.
    #[test]
    fn accepts_question_only_types() {
        for qtype in [
            RecordType::AXFR,
            RecordType::IXFR,
            RecordType::ANY,
            RecordType::new(253),
            RecordType::new(254),
        ] {
            let mut message = b"\x07example\x03com\x00".to_vec();
            message.extend_from_slice(&qtype.value().to_be_bytes());
            message.extend_from_slice(&Class::IN.value().to_be_bytes());

            let (question, _) = Question::parse(&message, 0).unwrap();
            assert_eq!(question.qtype, qtype, "{qtype} must be legal in a question");
        }
    }

    #[test]
    fn preserves_unassigned_types_and_classes() {
        let mut message = b"\x03com\x00".to_vec();
        message.extend_from_slice(&64000u16.to_be_bytes());
        message.extend_from_slice(&9999u16.to_be_bytes());

        let (question, _) = Question::parse(&message, 0).unwrap();
        assert_eq!(question.qtype, RecordType::new(64000));
        assert_eq!(question.qclass, Class::new(9999));
    }

    #[test]
    fn rejects_a_question_missing_its_fields() {
        // The name parses, then the buffer ends before QTYPE and QCLASS.
        for len in 13..17 {
            let error = Question::parse(&QUESTION[..len], 0).unwrap_err();
            assert_eq!(
                error,
                ProtoError::UnexpectedEnd {
                    offset: 13,
                    needed: 4,
                    available: len - 13,
                },
                "length {len}"
            );
        }
    }

    #[test]
    fn rejects_a_question_with_a_broken_name() {
        assert!(Question::parse(b"\x07exam", 0).is_err());
        assert!(Question::parse(b"\xC0\x00\x00\x01\x00\x01", 0).is_err());
    }

    #[test]
    fn round_trips_through_write_and_parse() {
        let (question, _) = Question::parse(QUESTION, 0).unwrap();

        let mut out = Vec::new();
        question.write(&mut out);

        let (reparsed, end) = Question::parse(&out, 0).unwrap();
        assert_eq!(reparsed, question);
        assert_eq!(end, out.len());
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let corpus: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\x00\x00\x01",
            b"\x00\x00\x01\x00\x01",
            b"\xC0\x00\x00\x01\x00\x01",
            b"\x07example\x03com\x00\x00\x01",
            QUESTION,
        ];

        for message in corpus {
            for start in 0..=message.len() {
                let _ = Question::parse(message, start);
            }
        }
    }
}
