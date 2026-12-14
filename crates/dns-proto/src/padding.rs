//! How the writer pads a message: EDNS Padding (RFC 7830) with the block-length policy of RFC 8467
//! section 4.1.
//!
//! A message on an encrypted transport still shows its length, and the length of an answer says a
//! lot about the name it answers. Padding to a block hides it. The writer adds the option, because
//! only the writer knows the final length of the message.

use std::num::NonZeroU16;

use crate::message::{MAX_MESSAGE_LEN, Message};

/// How the writer pads a message (RFC 8467 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Padding {
    block: NonZeroU16,
    ceiling: u16,
    room: u16,
}

/// Where the padding of an answer stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceiling {
    /// The payload size that the query advertised, raised to 512 (DoT).
    Advertised,
    /// The message limit of 65535 octets (DoH and DoQ). RFC 8484 section 6 and RFC 9250 section
    /// 4.6 tell the server to ignore the advertised size there.
    MessageLimit,
}

impl Padding {
    /// The block of a query (RFC 8467 section 4.1).
    pub const QUERY_BLOCK: u16 = 128;
    /// The block of a response (RFC 8467 section 4.1).
    pub const RESPONSE_BLOCK: u16 = 468;

    /// Pad to a multiple of `block`, and never past `ceiling` octets.
    pub fn new(block: NonZeroU16, ceiling: u16) -> Self {
        Self {
            block,
            ceiling,
            room: 0,
        }
    }

    /// The same, for a message that gets `room` more octets after the writer is done, such as the
    /// TSIG record that a signer appends (RFC 8945 section 5.3). The writer pads so that the
    /// message with those octets ends on the block, and stays under the ceiling with them.
    #[must_use]
    pub fn with_room(self, room: u16) -> Self {
        Self { room, ..self }
    }

    /// Blocks of 128, and no ceiling but the message limit.
    pub fn query() -> Self {
        Self::new(Self::block_of(Self::QUERY_BLOCK), u16::MAX)
    }

    /// Blocks of 468, up to the ceiling that `ceiling` names, for the answer to `query`. `None`
    /// where the query carried no OPT record, because only a query with one gets an answer with
    /// one (RFC 7830 section 4).
    pub fn response_to(query: &Message<'_>, ceiling: Ceiling) -> Option<Self> {
        let edns = query.edns.as_ref()?;
        let ceiling = match ceiling {
            Ceiling::Advertised => edns.effective_payload_size(u16::MAX),
            Ceiling::MessageLimit => u16::try_from(MAX_MESSAGE_LEN).unwrap_or(u16::MAX),
        };
        Some(Self::new(Self::block_of(Self::RESPONSE_BLOCK), ceiling))
    }

    /// The block length.
    pub fn block(&self) -> u16 {
        self.block.get()
    }

    /// The longest padded message.
    pub fn ceiling(&self) -> u16 {
        self.ceiling
    }

    /// The octets that come after the padded message, which the block and the ceiling count.
    pub fn room(&self) -> u16 {
        self.room
    }

    /// A constant that is not zero, as a `NonZeroU16`.
    pub(crate) const fn block_of(block: u16) -> NonZeroU16 {
        match NonZeroU16::new(block) {
            Some(block) => block,
            None => NonZeroU16::MIN,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Edns, Header};

    fn query_advertising(size: Option<u16>) -> Message<'static> {
        let mut bytes = vec![0u8; Header::LEN];
        bytes[2] = 0x01;
        let mut query = Message::parse(&bytes).unwrap().into_owned();
        query.edns = size.map(Edns::new);
        query
    }

    /// The advertised ceiling is the payload size of the query, raised to 512, and the message
    /// limit is 65535. A query with no OPT record gets no padding.
    #[test]
    fn the_ceiling_follows_the_query_and_the_transport() {
        let ceiling = |size: u16| {
            Padding::response_to(&query_advertising(Some(size)), Ceiling::Advertised)
                .unwrap()
                .ceiling()
        };
        assert_eq!(ceiling(400), 512);
        assert_eq!(ceiling(1232), 1232);
        assert_eq!(ceiling(4096), 4096);
        let unlimited =
            Padding::response_to(&query_advertising(Some(1232)), Ceiling::MessageLimit).unwrap();
        assert_eq!(unlimited.ceiling(), 65535);
        assert_eq!(unlimited.block(), Padding::RESPONSE_BLOCK);
        assert_eq!(
            Padding::response_to(&query_advertising(None), Ceiling::MessageLimit),
            None
        );
        assert_eq!(Padding::query().block(), Padding::QUERY_BLOCK);
        assert_eq!(Padding::query().ceiling(), 65535);
    }

    use crate::{
        Class, ExtendedError, InfoCode, Kept, Name, Opcode, PADDING, Padded, Question, RData,
        Record, RecordType, Ttl, UnknownRdata,
    };

    fn name() -> Name<'static> {
        Name::parse(b"\x07example\x03com\x00", 0)
            .unwrap()
            .0
            .into_owned()
    }

    fn query(edns: bool) -> Message<'static> {
        let question = Question {
            name: name(),
            qtype: RecordType::A,
            qclass: Class::IN,
        };
        let mut query = Message::query(1, Opcode::QUERY, question);
        query.edns = edns.then(|| Edns::new(1232));
        query
    }

    /// One record of opaque data, `data` octets long.
    fn record(data: usize) -> Record<'static> {
        let bytes = vec![0x5a_u8; data];
        let rdata = UnknownRdata::new(RecordType::new(65280), &bytes)
            .unwrap()
            .into_owned();
        Record::new(
            name(),
            Class::IN,
            Ttl::new(300).unwrap(),
            RData::Unknown(rdata),
        )
    }

    fn written(message: &Message<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        out
    }

    /// An answer to `query(edns)` of exactly `len` octets, with one record.
    fn answer_of(len: usize, edns: bool) -> Message<'static> {
        let mut answer = Message::response_to(&query(edns), 1232);
        answer.answers.push(record(0));
        let base = written(&answer).len();
        answer.answers[0] = record(len - base);
        assert_eq!(written(&answer).len(), len);
        answer
    }

    /// The length of the padding option of `bytes`, where it has one.
    fn padding_of(bytes: &[u8]) -> Option<usize> {
        let message = Message::parse(bytes).unwrap();
        let edns = message.edns.as_ref()?;
        let options: Vec<_> = edns
            .options()
            .filter(|(code, _)| *code == PADDING)
            .collect();
        assert!(options.len() <= 1, "two padding options");
        options.first().map(|(_, value)| value.len())
    }

    fn padded(message: &Message<'_>, limit: usize, ceiling: u16) -> (Vec<u8>, crate::Written) {
        let mut out = Vec::new();
        let padding = Padding::new(Padding::block_of(Padding::RESPONSE_BLOCK), ceiling);
        let written = message
            .write_within_padded(&mut out, limit, padding)
            .unwrap();
        (out, written)
    }

    /// A short answer goes out at 468. One of 466 octets goes out at 936, because the option
    /// needs 4. One between the last block and the ceiling goes out at the ceiling. One within 3
    /// octets of the ceiling goes out unpadded.
    #[test]
    fn an_answer_pads_to_its_block_and_its_ceiling() {
        for (len, ceiling, expected, exit) in [
            (100, 1232, 468, Padded::Yes),
            (466, 1232, 936, Padded::Yes),
            (1000, 1232, 1232, Padded::Yes),
            (1229, 1232, 1229, Padded::NoRoom),
        ] {
            let answer = answer_of(len, true);
            let (bytes, written) = padded(&answer, 65535, ceiling);
            assert_eq!(bytes.len(), expected, "an answer of {len}");
            assert_eq!(written.padded, exit, "an answer of {len}");
            let padding = padding_of(&bytes);
            match exit {
                Padded::Yes => assert_eq!(padding, Some(expected - len - 4)),
                _ => {
                    assert_eq!(padding, None);
                    let mut plain = Vec::new();
                    answer.write_within(&mut plain, 65535).unwrap();
                    assert_eq!(bytes, plain, "an unpadded exit is the plain write");
                }
            }
            assert_eq!(Message::parse(&bytes).unwrap().answers.len(), 1);
        }
    }

    /// With room kept for octets that come after it, a padded message plus the room ends on the
    /// block, for each room from 0 to 468, and stays under the ceiling with them. Where the ceiling
    /// less the room leaves no space for the option, the message goes out unpadded, as it was. A message with
    /// no OPT record ignores the room. Near the limit of a stream, the limit of the write, which the
    /// caller keeps the room out of, does not take the room a second time. Break: the room is left
    /// out of the ceiling, or taken off the limit of the write too.
    #[test]
    fn a_padded_message_with_its_room_ends_on_the_block() {
        let block = usize::from(Padding::RESPONSE_BLOCK);
        for room in 0..=468_u16 {
            for (len, ceiling) in [(100, 1232), (300, 1232), (900, 1232), (100, 65535)] {
                let answer = answer_of(len, true);
                let padding = Padding::new(Padding::block_of(Padding::RESPONSE_BLOCK), ceiling)
                    .with_room(room);
                let mut out = Vec::new();
                let written = answer
                    .write_within_padded(&mut out, 65535, padding)
                    .unwrap();
                let total = out.len() + usize::from(room);
                match written.padded {
                    Padded::Yes => {
                        assert!(total <= usize::from(ceiling), "{len} {room} {ceiling}");
                        assert!(
                            total.is_multiple_of(block) || total == usize::from(ceiling),
                            "{len} {room} {ceiling}: {total}"
                        );
                    }
                    Padded::NoRoom => {
                        assert!(len + 4 + usize::from(room) > usize::from(ceiling));
                        assert_eq!(out.len(), len, "{len} {room}: unpadded");
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
        // Near the limit of a stream: the caller keeps the 241 octets of the longest record out of
        // its limit, and the record of this answer takes 226. The message pads to 65,294, and with
        // the record it ends on the block of 65,520: the limit and the ceiling of the padding count
        // the room once each, not twice.
        let near = Padding::new(Padding::block_of(Padding::RESPONSE_BLOCK), 65535).with_room(226);
        let mut out = Vec::new();
        let written = answer_of(65_100, true)
            .write_within_padded(&mut out, 65_535 - 241, near)
            .unwrap();
        assert_eq!(written.padded, Padded::Yes);
        assert_eq!(out.len() + 226, 65_520);
        let tight = Padding::new(Padding::block_of(Padding::RESPONSE_BLOCK), 1232).with_room(200);
        let mut out = Vec::new();
        let written = answer_of(1100, true)
            .write_within_padded(&mut out, 65535, tight)
            .unwrap();
        assert_eq!(written.padded, Padded::NoRoom);
        assert_eq!(out.len(), 1100);
        let mut out = Vec::new();
        let written = answer_of(100, false)
            .write_within_padded(&mut out, 65535, tight)
            .unwrap();
        assert_eq!(written.padded, Padded::NoOptRecord);
    }

    /// A message with no OPT record goes out as `write_within` writes it.
    #[test]
    fn a_message_with_no_opt_record_is_not_padded() {
        let answer = answer_of(100, false);
        let (bytes, written) = padded(&answer, 65535, 1232);
        assert_eq!(written.padded, Padded::NoOptRecord);
        let mut plain = Vec::new();
        answer.write_within(&mut plain, 65535).unwrap();
        assert_eq!(bytes, plain);
    }

    /// A padding option the message carries goes, so the padded answer has one option alone.
    #[test]
    fn an_old_padding_option_is_replaced() {
        let mut answer = answer_of(100, true);
        answer.edns = answer.edns.take().map(|edns| edns.with_padding(30));
        let (bytes, written) = padded(&answer, 65535, 1232);
        assert_eq!(written.padded, Padded::Yes);
        assert_eq!(bytes.len(), 468);
    }

    /// A truncated answer is padded and keeps its records and TC: one that arrived with TC, and
    /// one whose Extended DNS Errors step 3 dropped, which sets TC.
    #[test]
    fn a_truncated_answer_is_padded_and_keeps_its_records() {
        let mut arrived = answer_of(300, true);
        arrived.flags = arrived.flags.with_truncated(true);
        let (bytes, written) = padded(&arrived, 65535, 1232);
        assert_eq!(written.padded, Padded::Yes);
        assert_eq!(written.extended_errors, Kept::Whole);
        assert!(!written.truncated, "this write dropped nothing");
        let parsed = Message::parse(&bytes).unwrap();
        assert!(parsed.flags.truncated());
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(bytes.len(), 468);

        // Three errors of 6 octets each, with no text, and room for the answer and 10 more.
        let mut erring = answer_of(300, true);
        let errors = [6, 7, 8].map(|code| ExtendedError::new(InfoCode::new(code)));
        erring.edns = erring
            .edns
            .take()
            .map(|edns| edns.with_extended_errors(&errors));
        let (bytes, written) = padded(&erring, 310, 1232);
        assert_eq!(written.padded, Padded::Yes);
        assert_eq!(written.extended_errors, Kept::Nothing);
        assert!(written.truncated);
        let parsed = Message::parse(&bytes).unwrap();
        assert!(parsed.flags.truncated());
        assert_eq!(parsed.answers.len(), 1);
        assert_eq!(parsed.edns.as_ref().unwrap().extended_errors().count(), 0);
        assert_eq!(bytes.len(), 310, "padded to the limit");
    }

    /// An answer whose Extended DNS Error text step 2 cut keeps the cut and the code when padded.
    /// The writer keeps TC clear there.
    #[test]
    fn a_cut_error_text_stays_cut_when_padded() {
        let mut answer = answer_of(300, true);
        let error = ExtendedError::new(InfoCode::new(6))
            .with_text("the signature of the zone did not verify")
            .with_kept(0);
        answer.edns = answer
            .edns
            .take()
            .map(|edns| edns.with_extended_errors(&[error]));
        // Room for the answer and its code, and not for the text.
        let (bytes, written) = padded(&answer, 320, 1232);
        assert_eq!(written.padded, Padded::Yes);
        assert_eq!(written.extended_errors, Kept::Codes);
        assert!(!written.truncated);
        let parsed = Message::parse(&bytes).unwrap();
        assert!(!parsed.flags.truncated());
        let errors: Vec<_> = parsed
            .edns
            .as_ref()
            .unwrap()
            .extended_errors()
            .map(Result::unwrap)
            .collect();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code(), InfoCode::new(6));
        assert_eq!(errors[0].text(), "");
        assert_eq!(bytes.len(), 320);
    }
}
