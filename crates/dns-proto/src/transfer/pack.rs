//! [`Pack`]: the messages of one transfer, written from an iterator of records.

use core::iter::Peekable;

use crate::compress::NameOffsets;
use crate::message::MAX_MESSAGE_LEN;
use crate::{Edns, Flags, Header, MessageKind, Name, Opcode, Question, Record, RecordType};

/// The size a message of a transfer aims at. A pointer reaches offset 16,383, so every name of a
/// message within this size stays inside the reach of a pointer (RFC 1035 section 4.1.4). A record
/// alone past the aim can reach past 16,383, where the table of names records no target. 16,000
/// octets hold some hundreds of records, which makes the overhead of a message small (RFC 5936
/// section 2.2).
pub const TRANSFER_MESSAGE: usize = 16_000;

/// A record that no message of a transfer holds, even alone.
///
/// `len` is the octets of a message that holds the record alone with every name in full: the
/// header, the question and the OPT record where it is the first message, and the record. It is
/// past 65,535, the most a message holds (RFC 1035 section 4.2.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a {rtype} record at {owner} takes a message of {len} octets, and no message holds that")]
pub struct Oversized {
    pub owner: Name<'static>,
    pub rtype: RecordType,
    pub len: usize,
}

/// The messages of one transfer (RFC 5936 section 2.2), from the records of an iterator in its
/// order. Each item is one whole message, without the two-octet length of TCP.
///
/// - Each header is the one of RFC 5936 section 2.2.1: the ID of the query, QR 1, OPCODE 0, AA 1,
///   TC 0, RD copied, RA 0, AD 0, CD 0, RCODE 0.
/// - The first message holds the question as the query gave it, and an OPT record where the query
///   carried one. A later message holds neither. The OPT record has version 0, the payload size of
///   the server, the DO bit of the query (RFC 3225 section 3), and no option.
/// - Each message has its own table of names, which compares labels with their case (RFC 5936
///   section 3.4). A record of a type that may not compress keeps its names in full.
/// - A message takes records until the next one passes the aim, [`TRANSFER_MESSAGE`]. A record that
///   passes the aim alone goes alone, in a message of up to 65,535 octets.
/// - A record is written only where its length with every name in full ([`Record::wire_len`])
///   fits under 65,535 with what the message holds, so no write runs past a message. A record that
///   does not fit alone that way is [`Oversized`], and after it the iterator gives nothing more.
///   So a record that fits only by a pointer from its owner to the question of the first message
///   is `Oversized` too. That costs less than 254 octets at the edge of 65,535, and the first
///   record of a transfer is the SOA.
/// - Each message holds at least one record. An iterator with no record gives no message.
pub struct Pack<'q, I: Iterator> {
    id: u16,
    flags: Flags,
    question: Question<'q>,
    /// The OPT record of the first message, written once. Its length is the room that the first
    /// message keeps at its end.
    opt: Option<Vec<u8>>,
    aim: usize,
    records: Peekable<I>,
    /// No message went out yet, so the next one holds the question and the OPT record.
    first: bool,
    /// The records ran out, or a record was `Oversized`.
    ended: bool,
}

impl<'q, 'r, 'd: 'r, I: Iterator<Item = &'r Record<'d>>> Pack<'q, I> {
    /// The messages of a transfer that answers a query with `id`, `question` and the RD bit
    /// `recursion_desired`, whose OPT record is `query_edns`, from a server whose payload size is
    /// `payload_size`.
    pub fn new(
        id: u16,
        question: Question<'q>,
        recursion_desired: bool,
        query_edns: Option<&Edns<'_>>,
        payload_size: u16,
        records: I,
    ) -> Self {
        let flags = Flags::query(Opcode::QUERY)
            .with_kind(MessageKind::Response)
            .with_authoritative(true)
            .with_recursion_desired(recursion_desired);
        // An OPT record with no option always writes. Where it could not, the transfer goes
        // without one, which RFC 5936 section 2.2.5 allows, rather than without its end.
        let opt = query_edns.and_then(|query| {
            let mut edns = Edns::new(payload_size);
            edns.dnssec_ok = query.dnssec_ok;
            let mut bytes = Vec::new();
            edns.write_with_extended_rcode(&mut bytes, 0)
                .ok()
                .map(|()| bytes)
        });
        Self {
            id,
            flags,
            question,
            opt,
            aim: TRANSFER_MESSAGE,
            records: records.peekable(),
            first: true,
            ended: false,
        }
    }

    /// The same messages, aimed at `aim` octets, at most 65,535. For tests and fuzzing.
    pub fn with_aim(self, aim: usize) -> Self {
        Self {
            aim: aim.min(MAX_MESSAGE_LEN),
            ..self
        }
    }

    /// The error for `record`, which no message holds alone after the `start` octets in front of
    /// it and the `room` behind it. The iterator ends.
    fn oversized(&mut self, record: &Record<'_>, start: usize, room: usize) -> Oversized {
        self.records.next();
        self.ended = true;
        Oversized {
            owner: record.name.clone().into_owned(),
            rtype: record.record_type(),
            len: start + record.wire_len() + room,
        }
    }
}

impl<'q, 'r, 'd: 'r, I: Iterator<Item = &'r Record<'d>>> Iterator for Pack<'q, I> {
    type Item = Result<Vec<u8>, Oversized>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended || self.records.peek().is_none() {
            self.ended = true;
            return None;
        }
        let opening = self.first;
        let room = match (opening, &self.opt) {
            (true, Some(opt)) => opt.len(),
            _ => 0,
        };
        let mut out = Vec::with_capacity(self.aim);
        let mut offsets = NameOffsets::new(0);
        out.extend_from_slice(&[0; Header::LEN]);
        if opening {
            self.question.write_compressed(&mut out, &mut offsets);
        }

        let mut count: u16 = 0;
        while let Some(&record) = self.records.peek() {
            if out.len() + record.wire_len() + room > MAX_MESSAGE_LEN {
                if count == 0 {
                    let start = out.len();
                    return Some(Err(self.oversized(record, start, room)));
                }
                break;
            }
            let checkpoint = offsets.checkpoint(&out);
            if record.write_compressed(&mut out, &mut offsets).is_err() {
                // RDLENGTH holds a payload that fits a message, so this does not happen. It is
                // reported rather than asserted: this crate does not panic.
                offsets.rewind(&mut out, checkpoint);
                let start = out.len();
                return Some(Err(self.oversized(record, start, room)));
            }
            if count > 0 && out.len() + room > self.aim {
                // It goes first in the next message.
                offsets.rewind(&mut out, checkpoint);
                break;
            }
            self.records.next();
            count = count.saturating_add(1);
            if out.len() + room > self.aim || count == u16::MAX {
                break;
            }
        }

        if let (true, Some(opt)) = (opening, &self.opt) {
            out.extend_from_slice(opt);
        }
        let mut header = Header::from_parts(self.id, self.flags);
        header.set_counts(
            u16::from(opening),
            count,
            0,
            u16::from(opening && self.opt.is_some()),
        );
        let mut bytes = Vec::with_capacity(Header::LEN);
        header.write(&mut bytes);
        out[..Header::LEN].copy_from_slice(&bytes);
        self.first = false;
        Some(Ok(out))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::{Class, Message, RData, Ttl};
    use std::net::Ipv4Addr;

    fn name(text: &str) -> Name<'static> {
        Name::from_text(text).unwrap()
    }

    fn question(apex: &str) -> Question<'static> {
        Question {
            name: name(apex),
            qtype: RecordType::AXFR,
            qclass: Class::IN,
        }
    }

    fn record(owner: &str, rdata: RData<'static>) -> Record<'static> {
        Record::new(name(owner), Class::IN, Ttl::new(300).unwrap(), rdata)
    }

    fn a(owner: &str, last: u8) -> Record<'static> {
        record(owner, RData::A(Ipv4Addr::new(192, 0, 2, last)))
    }

    /// The messages of `records` for `question`, each one whole.
    fn messages(
        question: Question<'static>,
        query_edns: Option<&Edns<'_>>,
        records: &[Record<'static>],
        aim: usize,
    ) -> Vec<Result<Vec<u8>, Oversized>> {
        Pack::new(0x1234, question, true, query_edns, 1232, records.iter())
            .with_aim(aim)
            .collect()
    }

    fn whole(items: Vec<Result<Vec<u8>, Oversized>>) -> Vec<Vec<u8>> {
        items.into_iter().map(Result::unwrap).collect()
    }

    /// A query OPT record that asks for DNSSEC or not, with a padding option that a transfer must
    /// not copy.
    fn query_opt(dnssec_ok: bool) -> Edns<'static> {
        let mut edns = Edns::new(4096).with_padding(8);
        edns.dnssec_ok = dnssec_ok;
        edns
    }

    /// The header of every message, from each state of the query: RD set or clear, and no OPT
    /// record, one without DO and one with DO. The first message holds the question and the OPT
    /// record, the second neither. The OPT record of the answer has the payload size of the server,
    /// 1232, version 0, the DO bit of the query, and none of its options.
    #[test]
    fn the_header_of_each_message_from_every_state_of_the_query() {
        let records = [a("example.com.", 1), a("example.com.", 2)];
        for recursion_desired in [false, true] {
            for opt in [None, Some(false), Some(true)] {
                let query = opt.map(query_opt);
                let sent: Vec<Vec<u8>> = Pack::new(
                    0x1234,
                    question("example.com."),
                    recursion_desired,
                    query.as_ref(),
                    1232,
                    records.iter(),
                )
                .with_aim(1)
                .map(Result::unwrap)
                .collect();
                let case = format!("rd {recursion_desired}, opt {opt:?}");
                assert_eq!(sent.len(), 2, "{case}");
                let flags: &[u8] = if recursion_desired {
                    b"\x85\x00"
                } else {
                    b"\x84\x00"
                };
                let arcount: &[u8] = if opt.is_some() {
                    b"\x00\x01"
                } else {
                    b"\x00\x00"
                };
                let first = [b"\x12\x34", flags, b"\x00\x01\x00\x01\x00\x00", arcount].concat();
                let later = [b"\x12\x34", flags, b"\x00\x00\x00\x01\x00\x00\x00\x00"].concat();
                assert_eq!(sent[0][..12], first[..], "{case}");
                assert_eq!(sent[1][..12], later[..], "{case}");
                // The later message is its header and the record, whose owner is in full.
                assert_eq!(sent[1].len(), 12 + 13 + 10 + 4, "{case}");
                for message in &sent {
                    assert!(Message::parse(message).is_ok(), "{case}");
                }
                let tail: &[u8] = match opt {
                    None => b"\xc0\x00\x02\x01",
                    Some(false) => b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00",
                    Some(true) => b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00",
                };
                assert!(sent[0].ends_with(tail), "{case}: {:02x?}", sent[0]);
            }
        }
    }

    /// One first message whole, by hand: the question in the case of the query, a record at the
    /// apex in its own case, whose labels point only at labels of the same case, and the OPT
    /// record last.
    #[test]
    fn the_first_message_holds_the_question_as_the_query_wrote_it() {
        let question = Question {
            name: name("EXAMPLE.com."),
            ..question("example.com.")
        };
        let records = [a("example.com.", 1)];
        let sent = whole(messages(
            question,
            Some(&query_opt(true)),
            &records,
            TRANSFER_MESSAGE,
        ));
        let expected = [
            &b"\x12\x34\x85\x00\x00\x01\x00\x01\x00\x00\x00\x01"[..],
            b"\x07EXAMPLE\x03com\x00\x00\xfc\x00\x01",
            // `example` differs in case, so it goes in full; `com` matches, at offset 20.
            b"\x07example\xc0\x14\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01",
            b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00",
        ]
        .concat();
        assert_eq!(sent, vec![expected]);
    }

    /// The first message keeps room for its OPT record. The question is 17 octets and each A record
    /// at the apex 16, so an aim of 12 + 17 + 3 * 16 + 5 takes three records without an OPT record
    /// and two with its 11 octets.
    #[test]
    fn the_first_message_keeps_room_for_its_opt_record() {
        let records: Vec<_> = (1..=4).map(|last| a("example.com.", last)).collect();
        let aim = 12 + 17 + 3 * 16 + 5;
        let without = whole(messages(question("example.com."), None, &records, aim));
        assert_eq!(without[0][6..8], *b"\x00\x03");
        assert_eq!(without[0].len(), 77);
        let with = whole(messages(
            question("example.com."),
            Some(&query_opt(false)),
            &records,
            aim,
        ));
        assert_eq!(with[0][6..8], *b"\x00\x02");
        assert_eq!(with[0].len(), 72);
        assert_eq!(with.len(), 2);
        assert_eq!(with[1][6..8], *b"\x00\x02");
    }

    /// A set larger than the aim goes across messages, in its order, and no record goes twice.
    #[test]
    fn a_set_larger_than_the_aim_splits_across_messages_in_order() {
        let records: Vec<_> = (1..=5).map(|last| a("www.example.com.", last)).collect();
        let sent = whole(messages(question("example.com."), None, &records, 70));
        let counts: Vec<&[u8]> = sent.iter().map(|message| &message[6..8]).collect();
        assert_eq!(counts, [b"\x00\x02", b"\x00\x02", b"\x00\x01"]);
        let mut last_octets = Vec::new();
        for message in &sent {
            for answer in Message::parse(message).unwrap().answers {
                let RData::A(address) = answer.rdata else {
                    panic!("an A record")
                };
                last_octets.push(address.octets()[3]);
            }
        }
        assert_eq!(last_octets, [1, 2, 3, 4, 5]);
    }
}
