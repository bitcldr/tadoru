//! [`Pack`]: the messages of one transfer, written from an iterator of records.

use core::iter::Peekable;

use crate::compress::NameOffsets;
use crate::edns::OPTION_HEADER_LEN;
use crate::message::MAX_MESSAGE_LEN;
use crate::{
    Edns, Expire, Flags, Header, MessageKind, Name, Opcode, Padding, Question, Record, RecordType,
};

/// The size a message of a transfer aims at. A pointer reaches offset 16,383, so every name of a
/// message within this size stays inside the reach of a pointer (RFC 1035 section 4.1.4). A record
/// alone past the aim can reach past 16,383, where the table of names records no target. 16,000
/// octets hold some hundreds of records, which makes the overhead of a message small (RFC 5936
/// section 2.2).
pub const TRANSFER_MESSAGE: usize = 16_000;

/// A record that no message of a transfer holds, even alone.
///
/// `len` is the octets of a message that holds the record alone with every name in full: the
/// header, the question where it is the first message, the record, the OPT record of that message
/// where the query carried one, and the room that every message keeps for its TSIG record. It is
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
/// - The first message holds the question as the query gave it. A later message holds none.
/// - Every message holds an OPT record where the query carried one, and none where it did not (RFC
///   9103 section 6.3.4). Each has version 0, the payload size of the server, the DO bit of the
///   query (RFC 3225 section 3), and no option of the query. The OPT record of the first message
///   alone carries the option of the response that the caller names, EDNS EXPIRE
///   ([`Pack::with_expire`]).
/// - With [`Pack::with_padding`], the OPT record of each message also carries the padding option
///   of RFC 7830, last. The message without its TSIG record pads to the next multiple of the
///   block, or as far as the ceiling where that block passes it, with the room of the TSIG record
///   counted against the ceiling and against 65,535. A message with fewer than 4 octets left under
///   them goes unpadded. The padding takes no room from the records: a message holds the records
///   it holds unpadded.
/// - Each message has its own table of names, which compares labels with their case (RFC 5936
///   section 3.4). A record of a type that may not compress keeps its names in full.
/// - Every message keeps room at its end for a TSIG record of `trailer` octets, which the caller
///   appends after the OPT record (RFC 8945 section 5.3.1). The aim and the bound of 65,535 count
///   that room and the OPT record of the message. A transfer of an unsigned query keeps no trailer.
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
    /// The OPT record of the first message, where the query carried one: the payload size of the
    /// server and the DO bit of the query, and the options that the caller names.
    edns: Option<Edns<'static>>,
    /// Its wire form, unpadded. Its length is part of the room that the first message keeps.
    opt: Option<Vec<u8>>,
    /// The OPT record of every later message: the same version, payload size and DO bit, with no
    /// option.
    later: Option<Edns<'static>>,
    /// Its wire form, unpadded, 11 octets.
    later_opt: Option<Vec<u8>>,
    /// How each message pads, where the caller asks.
    padding: Option<Padding>,
    /// The octets that every message keeps at its end for a TSIG record.
    trailer: usize,
    aim: usize,
    records: Peekable<I>,
    /// No message went out yet, so the next one holds the question and the first OPT record.
    first: bool,
    /// The records ran out, or a record was `Oversized`.
    ended: bool,
}

impl<'q, 'r, 'd: 'r, I: Iterator<Item = &'r Record<'d>>> Pack<'q, I> {
    /// The messages of a transfer that answers a query with `id`, `question` and the RD bit
    /// `recursion_desired`, whose OPT record is `query_edns`, from a server whose payload size is
    /// `payload_size`. Every message keeps `trailer` octets for the TSIG record of a signed
    /// transfer, or 0.
    pub fn new(
        id: u16,
        question: Question<'q>,
        recursion_desired: bool,
        query_edns: Option<&Edns<'_>>,
        payload_size: u16,
        trailer: usize,
        records: I,
    ) -> Self {
        let flags = Flags::query(Opcode::QUERY)
            .with_kind(MessageKind::Response)
            .with_authoritative(true)
            .with_recursion_desired(recursion_desired);
        let edns = query_edns.map(|query| {
            let mut edns = Edns::new(payload_size);
            edns.dnssec_ok = query.dnssec_ok;
            edns
        });
        let opt = edns.as_ref().and_then(written);
        let later = edns.clone();
        let later_opt = opt.clone();
        Self {
            id,
            flags,
            question,
            edns,
            opt,
            later,
            later_opt,
            padding: None,
            trailer,
            aim: TRANSFER_MESSAGE,
            records: records.peekable(),
            first: true,
            ended: false,
        }
    }

    /// The same messages, whose first OPT record carries `expire` as its EDNS EXPIRE option, or
    /// none (RFC 7314 section 3): the value of the server, never an option of the query. A
    /// transfer whose query carried no OPT record has none to carry it, so this changes nothing
    /// there. The option goes in the first message alone, and the first message keeps room for it.
    /// Call it before the first message.
    pub fn with_expire(self, expire: Option<Expire>) -> Self {
        let edns = self.edns.map(|edns| edns.with_expire(expire));
        let opt = edns.as_ref().and_then(written);
        Self { edns, opt, ..self }
    }

    /// The same messages, each padded by `padding`, or none: its block and its ceiling. Its room is
    /// not read, because the trailer of [`Pack::new`] is the room of every message. A transfer
    /// whose query carried no OPT record pads nothing (RFC 7830 section 4). Call it before the
    /// first message.
    pub fn with_padding(self, padding: Option<Padding>) -> Self {
        Self { padding, ..self }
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

/// The wire form of the OPT record `edns`. A record of a few options always writes. Where it could
/// not, the transfer goes without one, which RFC 5936 section 2.2.5 allows, rather than without its
/// end.
fn written(edns: &Edns<'_>) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    edns.write_with_extended_rcode(&mut bytes, 0)
        .ok()
        .map(|()| bytes)
}

/// The OPT record `edns` with the padding option that brings a message of `len` octets before it
/// to its target, or `None` where it goes unpadded. `opt` is the wire form of `edns` unpadded.
///
/// The target is the next multiple of the block at or above the message with `opt` and the 4
/// octets of the option header, cut to the ceiling and to 65,535, each less the `trailer` of the
/// TSIG record. Where the target is short of that header, the message goes unpadded. The OPT record
/// is the last record of the message and its owner is the root, so it moves no name, and the
/// target comes out exact. A write that misses it goes unpadded.
fn padded(
    edns: &Edns<'_>,
    opt: &[u8],
    len: usize,
    padding: Padding,
    trailer: usize,
) -> Option<Vec<u8>> {
    let least = len + opt.len() + OPTION_HEADER_LEN;
    let block = usize::from(padding.block());
    let ceiling = usize::from(padding.ceiling())
        .min(MAX_MESSAGE_LEN)
        .saturating_sub(trailer);
    let target = least.div_ceil(block).saturating_mul(block).min(ceiling);
    if target < least {
        return None;
    }
    let bytes = written(&edns.with_padding(target - least))?;
    (len + bytes.len() == target).then_some(bytes)
}

impl<'q, 'r, 'd: 'r, I: Iterator<Item = &'r Record<'d>>> Iterator for Pack<'q, I> {
    type Item = Result<Vec<u8>, Oversized>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended || self.records.peek().is_none() {
            self.ended = true;
            return None;
        }
        let opening = self.first;
        let opt_len = match opening {
            true => self.opt.as_ref(),
            false => self.later_opt.as_ref(),
        }
        .map_or(0, Vec::len);
        let room = opt_len + self.trailer;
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

        let (edns, opt) = match opening {
            true => (&self.edns, &self.opt),
            false => (&self.later, &self.later_opt),
        };
        if let (Some(edns), Some(opt)) = (edns, opt) {
            let padded = self
                .padding
                .and_then(|padding| padded(edns, opt, out.len(), padding, self.trailer));
            out.extend_from_slice(padded.as_deref().unwrap_or(opt));
        }
        let mut header = Header::from_parts(self.id, self.flags);
        header.set_counts(u16::from(opening), count, 0, u16::from(opt.is_some()));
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
    use crate::{Class, Message, RData, Rp, Ttl, UnknownRdata};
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

    /// A record of type 65280 at `owner`, which this crate does not know, holding `data`.
    fn opaque(owner: &str, data: &[u8]) -> Record<'static> {
        let rdata = UnknownRdata::new(RecordType::new(65280), data).unwrap();
        record(owner, RData::Unknown(rdata).into_owned())
    }

    fn zeros(len: usize) -> Vec<u8> {
        vec![0; len]
    }

    /// The messages of `records` for `question`, each one whole.
    fn messages(
        question: Question<'static>,
        query_edns: Option<&Edns<'_>>,
        records: &[Record<'static>],
        aim: usize,
    ) -> Vec<Result<Vec<u8>, Oversized>> {
        Pack::new(0x1234, question, true, query_edns, 1232, 0, records.iter())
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
    /// record, the second the OPT record alone, where the query had one (RFC 9103 section 6.3.4).
    /// Each OPT record of the answer has the payload size of the server, 1232, version 0, the DO bit
    /// of the query, and none of its options. Break: the ARCOUNT of a later message left at 0.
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
                    0,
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
                let later = [b"\x12\x34", flags, b"\x00\x00\x00\x01\x00\x00", arcount].concat();
                assert_eq!(sent[0][..12], first[..], "{case}");
                assert_eq!(sent[1][..12], later[..], "{case}");
                // The later message is its header, the record, whose owner is in full, and the OPT
                // record of 11 octets where the query had one.
                let opt_len = if opt.is_some() { 11 } else { 0 };
                assert_eq!(sent[1].len(), 12 + 13 + 10 + 4 + opt_len, "{case}");
                for message in &sent {
                    assert!(Message::parse(message).is_ok(), "{case}");
                }
                let tail: &[u8] = match opt {
                    None => b"\xc0\x00\x02\x01",
                    Some(false) => b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00",
                    Some(true) => b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00",
                };
                assert!(sent[0].ends_with(tail), "{case}: {:02x?}", sent[0]);
                if opt.is_some() {
                    assert!(sent[1].ends_with(tail), "{case}: {:02x?}", sent[1]);
                }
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

    /// Compression keeps the case of each label (RFC 5936 section 3.4). `www.example.com` after
    /// `Www.example.com` points at `example.com` and not at `Www`. The third owner points at the
    /// second, at offset 49 (0x31).
    #[test]
    fn compression_keeps_the_case_of_each_label() {
        let records = [
            a("Www.example.com.", 1),
            a("www.example.com.", 2),
            a("www.example.com.", 3),
        ];
        let sent = whole(messages(
            question("example.com."),
            None,
            &records,
            TRANSFER_MESSAGE,
        ));
        let fixed = |last: u8| {
            [
                &b"\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02"[..],
                &[last],
            ]
            .concat()
        };
        let expected = [
            &b"\x12\x34\x85\x00\x00\x01\x00\x03\x00\x00\x00\x00"[..],
            b"\x07example\x03com\x00\x00\xfc\x00\x01",
            b"\x03Www\xc0\x0c",
            &fixed(1),
            b"\x03www\xc0\x0c",
            &fixed(2),
            b"\xc0\x31",
            &fixed(3),
        ]
        .concat();
        assert_eq!(sent, vec![expected]);
    }

    /// The names inside SRV, RP and a type this crate does not know stay in full (RFC 3597 section
    /// 4, RFC 2782). The control is the NS and the MX in the same message, whose names point at the
    /// question.
    #[test]
    fn names_of_types_that_may_not_compress_stay_in_full() {
        let apex = name("example.com.");
        let records = [
            record("example.com.", RData::Ns(apex.clone())),
            record(
                "example.com.",
                RData::Mx {
                    preference: 10,
                    exchange: apex.clone(),
                },
            ),
            record(
                "example.com.",
                RData::Srv {
                    priority: 0,
                    weight: 0,
                    port: 53,
                    target: apex.clone(),
                },
            ),
            record(
                "example.com.",
                RData::Rp(Rp {
                    mailbox: apex,
                    text: Name::root(),
                }),
            ),
            opaque("example.com.", b"\x07example\x03com\x00"),
        ];
        let sent = whole(messages(
            question("example.com."),
            None,
            &records,
            TRANSFER_MESSAGE,
        ));
        let head = |rtype: &[u8], rdlength: &[u8]| {
            [
                &b"\xc0\x0c"[..],
                rtype,
                b"\x00\x01\x00\x00\x01\x2c",
                rdlength,
            ]
            .concat()
        };
        let full = b"\x07example\x03com\x00";
        let expected = [
            &b"\x12\x34\x85\x00\x00\x01\x00\x05\x00\x00\x00\x00"[..],
            b"\x07example\x03com\x00\x00\xfc\x00\x01",
            &head(b"\x00\x02", b"\x00\x02"),
            b"\xc0\x0c",
            &head(b"\x00\x0f", b"\x00\x04"),
            b"\x00\x0a\xc0\x0c",
            &head(b"\x00\x21", b"\x00\x13"),
            b"\x00\x00\x00\x00\x00\x35",
            full,
            &head(b"\x00\x11", b"\x00\x0e"),
            full,
            b"\x00",
            &head(b"\xff\x00", b"\x00\x0d"),
            full,
        ]
        .concat();
        assert_eq!(sent, vec![expected]);
    }

    /// A name past offset 16,383 is no target of a pointer (RFC 1035 section 4.1.4). Behind 16,400
    /// octets of data, in a message aimed at 65,535, the owner `www` at 16,441 is written with a
    /// pointer to the question, and so is the next `www`, which cannot point at it. The control
    /// puts the same records behind 16,000 octets, where the second `www` points at the first, at
    /// 16,041 (0x3ea9).
    #[test]
    fn a_name_past_offset_16383_is_no_target() {
        let a_at = |last: u8| {
            [
                &b"\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02"[..],
                &[last],
            ]
            .concat()
        };
        for (data, second) in [
            (16_400, &b"\x03www\xc0\x0c"[..]),
            (16_000, &b"\xfe\xa9"[..]),
        ] {
            let records = [
                opaque("example.com.", &zeros(data)),
                a("www.example.com.", 1),
                a("www.example.com.", 2),
            ];
            let sent = whole(messages(question("example.com."), None, &records, 65_535));
            let tail = [&b"\x03www\xc0\x0c"[..], &a_at(1), second, &a_at(2)].concat();
            assert_eq!(sent.len(), 1, "{data}");
            assert!(
                sent[0].ends_with(&tail),
                "{data}: {:02x?}",
                &sent[0][sent[0].len() - 40..]
            );
        }
    }

    /// A record past the aim goes alone in a message of its own, between messages of the aim. In a
    /// later message its owner is in full: 12 + 13 + 10 + 20,000 octets.
    #[test]
    fn a_record_past_the_aim_goes_alone() {
        let records = [
            a("example.com.", 1),
            opaque("example.com.", &zeros(20_000)),
            a("example.com.", 2),
        ];
        let sent = whole(messages(
            question("example.com."),
            None,
            &records,
            TRANSFER_MESSAGE,
        ));
        let lens: Vec<usize> = sent.iter().map(Vec::len).collect();
        assert_eq!(lens, [12 + 17 + 16, 20_035, 12 + 13 + 10 + 4]);
    }

    /// The bound of a message, to the octet. In a later message, a record of 65,500 octets of data
    /// fills 65,535 exactly; one more is `Oversized`, and so are RDLENGTH 65,535 and 65,536 and a
    /// payload of 1 MiB, which is never copied. After the error the iterator gives nothing.
    #[test]
    fn a_record_that_fits_no_message_is_oversized_and_ends_the_transfer() {
        let lead = a("example.com.", 1);
        let fits = whole(messages(
            question("example.com."),
            None,
            &[lead.clone(), opaque("example.com.", &zeros(65_500))],
            TRANSFER_MESSAGE,
        ));
        assert_eq!(fits.iter().map(Vec::len).collect::<Vec<_>>(), [45, 65_535]);

        for (data, len) in [
            (65_501, 65_536),
            (65_535, 65_570),
            (65_536, 65_571),
            (1 << 20, 12 + 23 + (1 << 20)),
        ] {
            let records = [
                lead.clone(),
                opaque("example.com.", &zeros(data)),
                a("example.com.", 2),
            ];
            let sent = messages(question("example.com."), None, &records, TRANSFER_MESSAGE);
            assert_eq!(sent.len(), 2, "{data}");
            assert_eq!(sent[0].as_ref().map(Vec::len), Ok(45), "{data}");
            assert_eq!(
                sent[1],
                Err(Oversized {
                    owner: name("example.com."),
                    rtype: RecordType::new(65280),
                    len,
                }),
                "{data}"
            );
        }
    }

    /// In the first message the question and the OPT record count too: 12 + 17 + 13 + 10 + 11
    /// octets around the data. With 65,472 octets of data the message is 65,535; with 65,473 it is
    /// `Oversized`, although a pointer to the question would have saved 11 octets.
    #[test]
    fn the_first_message_counts_its_question_and_its_opt_record() {
        let opt = query_opt(false);
        let fits = whole(messages(
            question("example.com."),
            Some(&opt),
            &[opaque("example.com.", &zeros(65_472))],
            TRANSFER_MESSAGE,
        ));
        // The owner points at the question, so the message is 11 octets shorter than its bound.
        assert_eq!(fits.iter().map(Vec::len).collect::<Vec<_>>(), [65_524]);
        let sent = messages(
            question("example.com."),
            Some(&opt),
            &[opaque("example.com.", &zeros(65_473))],
            TRANSFER_MESSAGE,
        );
        assert_eq!(
            sent,
            [Err(Oversized {
                owner: name("example.com."),
                rtype: RecordType::new(65280),
                len: 65_536,
            })]
        );
    }

    /// Every message keeps the room of its TSIG record, the first and each later one. The aim is
    /// 12 + 17 + 4 * 16 + 40, 133 octets. With a room of 40, a first message without an OPT record
    /// takes the question and four A records at the apex of 16 octets, 93 octets. A later message
    /// holds no question: its first owner is in full, 27 octets, and each next one 16, so it takes
    /// four records too, 87 octets. Without the room the same aim takes six in each message, up to
    /// 125 and 119 octets. Break: the room counts on the first message alone.
    #[test]
    fn every_message_keeps_the_room_of_its_trailer() {
        let records: Vec<_> = (1..=20).map(|last| a("example.com.", last)).collect();
        let aim = 12 + 17 + 4 * 16 + 40;
        let counts = |trailer: usize| -> Vec<usize> {
            Pack::new(
                1,
                question("example.com."),
                false,
                None,
                1232,
                trailer,
                records.iter(),
            )
            .with_aim(aim)
            .map(|message| Message::parse(&message.unwrap()).unwrap().answers.len())
            .collect()
        };
        assert_eq!(counts(40), [4, 4, 4, 4, 4]);
        assert_eq!(counts(0), [6, 6, 6, 2]);
    }

    /// The bound of 65,535 counts the room on every message. In a later message, a record of
    /// 65,500 octets of data fills 65,535 with no room; with a room of 235 it fits at 65,265
    /// octets of data, and one octet more is `Oversized` with `len` 65,536. In a first message
    /// with its OPT record the edge moves the same: 65,472 less 235 octets of data fit, and one
    /// more does not. Break: the bound leaves out the room.
    #[test]
    fn a_message_near_65535_fits_with_its_trailer() {
        let lead = a("example.com.", 1);
        let later = |data: usize| -> Vec<Result<usize, Oversized>> {
            let records = [lead.clone(), opaque("example.com.", &zeros(data))];
            Pack::new(
                1,
                question("example.com."),
                false,
                None,
                1232,
                235,
                records.iter(),
            )
            .map(|message| message.map(|message| message.len()))
            .collect()
        };
        assert_eq!(later(65_265), [Ok(45), Ok(65_300)]);
        assert_eq!(
            later(65_266),
            [
                Ok(45),
                Err(Oversized {
                    owner: name("example.com."),
                    rtype: RecordType::new(65280),
                    len: 65_536,
                })
            ]
        );
        let opt = query_opt(false);
        let first = |data: usize| {
            let records = [opaque("example.com.", &zeros(data))];
            Pack::new(
                1,
                question("example.com."),
                false,
                Some(&opt),
                1232,
                235,
                records.iter(),
            )
            .next()
            .unwrap()
        };
        // The owner points at the question, so the message is 11 octets shorter than its bound.
        assert_eq!(first(65_237).map(|message| message.len()), Ok(65_289));
        assert_eq!(
            first(65_238).map_err(|oversized| oversized.len),
            Err(65_536)
        );
    }

    /// No record, no message: a transfer never holds a message with an empty answer section.
    #[test]
    fn an_empty_iterator_gives_no_message() {
        let mut pack = Pack::new(1, question("example.com."), false, None, 1232, 0, [].iter());
        assert_eq!(pack.next(), None);
        assert_eq!(pack.next(), None);
    }

    /// EDNS EXPIRE of the server rides the OPT record of the first message of a transfer of three,
    /// with the DO bit of the query, and no option of the query: not its own EXPIRE ask, its
    /// padding or its client subnet. Each later message carries an OPT record of the same version,
    /// payload size and DO bit, with no option, EXPIRE included (RFC 9103 section 6.3.4), for DO
    /// set and clear. A query with no OPT record gets none in any message, padding asked or not
    /// (RFC 7830 section 4), and `None` writes no option. Breaks: build the OPT record of the
    /// response from the one of the query, and the padding and the subnet of the query come back;
    /// no OPT record in a later message; the later one with the EXPIRE of the first; the later DO
    /// bit cleared; a later OPT record whatever the query.
    #[test]
    fn the_first_message_carries_the_expire_of_the_server_and_no_option_of_the_query() {
        let records = [
            a("example.com.", 1),
            a("example.com.", 2),
            a("example.com.", 3),
        ];
        let subnet =
            crate::ClientSubnet::new(std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24);
        let query = query_opt(true)
            .with_client_subnet(Some(&subnet))
            .with_expire(Some(Expire::Asked));
        let sent = |query: Option<&Edns<'_>>, expire: Option<Expire>| -> Vec<Message<'static>> {
            Pack::new(
                0x1234,
                question("example.com."),
                false,
                query,
                1232,
                0,
                records.iter(),
            )
            .with_expire(expire)
            .with_padding(Some(Padding::new(Padding::block_of(468), u16::MAX)))
            .with_aim(1)
            .map(|message| Message::parse(&message.unwrap()).unwrap().into_owned())
            .collect()
        };

        for dnssec_ok in [true, false] {
            let mut query = query.clone();
            query.dnssec_ok = dnssec_ok;
            let carried = sent(Some(&query), Some(Expire::Seconds(3600)));
            assert_eq!(carried.len(), 3);
            let first = carried[0].edns.as_ref().unwrap();
            assert_eq!(first.expire(), Some(Expire::Seconds(3600)));
            assert_eq!(first.dnssec_ok, dnssec_ok);
            assert_eq!(first.payload_size, 1232);
            assert_eq!(first.version, 0);
            // EXPIRE, and the padding that this transfer asks for, last.
            let codes: Vec<u16> = first.options().map(|(code, _)| code).collect();
            assert_eq!(codes, [crate::EXPIRE, crate::PADDING], "{first:?}");
            for later in &carried[1..] {
                let edns = later.edns.as_ref().unwrap();
                assert_eq!(edns.dnssec_ok, dnssec_ok, "{later:?}");
                assert_eq!(edns.payload_size, 1232, "{later:?}");
                assert_eq!(edns.version, 0, "{later:?}");
                assert_eq!(edns.expire(), None, "{later:?}");
                let codes: Vec<u16> = edns.options().map(|(code, _)| code).collect();
                assert_eq!(codes, [crate::PADDING], "{later:?}");
                assert_eq!(later.additionals.len(), 0, "{later:?}");
            }
            let records_sent: usize = carried.iter().map(|message| message.answers.len()).sum();
            assert_eq!(records_sent, 3);
        }

        let none = sent(Some(&query), None);
        for message in &none {
            let codes: Vec<u16> = message
                .edns
                .as_ref()
                .unwrap()
                .options()
                .map(|o| o.0)
                .collect();
            assert_eq!(codes, [crate::PADDING], "{message:?}");
        }

        let no_opt = sent(None, Some(Expire::Seconds(3600)));
        assert_eq!(no_opt.len(), 3);
        assert!(no_opt.iter().all(|message| message.edns.is_none()));
        assert!(no_opt.iter().all(|message| message.additionals.is_empty()));
    }

    /// The first message keeps room for the OPT record with its option: a record that fills the
    /// first message up to 65,535 octets with its names in full without the option is `Oversized`
    /// with it, by the 8 octets of the option, as by the 11 of the OPT record. The control: the
    /// same record with no option goes.
    #[test]
    fn the_first_message_keeps_room_for_the_option() {
        let header_and_question = 12 + 13 + 4;
        let opt = 11;
        let fixed = 13 + 10;
        let fits = MAX_MESSAGE_LEN - header_and_question - opt - fixed;
        let big = [opaque("example.com.", &zeros(fits))];
        let pack = |expire: Option<Expire>| {
            let query = query_opt(false);
            Pack::new(
                1,
                question("example.com."),
                false,
                Some(&query),
                1232,
                0,
                big.iter(),
            )
            .with_expire(expire)
            .next()
            .unwrap()
        };
        assert!(pack(None).is_ok());
        let refused = pack(Some(Expire::Seconds(1))).unwrap_err();
        assert_eq!(refused.len, MAX_MESSAGE_LEN + 8);
    }

    /// The padding of `block` up to `ceiling`.
    fn padding(block: u16, ceiling: u16) -> Padding {
        Padding::new(Padding::block_of(block), ceiling)
    }

    /// The messages of `records`, with the OPT record of a query and EXPIRE of the server, at
    /// `aim`, with `trailer` and `padding`.
    fn sent(
        records: &[Record<'static>],
        aim: usize,
        trailer: usize,
        padding: Option<Padding>,
    ) -> Vec<Result<Vec<u8>, Oversized>> {
        let query = query_opt(true);
        Pack::new(
            7,
            question("example.com."),
            false,
            Some(&query),
            1232,
            trailer,
            records.iter(),
        )
        .with_expire(Some(Expire::Seconds(86_400)))
        .with_padding(padding)
        .with_aim(aim)
        .collect()
    }

    /// The length of the padding option of `message`, or `None` where it has none. It must be the
    /// last option, and the only one.
    fn padding_of(message: &[u8]) -> Option<usize> {
        let read = Message::parse(message).unwrap();
        let edns = read.edns.as_ref()?;
        let options: Vec<(u16, &[u8])> = edns.options().collect();
        let padded: Vec<_> = options
            .iter()
            .filter(|(code, _)| *code == crate::PADDING)
            .collect();
        assert!(padded.len() <= 1, "{options:?}");
        let (code, value) = options.last()?;
        (*code == crate::PADDING).then_some(value.len())
    }

    /// What a padded message holds beside its padding: the answer records, the same as unpadded.
    fn answers_of(message: &[u8]) -> Vec<Record<'static>> {
        Message::parse(message).unwrap().into_owned().answers
    }

    /// A later message keeps the room of its own OPT record of 11 octets beside its trailer. A
    /// record that fills a later message to 65,535 octets with both goes, and one octet more is
    /// `Oversized` with that length, the OPT record counted. The first message keeps EXPIRE and the
    /// trailer together the same way. Break: the room of a later message without its OPT record.
    #[test]
    fn a_later_message_near_65535_fits_with_its_opt_record_and_trailer() {
        let trailer = 235;
        // The later message: header, the owner in full, the fixed fields, the data, OPT, trailer.
        let later = |data: usize| {
            let records = [a("example.com.", 1), opaque("example.com.", &zeros(data))];
            sent(&records, 1, trailer, None)
        };
        let fits = MAX_MESSAGE_LEN - 12 - 13 - 10 - 11 - trailer;
        let items = later(fits);
        assert_eq!(items.len(), 2);
        let message = items[1].as_ref().unwrap();
        assert_eq!(message.len() + trailer, MAX_MESSAGE_LEN);
        assert!(Message::parse(message).unwrap().edns.is_some());
        let refused = later(fits + 1);
        assert_eq!(
            refused[1].as_ref().map_err(|oversized| oversized.len),
            Err(MAX_MESSAGE_LEN + 1)
        );
        // The first message: the header and the question, the record with its owner in full, the
        // OPT record with EXPIRE (19 octets) and the trailer.
        let first = |data: usize| {
            let records = [opaque("example.com.", &zeros(data))];
            sent(&records, TRANSFER_MESSAGE, trailer, None)
        };
        let fits = MAX_MESSAGE_LEN - 12 - 17 - 13 - 10 - 19 - trailer;
        assert!(first(fits)[0].is_ok());
        assert_eq!(
            first(fits + 1)[0]
                .as_ref()
                .map_err(|oversized| oversized.len),
            Err(MAX_MESSAGE_LEN + 1)
        );
    }

    /// Padded, each message of a stream is a multiple of the block without its trailer, with one
    /// padding option, last, for blocks of 468 and 128 and trailers of 0 and 235. It holds the same
    /// records as the same message unpadded, and a stream that ends `Oversized` ends the same way.
    /// Breaks: the padding counts the trailer; the 4 octets of the option header left out; the
    /// first message padded alone; the padding counted in the room of the records.
    #[test]
    fn padding_brings_each_message_to_the_block() {
        let mut records: Vec<Record<'static>> = (0..200)
            .map(|at| a("host.example.com.", (at % 250) as u8))
            .collect();
        records.push(opaque("example.com.", &zeros(MAX_MESSAGE_LEN)));
        for block in [468, 128] {
            for trailer in [0, 235] {
                for aim in [400, 1_000, TRANSFER_MESSAGE] {
                    let case = format!("block {block}, trailer {trailer}, aim {aim}");
                    let plain = sent(&records, aim, trailer, None);
                    let padded = sent(&records, aim, trailer, Some(padding(block, u16::MAX)));
                    assert!(plain.len() >= 2, "{case}");
                    assert!(aim == TRANSFER_MESSAGE || plain.len() > 3, "{case}");
                    assert_eq!(plain.len(), padded.len(), "{case}");
                    assert!(padded.last().unwrap().is_err(), "{case}");
                    assert_eq!(plain.last(), padded.last(), "{case}");
                    for (plain, padded) in plain.iter().zip(&padded).filter_map(|pair| match pair {
                        (Ok(plain), Ok(padded)) => Some((plain, padded)),
                        _ => None,
                    }) {
                        assert_eq!(padded.len() % usize::from(block), 0, "{case}");
                        assert!(padded.len() + trailer <= MAX_MESSAGE_LEN, "{case}");
                        let pad = padding_of(padded).unwrap();
                        assert_eq!(padded.len(), plain.len() + 4 + pad, "{case}");
                        assert!(pad < usize::from(block), "{case}");
                        assert_eq!(answers_of(plain), answers_of(padded), "{case}");
                        assert_eq!(padding_of(plain), None, "{case}");
                    }
                }
            }
        }
    }

    /// Where the next block passes the ceiling, a message pads as far as the ceiling less its
    /// trailer. With exactly the 4 octets of the option header left, it takes an empty option, and
    /// with 3 it goes unpadded. A trailer past the ceiling leaves nothing to pad. Breaks: a
    /// message that goes unpadded where the block does not fit; no room for the option header.
    #[test]
    fn a_message_pads_as_far_as_the_ceiling() {
        let records = [opaque("example.com.", &zeros(1_000))];
        for trailer in [0, 22, 235] {
            let plain = sent(&records, TRANSFER_MESSAGE, trailer, None);
            let len = plain[0].as_ref().unwrap().len();
            let at = |ceiling: usize| {
                let ceiling = u16::try_from(ceiling).unwrap();
                let padded = sent(
                    &records,
                    TRANSFER_MESSAGE,
                    trailer,
                    Some(padding(468, ceiling)),
                );
                padded[0].as_ref().unwrap().clone()
            };
            // The next block, 1,404, passes a ceiling of 100 octets past the message.
            assert!(len + 100 < 1404, "{len}");
            let short = at(len + trailer + 100);
            assert_eq!(short.len(), len + 100, "{trailer}");
            assert_ne!(short.len() % 468, 0, "{trailer}");
            assert_eq!(padding_of(&short), Some(96), "{trailer}");
            let empty = at(len + trailer + 4);
            assert_eq!(empty.len(), len + 4, "{trailer}");
            assert_eq!(padding_of(&empty), Some(0), "{trailer}");
            let none = at(len + trailer + 3);
            assert_eq!(none, *plain[0].as_ref().unwrap(), "{trailer}");
        }
        let padded = sent(&records, TRANSFER_MESSAGE, 1_000, Some(padding(468, 512)));
        assert_eq!(padded, sent(&records, TRANSFER_MESSAGE, 1_000, None));
    }

    /// A message near 65,535 octets pads only up to 65,535 less its trailer, whatever the ceiling:
    /// with 4 octets left it takes an empty option, with 3 it goes unpadded, and a record one octet
    /// past the edge is `Oversized` padded or not. Break: no cap at 65,535.
    #[test]
    fn padding_never_passes_65535() {
        for trailer in [0, 235] {
            let later = |data: usize| {
                let records = [a("example.com.", 1), opaque("example.com.", &zeros(data))];
                sent(&records, 1, trailer, Some(padding(468, u16::MAX)))
            };
            // The later message unpadded: header, owner, fixed fields, data and OPT.
            let edge = MAX_MESSAGE_LEN - trailer;
            let four = later(edge - 4 - 12 - 13 - 10 - 11);
            let message = four[1].as_ref().unwrap();
            assert_eq!(message.len(), edge, "{trailer}");
            assert_eq!(padding_of(message), Some(0), "{trailer}");
            let three = later(edge - 3 - 12 - 13 - 10 - 11);
            let message = three[1].as_ref().unwrap();
            assert_eq!(message.len(), edge - 3, "{trailer}");
            assert_eq!(padding_of(message), None, "{trailer}");
            let past = later(edge + 1 - 12 - 13 - 10 - 11);
            assert_eq!(
                past[1].as_ref().map_err(|oversized| oversized.len),
                Err(MAX_MESSAGE_LEN + 1),
                "{trailer}"
            );
        }
    }

    /// A TSIG record of the trailer appended after the padded OPT record of each message reads:
    /// `tsig::find` finds it last, the OPT record stays before it, and its removal gives the
    /// message back. A message pads where the same message unpadded leaves the option header and
    /// the trailer under 65,535. A later message keeps the key name in full, so its record is
    /// exactly the trailer. The first message points the key name `xfr.example.com.` into the
    /// question, 11 octets shorter, and keeps `key.test.` in full. A record that fills a message to
    /// 65,535 with the record goes, and one octet more is `Oversized`. Breaks: the room without the
    /// trailer, and the longer record goes past 65,535 once signed; no room for the option header.
    #[test]
    fn a_tsig_record_after_the_padded_opt_record_reads() {
        use crate::tsig::{self, Tsig};
        for (key, saved) in [("xfr.example.com.", 11), ("key.test.", 0)] {
            let record = Tsig::new(name(key), name("hmac-sha256."), 1_700_000_000, 300, 7)
                .unwrap()
                .with_mac(vec![0xab; 32]);
            let trailer = record.wire_len();
            let edge = MAX_MESSAGE_LEN - 12 - 13 - 10 - 11 - trailer;
            let mut records: Vec<Record<'static>> =
                (0..100).map(|at| a("host.example.com.", at)).collect();
            records.push(opaque("example.com.", &zeros(edge)));
            records.push(opaque("example.com.", &zeros(edge + 1)));
            let plain = sent(&records, 600, trailer, None);
            let messages = sent(&records, 600, trailer, Some(padding(468, u16::MAX)));
            assert!(messages.len() > 3, "{key}");
            assert_eq!(plain.len(), messages.len(), "{key}");
            let (last, sent) = messages.split_last().unwrap();
            assert_eq!(
                last.as_ref().map_err(|oversized| oversized.len),
                Err(MAX_MESSAGE_LEN + 1),
                "{key}"
            );
            for (at, (message, plain)) in sent.iter().zip(&plain).enumerate() {
                let bare = message.as_ref().unwrap();
                let plain = plain.as_ref().unwrap();
                let mut signed = bare.clone();
                tsig::append(&mut signed, &record).unwrap();
                assert!(signed.len() <= MAX_MESSAGE_LEN, "{key} {at}");
                let appended = if at == 0 { trailer - saved } else { trailer };
                assert_eq!(signed.len(), bare.len() + appended, "{key} {at}");
                let found = tsig::find(&signed).unwrap().unwrap();
                assert_eq!(found.record().name(), &name(key), "{key} {at}");
                assert_eq!(&tsig::without(&found), bare, "{key} {at}");
                let read = Message::parse(&signed).unwrap();
                assert_eq!(read.edns.as_ref().unwrap().version, 0, "{key} {at}");
                let room = plain.len() + 4 + trailer <= MAX_MESSAGE_LEN;
                assert_eq!(padding_of(bare).is_some(), room, "{key} {at}");
            }
            assert_eq!(
                sent.last().unwrap().as_ref().unwrap().len() + trailer,
                MAX_MESSAGE_LEN
            );
        }
    }

    /// A signed message with exactly the 4 octets of the option header left takes an empty
    /// padding option, and with its TSIG record it is 65,535 octets: a later message for both
    /// keys, and a first message for the key name in full. The first message of the key name that
    /// points into the question ends 11 octets short. The owner `x.test.` shares no name with the
    /// question, so no pointer moves the edge. Break: no room for the option header.
    #[test]
    fn a_signed_message_at_the_edge_of_the_option_header_fills_65535() {
        use crate::tsig::{self, Tsig};
        let first_owner = 12 + 17 + 8 + 10 + 19;
        let later_owner = 12 + 8 + 10 + 11;
        for (key, saved) in [("xfr.example.com.", 11), ("key.test.", 0)] {
            let record = Tsig::new(name(key), name("hmac-sha256."), 1_700_000_000, 300, 7)
                .unwrap()
                .with_mac(vec![0xab; 32]);
            let trailer = record.wire_len();
            let data = |fixed: usize| MAX_MESSAGE_LEN - trailer - 4 - fixed;
            let first = [opaque("x.test.", &zeros(data(first_owner)))];
            let later = [
                a("example.com.", 1),
                opaque("x.test.", &zeros(data(later_owner))),
            ];
            for (place, records, appended) in
                [(0, &first[..], trailer - saved), (1, &later[..], trailer)]
            {
                let messages = sent(records, 1, trailer, Some(padding(468, u16::MAX)));
                let bare = messages[place].as_ref().unwrap();
                assert_eq!(bare.len(), MAX_MESSAGE_LEN - trailer, "{key} {place}");
                assert_eq!(padding_of(bare), Some(0), "{key} {place}");
                let mut signed = bare.clone();
                tsig::append(&mut signed, &record).unwrap();
                assert_eq!(signed.len(), bare.len() + appended, "{key} {place}");
                assert_eq!(
                    signed.len(),
                    MAX_MESSAGE_LEN - (trailer - appended),
                    "{key}"
                );
                assert!(tsig::find(&signed).unwrap().is_some(), "{key} {place}");
            }
        }
    }

    /// Under a ceiling that the next block does not reach, each message pads to that block and
    /// not to the ceiling: blocks of 468 under 4,096, and of 128 under 512, at a small aim. Break:
    /// padding to the ceiling where the next block fits under it.
    #[test]
    fn a_message_pads_to_the_next_block_where_it_fits_under_the_ceiling() {
        let records: Vec<Record<'static>> = (0..60).map(|at| a("host.example.com.", at)).collect();
        for (block, ceiling) in [(468, 4096), (128, 512)] {
            let plain = sent(&records, 120, 0, None);
            let padded = sent(&records, 120, 0, Some(padding(block, ceiling)));
            assert!(padded.len() > 3, "{block}");
            for (plain, padded) in plain.iter().zip(&padded) {
                let (plain, padded) = (plain.as_ref().unwrap(), padded.as_ref().unwrap());
                let next = (plain.len() + 4).div_ceil(usize::from(block)) * usize::from(block);
                assert!(next < usize::from(ceiling), "{block}");
                assert_eq!(padded.len(), next, "{block}");
            }
        }
    }
}
