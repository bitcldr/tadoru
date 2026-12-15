//! [`Pack`]: the messages of one transfer, written from an iterator of records.

use core::iter::Peekable;

use crate::compress::NameOffsets;
use crate::message::MAX_MESSAGE_LEN;
use crate::{Edns, Expire, Flags, Header, MessageKind, Name, Opcode, Question, Record, RecordType};

/// The size a message of a transfer aims at. A pointer reaches offset 16,383, so every name of a
/// message within this size stays inside the reach of a pointer (RFC 1035 section 4.1.4). A record
/// alone past the aim can reach past 16,383, where the table of names records no target. 16,000
/// octets hold some hundreds of records, which makes the overhead of a message small (RFC 5936
/// section 2.2).
pub const TRANSFER_MESSAGE: usize = 16_000;

/// A record that no message of a transfer holds, even alone.
///
/// `len` is the octets of a message that holds the record alone with every name in full: the
/// header, the question and the OPT record where it is the first message, the record, and the
/// room that every message keeps for its TSIG record. It is past 65,535, the most a message holds
/// (RFC 1035 section 4.2.2).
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
///   the server, the DO bit of the query (RFC 3225 section 3), and no option of the query: only an
///   option of the response that the caller names, EDNS EXPIRE ([`Pack::with_expire`]).
/// - Each message has its own table of names, which compares labels with their case (RFC 5936
///   section 3.4). A record of a type that may not compress keeps its names in full.
/// - Every message keeps room at its end for a TSIG record of `trailer` octets, which the caller
///   appends after it (RFC 8945 section 5.3.1). The aim and the bound of 65,535 count that room.
///   A transfer of an unsigned query keeps none.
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
    /// The OPT record of the response, where the query carried one: the payload size of the server
    /// and the DO bit of the query, and the options that the caller names.
    edns: Option<Edns<'static>>,
    /// The OPT record of the first message, written once. Its length is the room that the first
    /// message keeps at its end.
    opt: Option<Vec<u8>>,
    /// The octets that every message keeps at its end for a TSIG record.
    trailer: usize,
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
        Self {
            id,
            flags,
            question,
            edns,
            opt,
            trailer,
            aim: TRANSFER_MESSAGE,
            records: records.peekable(),
            first: true,
            ended: false,
        }
    }

    /// The same messages, whose OPT record carries `expire` as its EDNS EXPIRE option, or none
    /// (RFC 7314 section 3): the value of the server, never an option of the query. A transfer
    /// whose query carried no OPT record has none to carry it, so this changes nothing there.
    /// The option goes where the OPT record goes, in the first message, and the first message
    /// keeps room for it. Call it before the first message.
    pub fn with_expire(self, expire: Option<Expire>) -> Self {
        let edns = self.edns.map(|edns| edns.with_expire(expire));
        let opt = edns.as_ref().and_then(written);
        Self { edns, opt, ..self }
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
        } + self.trailer;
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
    /// padding or its client subnet. The later messages carry no OPT record. A query with no OPT
    /// record gets none, and `None` writes no option. Break: build the OPT record of the response
    /// from the one of the query, and the padding and the subnet of the query come back.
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
            .with_aim(1)
            .map(|message| Message::parse(&message.unwrap()).unwrap().into_owned())
            .collect()
        };

        let carried = sent(Some(&query), Some(Expire::Seconds(3600)));
        assert_eq!(carried.len(), 3);
        let first = carried[0].edns.as_ref().unwrap();
        assert_eq!(first.expire(), Some(Expire::Seconds(3600)));
        assert!(first.dnssec_ok);
        assert_eq!(first.payload_size, 1232);
        assert_eq!(first.options().count(), 1, "{first:?}");
        for later in &carried[1..] {
            assert!(later.edns.is_none(), "{later:?}");
        }
        let records_sent: usize = carried.iter().map(|message| message.answers.len()).sum();
        assert_eq!(records_sent, 3);

        let none = sent(Some(&query), None);
        assert_eq!(none[0].edns.as_ref().unwrap().options().count(), 0);

        let no_opt = sent(None, Some(Expire::Seconds(3600)));
        assert!(no_opt.iter().all(|message| message.edns.is_none()));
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
}
