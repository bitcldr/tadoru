//! The tests of the pure parts of the DNS client. Every reply is written octet by octet here, not
//! by the writer of `dns-proto`, so a mistake that the writer and the reader share does not pass.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use dns_proto::{Class, IpNet, Message, Name, Opcode, Padded, ProtoError, RData, RecordType};
use tadoru_core::destination::{DnsListener, Refusal, Translation, Unsendable};
use tadoru_core::{
    AttemptTime, ClientEncryption, ClientQuestion, ClientTarget, PayloadSize, PeerName,
    PlainTransport, Transport, UrlPath,
};
use tokio::sync::watch;

use super::*;

const ALL: [Transport; 6] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
    Transport::Http3,
];
const STREAMS: [Transport; 5] = [
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
    Transport::Http3,
];

/// The question asked: `www.Example.com` A IN.
fn asked() -> ClientQuestion {
    ClientQuestion::new(
        Name::from_text("www.Example.com").unwrap(),
        RecordType::A,
        Class::IN,
    )
    .unwrap()
}

fn server() -> ClientServer {
    let target = ClientTarget::parse("192.0.2.53", None).unwrap();
    ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap()
}

fn query() -> ClientQuery {
    ClientQuery {
        question: asked(),
        server: server(),
        recursion: Recursion::Desired,
        checking_disabled: false,
        edns: Some(ClientEdns {
            payload_size: PayloadSize::DEFAULT,
            dnssec_ok: false,
        }),
        after_truncation: AfterTruncation::AskOverTcp,
        attempt_time: AttemptTime::DEFAULT,
    }
}

/// The server of the tests at 192.0.2.53, asked over `transport`.
fn server_over(transport: Transport) -> ClientServer {
    let text = match transport {
        Transport::Udp | Transport::Tcp => "192.0.2.53",
        Transport::Tls => "tls://dns.example (192.0.2.53)",
        Transport::Https => "https://dns.example/dns-query (192.0.2.53)",
        Transport::Quic => "quic://dns.example (192.0.2.53)",
        // The text of `h3://` is refused until 11.05 task 21c, so the target is built from the
        // entry that `forwarders` reads.
        Transport::Http3 => {
            let text = "h3://dns.example/dns-query (192.0.2.53)";
            let Ok(tadoru_core::Forwarder::Encrypted(entry)) = tadoru_core::Forwarder::parse(text)
            else {
                panic!("{text} reads as an entry");
            };
            let target = ClientTarget::Encrypted(tadoru_core::ClientEntry::from(entry));
            return ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap();
        }
    };
    let target = ClientTarget::parse(text, Some(transport)).unwrap();
    ClientServer::pinned(&target, "192.0.2.53".parse().unwrap()).unwrap()
}

/// The first query of `query`, with its server asked over `transport`.
fn sent_over(query: &ClientQuery, transport: Transport) -> Sent {
    let query = ClientQuery {
        server: server_over(transport),
        ..query.clone()
    };
    let sent = query.first().unwrap();
    assert_eq!(sent.transport(), transport);
    sent
}

/// QR, RD and RA: the flags of an ordinary reply.
const REPLY_FLAGS: u16 = 0x8180;
const TC: u16 = 0x0200;

/// The wire form of `text`, label by label, in the case it is written.
fn wire(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn question_octets(name: &[u8], qtype: u16, class: u16) -> Vec<u8> {
    let mut out = name.to_vec();
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out
}

/// A record with the TTL 300.
fn record_octets(owner: &[u8], rtype: u16, class: u16, data: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// An OPT record with the root as its owner.
fn opt_octets(payload_size: u16, options: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 41];
    out.extend_from_slice(&payload_size.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&(options.len() as u16).to_be_bytes());
    out.extend_from_slice(options);
    out
}

/// A message written by hand, part by part. The counts are those of the parts.
#[derive(Clone)]
struct Wire {
    id: u16,
    flags: u16,
    questions: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    authorities: Vec<Vec<u8>>,
    additionals: Vec<Vec<u8>>,
}

impl Wire {
    fn octets(&self) -> Vec<u8> {
        let mut out = self.id.to_be_bytes().to_vec();
        out.extend_from_slice(&self.flags.to_be_bytes());
        for section in [
            &self.questions,
            &self.answers,
            &self.authorities,
            &self.additionals,
        ] {
            out.extend_from_slice(&(section.len() as u16).to_be_bytes());
        }
        for part in self
            .questions
            .iter()
            .chain(&self.answers)
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            out.extend_from_slice(part);
        }
        out
    }
}

/// An answer of 192.0.2.1 to the question, in the case of the query, with the ID of `sent`.
fn reply_to(sent: &Sent) -> Wire {
    Wire {
        id: sent.id(),
        flags: REPLY_FLAGS,
        questions: vec![question_octets(&wire("www.Example.com"), 1, 1)],
        answers: vec![record_octets(&[0xc0, 0x0c], 1, 1, &[192, 0, 2, 1])],
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

fn judged(transport: Transport, change: impl FnOnce(&mut Wire)) -> Result<Answer, Broken> {
    let sent = sent_over(&query(), transport);
    let mut reply = reply_to(&sent);
    change(&mut reply);
    sent.judge(&reply.octets())
}

// The query.

/// The random ID of UDP, TCP and TLS takes many values: more than 40 in 64 draws, which a correct
/// generator fails far less than once in a billion runs.
#[test]
fn the_ids_of_the_plain_transports_are_random() {
    for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
        let ids: HashSet<u16> = (0..64)
            .map(|_| sent_over(&query(), transport).id())
            .collect();
        assert!(
            ids.len() > 40,
            "{transport:?}: {} distinct IDs in 64",
            ids.len()
        );
    }
}

/// The octets of the query of `query` with the ID 0x1234, written by hand.
fn query_octets(flags: [u8; 2], opt: Option<[u8; 4]>) -> Vec<u8> {
    let mut out = vec![
        0x12,
        0x34,
        flags[0],
        flags[1],
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        u8::from(opt.is_some()),
    ];
    out.extend_from_slice(b"\x03www\x07Example\x03com\x00\x00\x01\x00\x01");
    if let Some(head) = opt {
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&head[..2]);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&head[2..]);
        out.extend_from_slice(&[0, 0]);
    }
    out
}

fn written(query: &ClientQuery) -> Vec<u8> {
    let mut out = Vec::new();
    query.message(0x1234).write(&mut out).unwrap();
    out
}

/// RD, CD and DO are each the person's, AD and RA stay clear, the opcode is QUERY, and the name keeps
/// its case.
#[test]
fn the_query_carries_the_bits_the_person_asked_for() {
    for (recursion, checking_disabled, dnssec_ok) in [
        (Recursion::Desired, false, false),
        (Recursion::Clear, false, false),
        (Recursion::Clear, true, false),
        (Recursion::Clear, false, true),
        (Recursion::Desired, true, true),
    ] {
        let query = ClientQuery {
            recursion,
            checking_disabled,
            edns: Some(ClientEdns {
                payload_size: PayloadSize::new(4096).unwrap(),
                dnssec_ok,
            }),
            ..query()
        };
        let flags = [
            if recursion == Recursion::Desired {
                0x01
            } else {
                0
            },
            if checking_disabled { 0x10 } else { 0 },
        ];
        let opt = [0x10, 0x00, if dnssec_ok { 0x80 } else { 0 }, 0];
        assert_eq!(written(&query), query_octets(flags, Some(opt)));
    }
}

#[test]
fn a_query_without_edns_has_no_opt_record() {
    let query = ClientQuery {
        edns: None,
        ..query()
    };
    assert_eq!(written(&query), query_octets([0x01, 0], None));
    for transport in ALL {
        let sent = sent_over(&query, transport);
        assert_eq!(
            &sent.octets()[2..],
            &query_octets([0x01, 0], None)[2..],
            "{transport:?}"
        );
    }
}

/// A query of `www.Example.com` over UDP and TCP is the message alone, with no padding option.
#[test]
fn a_plain_query_is_not_padded() {
    for transport in [Transport::Udp, Transport::Tcp] {
        let sent = sent_over(&query(), transport);
        assert_eq!(sent.padding(), QueryPadding::Unpadded);
        assert_eq!(
            &sent.octets()[2..],
            &query_octets([0x01, 0], Some([0x04, 0xd0, 0, 0]))[2..]
        );
    }
}

/// Over DoH, on both versions, and DoQ the query goes with the ID 0 (RFC 8484 section 4.1, RFC 9250
/// section 4.2.1). Break: the random ID of TCP for HTTP/3.
#[test]
fn the_queries_of_doh_and_doq_carry_the_id_zero() {
    for transport in [Transport::Https, Transport::Quic, Transport::Http3] {
        let sent = sent_over(&query(), transport);
        assert_eq!(sent.id(), 0, "{transport:?}");
        assert_eq!(&sent.octets()[..2], &[0, 0], "{transport:?}");
    }
}

/// A query of a name of `length` octets in its wire form, with EDNS.
fn of_name(length: usize) -> ClientQuery {
    // A label of 63 and one of what is left: 1 + 63 + 1 + rest + 1.
    let rest = length - 66;
    let text = format!("{}.{}", "a".repeat(63), "b".repeat(rest));
    let question =
        ClientQuestion::new(Name::from_text(&text).unwrap(), RecordType::A, Class::IN).unwrap();
    ClientQuery {
        question,
        ..query()
    }
}

/// With EDNS over DoT, DoH and DoQ, the query is padded to a block of 128 (RFC 8467 section 4.1).
/// The option has a header of four octets: a query of 124 octets takes it with no padding octet and
/// ends at 128, and one of 125 goes to 256 (review DC-P-003).
#[test]
fn an_encrypted_query_with_edns_is_padded_to_128_octets() {
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        // 12 + 97 + 4 + 11 = 124 octets before the padding.
        let sent = sent_over(&of_name(97), transport);
        assert_eq!(sent.padding(), QueryPadding::Block);
        assert_eq!(sent.octets().len(), 128, "{transport:?}");
        // The data of the OPT record: one option, code 12, of no octet.
        assert_eq!(&sent.octets()[122..], &[0, 4, 0, 12, 0, 0]);

        let sent = sent_over(&of_name(98), transport);
        assert_eq!(sent.octets().len(), 256, "{transport:?}");
        // At 125, the option: code 12, and 256 - 125 - 4 = 127 octets of zero.
        assert_eq!(&sent.octets()[123..129], &[0, 131, 0, 12, 0, 127]);
        assert!(sent.octets()[129..].iter().all(|octet| *octet == 0));
    }
}

/// Without EDNS the query gains no OPT record to pad. DoQ then asks its packets to be padded
/// (RFC 9250 section 5.4, decision 494), and DoT and DoH go unpadded.
#[test]
fn an_encrypted_query_without_edns_keeps_its_message() {
    let query = ClientQuery {
        edns: None,
        ..of_name(97)
    };
    for (transport, padding) in [
        (Transport::Tls, QueryPadding::Unpadded),
        (Transport::Https, QueryPadding::Unpadded),
        (Transport::Quic, QueryPadding::QuicPackets),
    ] {
        let sent = sent_over(&query, transport);
        assert_eq!(sent.padding(), padding, "{transport:?}");
        assert_eq!(sent.octets().len(), 12 + 97 + 4);
        assert_eq!(&sent.octets()[10..12], &[0, 0], "no OPT record");
    }
}

// The server.

/// A server takes an address of its target alone, keeps the port, the name of the certificate and
/// the path of DoH, and a host name takes any address.
#[test]
fn a_server_is_pinned_to_an_address_of_its_target() {
    let ip = |text: &str| -> IpAddr { text.parse().unwrap() };
    let plain = ClientTarget::parse("192.0.2.53:5353", Some(Transport::Tcp)).unwrap();
    let pinned = ClientServer::pinned(&plain, ip("192.0.2.53")).unwrap();
    assert_eq!(
        pinned.address(),
        "192.0.2.53:5353".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        pinned.protocol(),
        &ClientProtocol::Plain(PlainTransport::Tcp)
    );
    assert_eq!(
        ClientServer::pinned(&plain, ip("192.0.2.54")),
        Err(Unlisted(ip("192.0.2.54")))
    );

    let entry = ClientTarget::parse("tls://dns.example (192.0.2.1, 2001:db8::2)", None).unwrap();
    let pinned = ClientServer::pinned(&entry, ip("2001:db8::2")).unwrap();
    assert_eq!(
        pinned.address(),
        "[2001:db8::2]:853".parse::<SocketAddr>().unwrap()
    );
    let ClientProtocol::Encrypted { name, protocol } = pinned.protocol() else {
        panic!("{pinned:?}");
    };
    assert_eq!(name, &PeerName::parse("dns.example").unwrap());
    assert_eq!(protocol, &ClientEncryption::Tls);
    assert_eq!(pinned.protocol().transport(), Transport::Tls);
    assert_eq!(
        ClientServer::pinned(&entry, ip("192.0.2.9")),
        Err(Unlisted(ip("192.0.2.9")))
    );

    let named = ClientTarget::parse("https://dns.example/dns-query", None).unwrap();
    let pinned = ClientServer::pinned(&named, ip("198.51.100.7")).unwrap();
    assert_eq!(
        pinned.address(),
        "198.51.100.7:443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        pinned.protocol(),
        &ClientProtocol::Encrypted {
            name: PeerName::parse("dns.example").unwrap(),
            protocol: ClientEncryption::Https {
                path: UrlPath::parse("/dns-query").unwrap()
            },
        }
    );
}

/// The first query goes over the transport of the server, and keeps the question.
#[test]
fn the_first_query_goes_over_the_transport_of_the_server() {
    for transport in ALL {
        let query = ClientQuery {
            server: server_over(transport),
            ..query()
        };
        let sent = query.first().unwrap();
        assert_eq!(sent.transport(), transport);
        assert_eq!(sent.question(), &asked());
    }
}

/// Only a query to a server over UDP that asks again after TC has a retry over TCP, and the retry
/// carries no padding and an ID of its own draw.
#[test]
fn only_a_udp_query_that_asks_again_has_a_retry_over_tcp() {
    let retry = query().retry_over_tcp().unwrap().unwrap();
    assert_eq!(retry.transport(), Transport::Tcp);
    assert_eq!(retry.padding(), QueryPadding::Unpadded);
    assert_eq!(retry.question(), &asked());
    let keep = ClientQuery {
        after_truncation: AfterTruncation::Keep,
        ..query()
    };
    assert!(keep.retry_over_tcp().is_none());
    for transport in STREAMS {
        let query = ClientQuery {
            server: server_over(transport),
            ..query()
        };
        assert!(query.retry_over_tcp().is_none(), "{transport:?}");
    }
}

/// A query that was to be padded and that the writer did not pad is refused (review DC-A-008).
#[test]
fn a_query_that_the_writer_did_not_pad_is_refused() {
    assert_eq!(padded(Padded::Yes), Ok(()));
    for exit in [
        Padded::NotRequested,
        Padded::NoOptRecord,
        Padded::NoRoom,
        Padded::Missed,
        Padded::BelowZero,
        Padded::Overflow,
    ] {
        assert_eq!(padded(exit), Err(Unsent::Unpadded(exit)));
    }
}

// The rules of a reply.

/// A reply that keeps every rule answers over each transport, with its octets as they came.
#[test]
fn a_reply_that_keeps_every_rule_answers_with_its_octets() {
    for transport in ALL {
        let sent = sent_over(&query(), transport);
        let octets = reply_to(&sent).octets();
        let answer = sent.judge(&octets).unwrap();
        assert_eq!(answer.octets(), &octets[..], "{transport:?}");
        assert!(!answer.truncated());
    }
}

#[test]
fn a_reply_with_qr_clear_is_not_an_answer() {
    for transport in ALL {
        let verdict = judged(transport, |reply| reply.flags &= !0x8000);
        assert_eq!(verdict, Err(Broken::NotResponse), "{transport:?}");
    }
}

#[test]
fn a_reply_of_another_opcode_is_not_an_answer() {
    for code in [2u8, 4, 5, 15] {
        let verdict = judged(Transport::Udp, |reply| reply.flags |= u16::from(code) << 11);
        assert_eq!(
            verdict,
            Err(Broken::Opcode(Opcode::new(code).unwrap())),
            "{code}"
        );
    }
}

/// Two questions are refused everywhere. No question is refused over UDP, where only the question
/// ties a datagram to the query, and taken on a stream, where the ID or the stream does (decision
/// 493), such as a FORMERR with no question.
#[test]
fn a_reply_with_no_question_answers_on_a_stream_alone() {
    let formerr = |reply: &mut Wire| {
        reply.flags = 0x8001;
        reply.questions.clear();
        reply.answers.clear();
    };
    assert_eq!(judged(Transport::Udp, formerr), Err(Broken::Questions(0)));
    for transport in STREAMS {
        let sent = sent_over(&query(), transport);
        let mut reply = reply_to(&sent);
        formerr(&mut reply);
        let octets = reply.octets();
        assert_eq!(
            sent.judge(&octets).unwrap().octets(),
            &octets[..],
            "{transport:?}"
        );
        // The ID still ties it, and the message still reads.
        reply.id ^= 1;
        assert!(matches!(
            sent.judge(&reply.octets()),
            Err(Broken::Id { .. })
        ));
        reply.id ^= 1;
        let mut cut = reply.octets();
        cut.push(0);
        assert!(matches!(
            sent.judge(&cut),
            Err(Broken::Unreadable(ProtoError::TrailingBytes { .. }))
        ));
    }
    for transport in ALL {
        let verdict = judged(transport, |reply| {
            let again = reply.questions[0].clone();
            reply.questions.push(again);
        });
        assert_eq!(verdict, Err(Broken::Questions(2)), "{transport:?}");
    }
}

#[test]
fn a_reply_to_another_type_another_class_or_another_name_is_not_an_answer() {
    let name = wire("www.Example.com");
    assert_eq!(
        judged(Transport::Udp, |reply| reply.questions[0] =
            question_octets(&name, 28, 1)),
        Err(Broken::QuestionType(RecordType::AAAA))
    );
    assert_eq!(
        judged(Transport::Udp, |reply| reply.questions[0] =
            question_octets(&name, 1, 3)),
        Err(Broken::QuestionClass(Class::CH))
    );
    assert_eq!(
        judged(Transport::Udp, |reply| {
            reply.questions[0] = question_octets(&wire("ww.Example.com"), 1, 1);
        }),
        Err(Broken::QuestionName)
    );
}

/// The name is compared without case, and the octets keep the case of the server: nothing writes the
/// case of the query over them (review DC-P-009).
#[test]
fn a_reply_in_another_case_answers_and_keeps_the_case_of_the_server() {
    for spelling in ["WWW.EXAMPLE.COM", "www.example.com", "wWw.eXaMpLe.CoM"] {
        let sent = sent_over(&query(), Transport::Udp);
        let mut reply = reply_to(&sent);
        reply.questions[0] = question_octets(&wire(spelling), 1, 1);
        let octets = reply.octets();
        let answer = sent.judge(&octets).unwrap();
        assert_eq!(
            &answer.octets()[13..16],
            &spelling.as_bytes()[..3],
            "{spelling}"
        );
        assert_eq!(answer.octets(), &octets[..]);
    }
}

/// Over UDP, TCP and TLS the reply carries the random ID of its query, and any other is refused.
#[test]
fn the_id_of_a_plain_reply_is_the_id_of_its_query() {
    for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
        let sent = sent_over(&query(), transport);
        let mut reply = reply_to(&sent);
        let octets = reply.octets();
        assert_eq!(sent.judge(&octets).unwrap().octets(), &octets[..]);
        let other = sent.id().wrapping_add(1);
        reply.id = other;
        assert_eq!(
            sent.judge(&reply.octets()),
            Err(Broken::Id {
                sent: sent.id(),
                got: other
            }),
            "{transport:?}"
        );
    }
}

/// Over DoH and DoQ the reply must carry the ID 0 of its query.
#[test]
fn the_id_of_a_doh_or_doq_reply_is_zero() {
    for transport in [Transport::Https, Transport::Quic] {
        let sent = sent_over(&query(), transport);
        let mut reply = reply_to(&sent);
        reply.id = 0;
        let octets = reply.octets();
        assert_eq!(sent.judge(&octets).unwrap().octets(), &octets[..]);
        reply.id = 0x1234;
        assert_eq!(
            sent.judge(&reply.octets()),
            Err(Broken::Id {
                sent: 0,
                got: 0x1234
            })
        );
    }
}

/// NXDOMAIN, SERVFAIL, REFUSED and FORMERR answer, and so does BADVERS, whose upper bits come in the
/// OPT record.
#[test]
fn any_response_code_answers() {
    for code in [3u16, 2, 5, 1] {
        let answer = judged(Transport::Udp, |reply| reply.flags |= code).unwrap();
        assert_eq!(u16::from(answer.octets()[3] & 0x0f), code);
    }
    let badvers = judged(Transport::Udp, |reply| {
        let mut opt = opt_octets(1232, &[]);
        opt[5] = 1;
        reply.additionals.push(opt);
    })
    .unwrap();
    assert_eq!(
        Message::parse(badvers.octets()).unwrap().rcode().value(),
        16
    );
}

/// TC answers over UDP and says so, and over a stream it is shown as the server sent it.
#[test]
fn a_reply_with_tc_answers_and_says_so() {
    for transport in ALL {
        let answer = judged(transport, |reply| reply.flags |= TC).unwrap();
        assert!(answer.truncated(), "{transport:?}");
    }
}

/// A reply padded with a record of an unknown type of `fill` octets of data, so the whole reply has
/// `length` octets.
fn of_length(sent: &Sent, length: usize) -> Vec<u8> {
    let mut reply = reply_to(sent);
    let base = reply.octets().len() + 11;
    reply
        .additionals
        .push(record_octets(&[0], 999, 1, &vec![7; length - base]));
    let octets = reply.octets();
    assert_eq!(octets.len(), length);
    octets
}

/// A datagram of 4097 octets is refused before it is read, and one of 4096 answers. On a stream the
/// bound is 65535.
#[test]
fn a_reply_past_the_bound_of_its_transport_is_never_read() {
    let udp = sent_over(&query(), Transport::Udp);
    assert_eq!(
        udp.judge(&of_length(&udp, 4096)).unwrap().octets().len(),
        4096
    );
    assert_eq!(
        udp.judge(&of_length(&udp, 4097)),
        Err(Broken::TooLong {
            length: 4097,
            most: 4096
        })
    );
    for transport in STREAMS {
        let sent = sent_over(&query(), transport);
        for length in [4097, 65535] {
            let answer = sent.judge(&of_length(&sent, length)).unwrap();
            assert_eq!(answer.octets().len(), length, "{transport:?}");
        }
        let mut past = of_length(&sent, 65535);
        past.push(0);
        assert_eq!(
            sent.judge(&past),
            Err(Broken::TooLong {
                length: 65536,
                most: 65535
            })
        );
    }
}

/// The first rule broken is the verdict, in the order of the rules (review DC-P-005).
#[test]
fn the_first_rule_broken_is_the_verdict() {
    let sent = sent_over(&query(), Transport::Udp);
    // Too long with a wrong ID: the length, which is read first.
    let mut long = of_length(&sent, 4097);
    long[0] ^= 0xff;
    assert!(matches!(sent.judge(&long), Err(Broken::TooLong { .. })));
    // A wrong ID with a question that does not read: the ID.
    let mut cut = reply_to(&sent);
    cut.questions[0].truncate(5);
    cut.answers.clear();
    let mut wrong = cut.clone();
    wrong.id ^= 1;
    assert!(matches!(
        sent.judge(&wrong.octets()),
        Err(Broken::Id { .. })
    ));
    // A header that keeps its rules, with a question that does not read.
    assert!(matches!(
        sent.judge(&cut.octets()),
        Err(Broken::QuestionUnreadable(_))
    ));
    // Eleven octets: no header.
    assert!(matches!(
        sent.judge(&cut.octets()[..11]),
        Err(Broken::NoHeader(ProtoError::UnexpectedEnd { .. }))
    ));
    // QR clear with another opcode: QR.
    let verdict = judged(Transport::Udp, |reply| reply.flags = 0x2000);
    assert_eq!(verdict, Err(Broken::NotResponse));
    // Another type and another class: the type.
    let verdict = judged(Transport::Udp, |reply| {
        reply.questions[0] = question_octets(&wire("x"), 28, 3);
    });
    assert_eq!(verdict, Err(Broken::QuestionType(RecordType::AAAA)));
}

/// The header is 12 octets and the question `www.Example.com` A IN 21, so the answer starts at 33.
#[test]
fn a_message_that_does_not_read_as_a_whole_is_not_an_answer() {
    // OPT in the answer section.
    let verdict = judged(Transport::Tcp, |reply| {
        reply.answers = vec![opt_octets(1232, &[])]
    });
    assert_eq!(
        verdict,
        Err(Broken::Unreadable(ProtoError::MisplacedOptRecord {
            offset: 33
        }))
    );
    // A record whose data is cut short: four octets named and two there, at 33 + 2 + 10.
    let verdict = judged(Transport::Tcp, |reply| {
        let mut record = record_octets(&[0xc0, 0x0c], 1, 1, &[192, 0, 2, 1]);
        record.truncate(record.len() - 2);
        reply.answers = vec![record];
    });
    assert_eq!(
        verdict,
        Err(Broken::Unreadable(ProtoError::UnexpectedEnd {
            offset: 45,
            needed: 4,
            available: 2
        }))
    );
    // Two OPT records: the second, after the answer of 16 octets.
    let verdict = judged(Transport::Tcp, |reply| {
        reply.additionals = vec![opt_octets(1232, &[]), opt_octets(1232, &[])];
    });
    assert_eq!(
        verdict,
        Err(Broken::Unreadable(ProtoError::MultipleOptRecords {
            offset: 60
        }))
    );
    // One octet past the last section.
    let sent = sent_over(&query(), Transport::Tcp);
    let mut octets = reply_to(&sent).octets();
    octets.push(0);
    assert_eq!(
        sent.judge(&octets),
        Err(Broken::Unreadable(ProtoError::TrailingBytes {
            offset: 49,
            len: 1
        }))
    );
    // An A record of class IN with three octets of data.
    let verdict = judged(Transport::Tcp, |reply| {
        reply.answers = vec![record_octets(&[0xc0, 0x0c], 1, 1, &[1, 2, 3])];
    });
    assert!(matches!(verdict, Err(Broken::Unreadable(_))));
}

/// The question of CH A of `foo`, and a reply with one answer whose data is `data`.
fn chaos(data: &[u8]) -> (Sent, Vec<u8>) {
    let question =
        ClientQuestion::new(Name::from_text("foo").unwrap(), RecordType::A, Class::CH).unwrap();
    let query = ClientQuery {
        question,
        ..query()
    };
    let sent = sent_over(&query, Transport::Udp);
    let reply = Wire {
        id: sent.id(),
        flags: REPLY_FLAGS,
        questions: vec![question_octets(&wire("foo"), 1, 3)],
        answers: vec![record_octets(&[0xc0, 0x0c], 1, 3, data)],
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    (sent, reply.octets())
}

/// A CH A holds a name and 16 bits, which `dns-proto` reads as an IPv4 address of four octets. Its
/// data is kept as octets and not read by its type (decision 495, review DC-P-001), in its plain
/// form and in a compressed one. `Message::parse` is the control: it refuses the plain one and reads
/// the compressed one as IPv4.
#[test]
fn a_chaos_a_record_answers_with_its_data_unread() {
    let (sent, plain) = chaos(&[3, b'f', b'o', b'o', 0, 0, 1]);
    assert!(Message::parse(&plain).is_err());
    assert_eq!(sent.judge(&plain).unwrap().octets(), &plain[..]);

    let (sent, compressed) = chaos(&[0xc0, 0x0c, 0, 1]);
    let read = Message::parse(&compressed).unwrap();
    assert!(matches!(read.answers[0].rdata, RData::A(_)));
    assert_eq!(sent.judge(&compressed).unwrap().octets(), &compressed[..]);

    // Any data outside class IN, even what reads as no type at all.
    let (sent, junk) = chaos(&[0xff, 0xff, 0xff]);
    assert_eq!(sent.judge(&junk).unwrap().octets(), &junk[..]);
}

/// The text of a broken rule names no octet of the reply, such as the name of its question.
#[test]
fn a_broken_rule_names_no_octet_of_the_reply() {
    let verdict = judged(Transport::Udp, |reply| {
        reply.questions[0] = question_octets(&wire("zzevilzz.example"), 1, 1);
    });
    let broken = verdict.unwrap_err();
    assert_eq!(broken, Broken::QuestionName);
    assert!(!broken.to_string().contains("zzevilzz"));
}

/// A reply to CH A of `foo` with `record` as the one record of the section `section`: 0 the
/// answer, 1 the authority, 2 the additional section. The record starts at 21 and its data, after an
/// owner of two octets, at 33.
fn chaos_with(section: usize, record: Vec<u8>) -> (Sent, Vec<u8>) {
    let (sent, _) = chaos(&[]);
    let mut reply = Wire {
        id: sent.id(),
        flags: REPLY_FLAGS,
        questions: vec![question_octets(&wire("foo"), 1, 3)],
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    };
    [
        &mut reply.answers,
        &mut reply.authorities,
        &mut reply.additionals,
    ][section]
        .push(record);
    (sent, reply.octets())
}

/// A record of a question type, 251 to 255, is refused in every section and every class, where its
/// data is not read (review DC-001). A CH A and a CH record of an unknown type are the controls.
#[test]
fn a_record_of_a_question_type_is_refused_in_every_class() {
    for section in 0..3 {
        for value in 251..=255u16 {
            for class in [3, 1] {
                let (sent, octets) =
                    chaos_with(section, record_octets(&[0xc0, 0x0c], value, class, &[]));
                assert_eq!(
                    sent.judge(&octets),
                    Err(Broken::Unreadable(ProtoError::QuestionOnlyRecordType {
                        offset: 33,
                        rtype: RecordType::new(value),
                    })),
                    "{section} {value} {class}"
                );
            }
        }
        for (value, data) in [
            (1u16, &[3, b'f', b'o', b'o', 0, 0, 1][..]),
            (999, &[1, 2][..]),
        ] {
            let (sent, octets) = chaos_with(section, record_octets(&[0xc0, 0x0c], value, 3, data));
            assert_eq!(
                sent.judge(&octets).unwrap().octets(),
                &octets[..],
                "{section} {value}"
            );
        }
    }
}

/// A reply over DoQ with the option of TCP keepalive (code 11) breaks a rule, with a question and
/// without one (RFC 9250 sections 4.3.3 and 5.5.2, review DC-002). Over TCP and UDP the same reply
/// answers, and over DoQ a reply with another option answers.
#[test]
fn a_doq_reply_with_tcp_keepalive_breaks_a_rule() {
    let keepalive = opt_octets(1232, &[0, 11, 0, 2, 0, 1]);
    let with = |transport: Transport, question: bool, opt: &[u8]| {
        let sent = sent_over(&query(), transport);
        let mut reply = reply_to(&sent);
        if !question {
            reply.flags = 0x8001;
            reply.questions.clear();
            reply.answers.clear();
        }
        reply.additionals.push(opt.to_vec());
        let octets = reply.octets();
        (sent.judge(&octets), octets)
    };
    for question in [true, false] {
        let (verdict, _) = with(Transport::Quic, question, &keepalive);
        assert_eq!(verdict, Err(Broken::Keepalive), "{question}");
    }
    for transport in [Transport::Tcp, Transport::Udp] {
        let (verdict, octets) = with(transport, true, &keepalive);
        assert_eq!(verdict.unwrap().octets(), &octets[..], "{transport:?}");
    }
    let (verdict, octets) = with(Transport::Quic, true, &opt_octets(1232, &[0, 12, 0, 1, 0]));
    assert_eq!(verdict.unwrap().octets(), &octets[..]);
}

/// A reply over `transport` to CH A of `foo` whose one answer is a CH NS of `data`, with
/// `additionals` in the additional section. The data of the NS starts at 33.
fn chaos_ns(transport: Transport, data: &[u8], additionals: Vec<Vec<u8>>) -> (Sent, Wire) {
    let question =
        ClientQuestion::new(Name::from_text("foo").unwrap(), RecordType::A, Class::CH).unwrap();
    let query = ClientQuery {
        question,
        ..query()
    };
    let sent = sent_over(&query, transport);
    let reply = Wire {
        id: sent.id(),
        flags: REPLY_FLAGS,
        questions: vec![question_octets(&wire("foo"), 1, 3)],
        answers: vec![record_octets(&[0xc0, 0x0c], 2, 3, data)],
        authorities: Vec::new(),
        additionals,
    };
    (sent, reply)
}

/// A CH NS whose name is a pointer to the question answers over every transport, and the octets of
/// the answer stay as the server wrote them, the pointer included. Its name is read in class CH too:
/// a label or half a pointer that runs past the data of the record, and a pointer that points
/// forward, are `Unreadable` with the error of `dns-proto` (11.03 task 11b, review MP11-P-006).
#[test]
fn a_chaos_ns_answers_where_its_name_reads() {
    for transport in ALL {
        let (sent, reply) = chaos_ns(transport, &[0xc0, 0x0c], Vec::new());
        let octets = reply.octets();
        assert_eq!(
            sent.judge(&octets).unwrap().octets(),
            &octets[..],
            "{transport:?}"
        );
    }
    for (data, error) in [
        (
            &[3, b'a', b'b'][..],
            ProtoError::UnexpectedEnd {
                offset: 33,
                needed: 4,
                available: 3,
            },
        ),
        (
            &[1, b'a', 0xc0][..],
            ProtoError::UnexpectedEnd {
                offset: 35,
                needed: 2,
                available: 1,
            },
        ),
        (
            &[0xc0, 0xff][..],
            ProtoError::ForwardPointer {
                offset: 33,
                target: 255,
            },
        ),
    ] {
        let (sent, reply) = chaos_ns(Transport::Udp, data, Vec::new());
        assert_eq!(
            sent.judge(&reply.octets()),
            Err(Broken::Unreadable(error)),
            "{data:02x?}"
        );
    }
}

/// The rules keep their order with a CH NS that does not read: a wrong ID comes first, and over DoQ
/// a message that does not read comes before the option of TCP keepalive. Over DoQ, a CH NS that
/// reads, with that option, breaks the rule of keepalive.
#[test]
fn the_rules_keep_their_order_with_a_chaos_ns() {
    let forward = [0xc0, 0xff];
    let (sent, mut reply) = chaos_ns(Transport::Udp, &forward, Vec::new());
    let got = sent.id().wrapping_add(1);
    reply.id = got;
    assert_eq!(
        sent.judge(&reply.octets()),
        Err(Broken::Id {
            sent: sent.id(),
            got
        })
    );
    let keepalive = opt_octets(1232, &[0, 11, 0, 2, 0, 1]);
    let (sent, reply) = chaos_ns(Transport::Quic, &forward, vec![keepalive.clone()]);
    assert_eq!(
        sent.judge(&reply.octets()),
        Err(Broken::Unreadable(ProtoError::ForwardPointer {
            offset: 33,
            target: 255
        }))
    );
    let (sent, reply) = chaos_ns(Transport::Quic, &[0xc0, 0x0c], vec![keepalive]);
    assert_eq!(sent.judge(&reply.octets()), Err(Broken::Keepalive));
}

/// The rule of a length field names both lengths, for the attempt over DoQ (task 9).
#[test]
fn the_framing_rule_names_both_lengths() {
    let text = Broken::Framing {
        declared: 40,
        got: 38,
    }
    .to_string();
    assert_eq!(
        text,
        "the length field names 40 octets, and the stream held 38"
    );
}

// The gate.

fn listeners(list: &[(&str, Transport)]) -> watch::Receiver<Arc<[DnsListener]>> {
    let list: Vec<DnsListener> = list
        .iter()
        .map(|(address, transport)| DnsListener {
            address: address.parse().unwrap(),
            transport: *transport,
        })
        .collect();
    watch::channel(Arc::from(list)).1
}

#[test]
fn the_local_gate_takes_any_address() {
    for target in ["127.0.0.1:22", "169.254.169.254:53", "[::1]:53"] {
        assert_eq!(
            Gate::Local.check(target.parse().unwrap(), Transport::Tcp),
            Ok(())
        );
    }
}

/// A listener of this server on loopback makes its own transport pass, and no other.
#[test]
fn the_route_gate_takes_a_listener_for_its_own_transport_alone() {
    let bound = listeners(&[("127.0.0.1:5353", Transport::Udp)]);
    let gate = Gate::Route {
        listeners: &bound,
        nat64: &[],
    };
    let target = "127.0.0.1:5353".parse().unwrap();
    assert_eq!(gate.check(target, Transport::Udp), Ok(()));
    assert_eq!(
        gate.check(target, Transport::Tcp),
        Err(Refusal::Address(Unsendable::Loopback))
    );
    assert_eq!(
        gate.check("127.0.0.1:22".parse().unwrap(), Transport::Udp),
        Err(Refusal::Address(Unsendable::Loopback))
    );
}

/// The gate reads the list of now: after the reconciler publishes the close of a listener, the next
/// check refuses its address (review DC-C-002).
#[test]
fn the_route_gate_reads_the_listeners_of_now() {
    let (publish, bound) = watch::channel::<Arc<[DnsListener]>>(Arc::from(vec![DnsListener {
        address: "127.0.0.1:5353".parse().unwrap(),
        transport: Transport::Tcp,
    }]));
    let gate = Gate::Route {
        listeners: &bound,
        nat64: &[],
    };
    let target = "127.0.0.1:5353".parse().unwrap();
    assert_eq!(gate.check(target, Transport::Tcp), Ok(()));
    publish.send_replace(Arc::from(Vec::new()));
    assert_eq!(
        gate.check(target, Transport::Tcp),
        Err(Refusal::Address(Unsendable::Loopback))
    );
}

/// The gate passes the prefixes of `rebind_nat64` to the rule: an address that one of them makes
/// carry 127.0.0.1 is refused with the prefix, and taken without it.
#[test]
fn the_route_gate_reads_the_nat64_prefixes() {
    let bound = listeners(&[]);
    let prefix = IpNet::parse("2a00:1450:64::/96").unwrap();
    let target = "[2a00:1450:64::7f00:1]:53".parse().unwrap();
    let with = Gate::Route {
        listeners: &bound,
        nat64: &[prefix],
    };
    assert_eq!(
        with.check(target, Transport::Udp),
        Err(Refusal::Carried {
            form: Translation::Configured(prefix),
            carried: "127.0.0.1".parse().unwrap(),
            why: Unsendable::Loopback,
        })
    );
    let without = Gate::Route {
        listeners: &bound,
        nat64: &[],
    };
    assert_eq!(without.check(target, Transport::Udp), Ok(()));
}

// Property tests.

/// A generator of the property tests, xorshift, so each seed gives one run.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        (self.next() >> 11) % bound
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }

    fn octet(&mut self) -> u8 {
        self.below(256) as u8
    }
}

/// The name of the question in a drawn case.
fn drawn_case(draws: &mut Draws, text: &str) -> String {
    text.chars()
        .map(|letter| match draws.chance(2) {
            true => letter.to_ascii_uppercase(),
            false => letter.to_ascii_lowercase(),
        })
        .collect()
}

/// What a drawn reply breaks, decided from its parts alone, in the order of the Design.
fn oracle(
    transport: Transport,
    length: usize,
    id: (u16, u16),
    flags: u16,
    questions: &[(String, u16, u16)],
    trailing: bool,
) -> &'static str {
    let most = if transport == Transport::Udp {
        4096
    } else {
        65535
    };
    if length > most {
        return "too-long";
    }
    if id.0 != id.1 {
        return "id";
    }
    if flags & 0x8000 == 0 {
        return "not-response";
    }
    if (flags >> 11) & 0xf != 0 {
        return "opcode";
    }
    match questions {
        [] if transport != Transport::Udp => {}
        [(name, qtype, class)] => {
            if *qtype != 1 {
                return "question-type";
            }
            if *class != 1 {
                return "question-class";
            }
            if !name.eq_ignore_ascii_case("www.example.com") {
                return "question-name";
            }
        }
        _ => return "questions",
    }
    match trailing {
        true => "unreadable",
        false => "answered",
    }
}

fn kind(verdict: &Result<Answer, Broken>) -> &'static str {
    match verdict {
        Ok(_) => "answered",
        Err(Broken::TooLong { .. }) => "too-long",
        Err(Broken::NoHeader(_)) => "no-header",
        Err(Broken::Id { .. }) => "id",
        Err(Broken::NotResponse) => "not-response",
        Err(Broken::Opcode(_)) => "opcode",
        Err(Broken::Questions(_)) => "questions",
        Err(Broken::QuestionUnreadable(_)) => "question-unreadable",
        Err(Broken::QuestionType(_)) => "question-type",
        Err(Broken::QuestionClass(_)) => "question-class",
        Err(Broken::QuestionName) => "question-name",
        Err(Broken::Unreadable(_)) => "unreadable",
        Err(Broken::Keepalive) => "keepalive",
        Err(Broken::Framing { .. }) => "framing",
        Err(Broken::Stopped { .. }) => "stopped",
        Err(Broken::Http(_)) => "http",
        Err(Broken::Http3(_)) => "http3",
        Err(Broken::Closed { .. }) => "closed",
    }
}

/// Replies drawn from their parts, each part right or wrong by chance, and the lengths around 4096
/// and 65535 at times. The verdict is the one that the oracle gives from the parts, accepted octets
/// come back octet for octet, and no text of a broken rule holds the label `zzevilzz` of a drawn name
/// (reviews DC-P-005 and DC-P-006).
#[test]
fn judge_agrees_with_an_oracle_of_the_rules() {
    let mut draws = Draws(0x9e37_79b9_7f4a_7c15);
    let mut seen: HashSet<&'static str> = HashSet::new();
    let template = query();
    for _ in 0..20_000 {
        let transport = ALL[draws.below(6) as usize];
        let sent = sent_over(&template, transport);
        let id = match draws.chance(8) {
            true => sent.id() ^ (1 + draws.below(0xfffe) as u16),
            false => sent.id(),
        };
        let mut flags =
            REPLY_FLAGS | (draws.below(16) as u16) | if draws.chance(4) { TC } else { 0 };
        if draws.chance(8) {
            flags &= !0x8000;
        }
        if draws.chance(8) {
            flags |= [1u16, 2, 4, 5, 15][draws.below(5) as usize] << 11;
        }
        let count = match draws.below(10) {
            0 => 0,
            1 => 2,
            _ => 1,
        };
        let questions: Vec<(String, u16, u16)> = (0..count)
            .map(|_| {
                let name = match draws.chance(8) {
                    true => drawn_case(&mut draws, "zzevilzz.example.com"),
                    false => drawn_case(&mut draws, "www.example.com"),
                };
                let qtype = if draws.chance(8) { 28 } else { 1 };
                let class = if draws.chance(8) { 3 } else { 1 };
                (name, qtype, class)
            })
            .collect();
        let mut reply = Wire {
            id,
            flags,
            questions: questions
                .iter()
                .map(|(name, qtype, class)| question_octets(&wire(name), *qtype, *class))
                .collect(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        match draws.below(3) {
            0 => reply
                .answers
                .push(record_octets(&wire("x"), 1, 1, &[192, 0, 2, 1])),
            1 => reply
                .answers
                .push(record_octets(&wire("x"), 1, 3, &[3, b'x', 0, 0, 1])),
            _ => {}
        }
        if draws.chance(4) {
            reply.additionals.push(opt_octets(1232, &[]));
        }
        if draws.chance(40) {
            let near = if draws.chance(2) { 4096 } else { 65535 };
            let target = near - 1 + draws.below(3) as usize;
            let base = reply.octets().len() + 11;
            reply
                .authorities
                .push(record_octets(&[0], 999, 1, &vec![0; target - base]));
        }
        let trailing = draws.chance(10);
        let mut octets = reply.octets();
        if trailing {
            octets.push(draws.octet());
        }
        let verdict = sent.judge(&octets);
        let expected = oracle(
            transport,
            octets.len(),
            (id, sent.id()),
            flags,
            &questions,
            trailing,
        );
        assert_eq!(kind(&verdict), expected, "{transport:?} {verdict:?}");
        seen.insert(expected);
        match &verdict {
            Ok(answer) => assert_eq!(answer.octets(), &octets[..]),
            Err(broken) => assert!(!broken.to_string().contains("zzevilzz"), "{broken}"),
        }
    }
    for expected in [
        "too-long",
        "id",
        "not-response",
        "opcode",
        "questions",
        "question-type",
        "question-class",
        "question-name",
        "unreadable",
        "answered",
    ] {
        assert!(seen.contains(expected), "no draw gave {expected}");
    }
}

/// A drawn message: records of a few types, right and wrong, OPT records in any
/// section, counts that promise one more, cuts and an extra octet. Each record that is not an OPT
/// record is of class IN, and of class CH at times where `chaos`.
fn drawn_message(draws: &mut Draws, chaos: bool) -> Vec<u8> {
    let mut out = vec![draws.octet(), draws.octet(), 0x81, 0x80];
    let counts: Vec<u16> = (0..4).map(|_| draws.below(3) as u16).collect();
    for count in &counts {
        let count = count + u16::from(draws.chance(30));
        out.extend_from_slice(&count.to_be_bytes());
    }
    for _ in 0..counts[0] {
        out.extend_from_slice(&question_octets(&wire("www.example.com"), 1, 1));
    }
    for count in &counts[1..] {
        for _ in 0..*count {
            let owner: &[u8] = if draws.chance(2) { &[0xc0, 0x0c] } else { &[0] };
            // IN mostly, and CH at times where `chaos`, whose data the judge keeps as octets.
            let class = if chaos && draws.chance(4) { 3 } else { 1 };
            let record = match draws.below(11) {
                0 => record_octets(owner, 1, class, &[192, 0, 2, 1]),
                1 => record_octets(owner, 1, class, &[1, 2, 3]),
                2 => record_octets(owner, 2, class, &[0xc0, 0x0c]),
                3 => record_octets(owner, 2, class, &[0xc0, 0xff]),
                4 => record_octets(owner, 16, class, &[3, b'a', b'b', b'c']),
                5 => record_octets(owner, 999, class, &[7; 9]),
                6 => opt_octets(1232, &[0, 12, 0, 1, 0]),
                7 => opt_octets(1232, &[0, 12, 0, 9, 0]),
                8 => record_octets(owner, 251 + draws.below(5) as u16, class, &[]),
                9 => record_octets(owner, 1, class, &[3, b'f', b'o', b'o', 0, 0, 1]),
                _ => {
                    let mut opt = opt_octets(1232, &[]);
                    opt[0] = 0xc0;
                    opt.insert(1, 0x0c);
                    opt
                }
            };
            out.extend_from_slice(&record);
        }
    }
    if draws.chance(5) {
        let cut = draws.below(out.len() as u64) as usize;
        out.truncate(cut);
    }
    if draws.chance(10) {
        out.push(draws.octet());
    }
    out
}

/// Where every record is of class IN, the judge reads the message as `Message::parse` reads it: the
/// verdict of rule 11 and its error are those of `Message::parse`, for drawn messages of every shape.
/// The question of `query` and the drawn one differ only in case, so a drawn message with one
/// question, or none over a stream, comes to rule 11. It replaces the test of the walk of task 5b,
/// which task 11b moved into `dns-proto` (review MP11-P-006).
#[test]
fn the_judge_reads_as_message_parse_where_every_record_is_in() {
    let mut draws = Draws(0x2545_f491_4f6c_dd1d);
    let sent = sent_over(&query(), Transport::Tcp);
    let (mut compared, mut taken) = (0, 0);
    for _ in 0..20_000 {
        let mut octets = drawn_message(&mut draws, false);
        if octets.len() >= 2 {
            octets[..2].copy_from_slice(&sent.id().to_be_bytes());
        }
        let verdict = sent.judge(&octets).map(|_| ());
        // A record read as a question, where a count promises one more, gives another verdict,
        // so every record that rule 11 reads is where it was drawn, of class IN.
        if !matches!(verdict, Ok(()) | Err(Broken::Unreadable(_))) {
            continue;
        }
        let parsed = Message::parse(&octets).map(|_| ());
        compared += 1;
        taken += usize::from(parsed.is_ok());
        assert_eq!(verdict, parsed.map_err(Broken::Unreadable), "{octets:02x?}");
    }
    assert!(compared > 5000, "{compared} compared");
    assert!(
        taken > 100 && taken < compared - 100,
        "{taken} of {compared} taken"
    );
}

/// Whether `error` is a rule of the structure of a message, which holds in every class, rather than
/// a rule of the data of a record of its type.
fn structural(error: &ProtoError) -> bool {
    matches!(
        error,
        ProtoError::QuestionOnlyRecordType { .. }
            | ProtoError::MisplacedOptRecord { .. }
            | ProtoError::MultipleOptRecords { .. }
            | ProtoError::OptOwnerNameNotRoot { .. }
            | ProtoError::MalformedEdnsOption { .. }
            | ProtoError::TrailingBytes { .. }
            | ProtoError::ImpossibleCounts { .. }
    )
}

/// The reader of the judge keeps the data of a record outside class IN as octets, and nothing else.
/// Where `Message::parse`, which reads every class by its type, refuses a message that the judge
/// reads, the refusal is about the data of a record, never a rule of the structure, such as a record
/// of a question type in class CH (review DC-001). Where the judge refuses, `Message::parse`
/// refuses too, and some messages are read by the judge alone. It replaces the test of the walk of
/// task 5b (review MP11-P-006).
#[test]
fn the_judge_keeps_every_rule_of_the_structure_in_every_class() {
    let mut draws = Draws(0x51f1_5eed_0bad_cafe);
    let mut kept_alone = 0;
    for _ in 0..20_000 {
        let octets = drawn_message(&mut draws, true);
        match (
            Message::parse_keeping_classes(&octets),
            Message::parse(&octets),
        ) {
            (Ok(_), Err(error)) => {
                assert!(!structural(&error), "{error:?} {octets:02x?}");
                kept_alone += 1;
            }
            (Err(error), Ok(_)) => panic!("{error:?} {octets:02x?}"),
            _ => {}
        }
    }
    assert!(kept_alone > 100, "{kept_alone} read by the judge alone");
}

/// Any octets: random ones, with the header of a reply at times, and valid replies with octets
/// flipped, cut or added, at lengths around 4096 and 65535 at times. Nothing panics, and where
/// `Message::parse` reads the octets, the reader of the judge reads them too: it is never stricter.
/// A verdict of rule 11 holds the error of that reader.
#[test]
fn judge_never_panics_on_any_octets() {
    let mut draws = Draws(0xdead_beef_cafe_f00d);
    let template = query();
    for _ in 0..20_000 {
        let transport = ALL[draws.below(6) as usize];
        let sent = sent_over(&template, transport);
        let mut octets = match draws.below(4) {
            0 => {
                let length = match draws.below(50) {
                    0 => 4090 + draws.below(12) as usize,
                    1 => 65530 + draws.below(12) as usize,
                    _ => draws.below(600) as usize,
                };
                let mut octets: Vec<u8> = (0..length).map(|_| draws.octet()).collect();
                if octets.len() >= 6 && draws.chance(2) {
                    octets[..2].copy_from_slice(&sent.id().to_be_bytes());
                    octets[2..6].copy_from_slice(&[0x81, 0x80, 0, 1]);
                }
                octets
            }
            1 => drawn_message(&mut draws, true),
            _ => {
                let mut octets = reply_to(&sent).octets();
                for _ in 0..=draws.below(3) {
                    let at = draws.below(octets.len() as u64) as usize;
                    octets[at] = draws.octet();
                }
                octets
            }
        };
        if draws.chance(10) {
            let cut = draws.below(octets.len() as u64 + 1) as usize;
            octets.truncate(cut);
        }
        let kept = Message::parse_keeping_classes(&octets).map(|_| ());
        if let Err(Broken::Unreadable(error)) = sent.judge(&octets) {
            assert_eq!(kept, Err(error), "{octets:02x?}");
        }
        if Message::parse(&octets).is_ok() {
            assert_eq!(kept, Ok(()), "{octets:02x?}");
        }
    }
}

// The outcomes.

fn answered(transport: Transport, flags: u16) -> AttemptOutcome {
    AttemptOutcome::Answered(judged(transport, |reply| reply.flags = flags).unwrap())
}

fn attempt(transport: Transport, outcome: AttemptOutcome) -> Attempt {
    Attempt::new(transport, outcome, Duration::from_millis(5))
}

/// The message is the TCP reply where the retry answered, and the UDP reply with TC where it did not.
#[test]
fn the_message_is_the_last_attempt_that_answered() {
    let cut = answered(Transport::Udp, REPLY_FLAGS | TC);
    let whole = answered(Transport::Tcp, REPLY_FLAGS);
    let AttemptOutcome::Answered(cut_answer) = &cut else {
        panic!("{cut:?}");
    };
    let AttemptOutcome::Answered(whole_answer) = &whole else {
        panic!("{whole:?}");
    };

    let both = ClientReply::retried(
        attempt(Transport::Udp, cut.clone()),
        attempt(Transport::Tcp, whole.clone()),
    )
    .unwrap();
    assert_eq!(both.message(), Some(whole_answer));
    assert_eq!(both.outcome(), &whole);
    assert_eq!(both.attempts().count(), 2);

    let failed = AttemptOutcome::Timeout(Timeout::NoTimeLeft);
    let retry_failed = ClientReply::retried(
        attempt(Transport::Udp, cut.clone()),
        attempt(Transport::Tcp, failed.clone()),
    )
    .unwrap();
    assert_eq!(retry_failed.message(), Some(cut_answer));
    assert_eq!(retry_failed.outcome(), &cut);
    let transports: Vec<_> = retry_failed.attempts().map(Attempt::transport).collect();
    assert_eq!(transports, [Transport::Udp, Transport::Tcp]);

    let silent = ClientReply::single(attempt(Transport::Udp, failed.clone()));
    assert_eq!(silent.message(), None);
    assert_eq!(silent.outcome(), &failed);
}

/// Two attempts are a reply only where the first went over UDP and answered with TC, and the retry
/// went over TCP (review DC-A-006).
#[test]
fn a_retry_follows_a_truncated_udp_answer_alone() {
    let cut = || attempt(Transport::Udp, answered(Transport::Udp, REPLY_FLAGS | TC));
    let tcp = || attempt(Transport::Tcp, answered(Transport::Tcp, REPLY_FLAGS));
    assert!(ClientReply::retried(cut(), tcp()).is_ok_and(|reply| reply.attempts().count() == 2));
    let tls = attempt(Transport::Tls, answered(Transport::Tls, REPLY_FLAGS | TC));
    assert_eq!(
        ClientReply::retried(tls, tcp()).map_err(|refused| refused.why),
        Err(NoRetry::FirstNotUdp(Transport::Tls))
    );
    let whole = attempt(Transport::Udp, answered(Transport::Udp, REPLY_FLAGS));
    assert_eq!(
        ClientReply::retried(whole, tcp()).map_err(|refused| refused.why),
        Err(NoRetry::FirstNotTruncated)
    );
    let silent = attempt(Transport::Udp, AttemptOutcome::Timeout(Timeout::Silent));
    assert_eq!(
        ClientReply::retried(silent, tcp()).map_err(|refused| refused.why),
        Err(NoRetry::FirstNotTruncated)
    );
    let again = attempt(Transport::Udp, answered(Transport::Udp, REPLY_FLAGS));
    assert_eq!(
        ClientReply::retried(cut(), again).map_err(|refused| refused.why),
        Err(NoRetry::RetryNotTcp(Transport::Udp))
    );
}

/// The words are the labels of `dns_client_attempts_total` and of the answer, written once.
#[test]
fn each_outcome_has_its_label() {
    let refusal = Refusal::Address(Unsendable::Loopback);
    for (outcome, label) in [
        (answered(Transport::Udp, REPLY_FLAGS), "answered"),
        (AttemptOutcome::Timeout(Timeout::Silent), "timeout"),
        (
            AttemptOutcome::Unreachable(std::io::ErrorKind::ConnectionRefused),
            "unreachable",
        ),
        (
            AttemptOutcome::Refused {
                address: "127.0.0.1".parse().unwrap(),
                refusal,
            },
            "refused",
        ),
        (AttemptOutcome::Tls("bad certificate".into()), "tls"),
        (
            AttemptOutcome::Http {
                status: 404,
                content_type: None,
            },
            "http",
        ),
        (AttemptOutcome::Malformed(Broken::NotResponse), "malformed"),
        (
            AttemptOutcome::Local(Local::NoSocketsLeft { limit: 4 }),
            "local",
        ),
    ] {
        assert_eq!(outcome.label(), label);
    }
}

/// A timeout after dropped datagrams names the last rule that one broke.
#[test]
fn a_timeout_after_drops_names_the_last_rule_broken() {
    let outcome = AttemptOutcome::Timeout(Timeout::AfterDropped {
        count: std::num::NonZeroU32::new(3).unwrap(),
        last: Broken::Id { sent: 7, got: 9 },
    });
    let text = outcome.to_string();
    assert!(text.contains("3 datagrams were dropped"), "{text}");
    assert!(
        text.contains("the reply has the ID 9, and the query had the ID 7"),
        "{text}"
    );
    assert!(
        !AttemptOutcome::Timeout(Timeout::Silent)
            .to_string()
            .contains("ID")
    );
}

/// A refusal names the address and the rule, in the words of `destination`.
#[test]
fn a_refused_attempt_names_its_address() {
    let outcome = AttemptOutcome::Refused {
        address: "127.0.0.1".parse().unwrap(),
        refusal: Refusal::Address(Unsendable::Loopback),
    };
    assert!(
        outcome.to_string().contains("127.0.0.1 is loopback"),
        "{outcome}"
    );
}

/// The register ends once no socket of it is open, and a wait that is dropped loses nothing: a
/// wait that a zero timeout cut, while two sockets are open, leaves a later wait open until the
/// second socket closes.
#[test]
fn the_register_ends_once_every_socket_closed() {
    crate::dns_client::udp::tests::watchdog(10, false, || async {
        let lingering = Lingering::default();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), lingering.closed())
                .await
                .is_ok(),
            "an empty register is closed"
        );
        let one = lingering.hold();
        let two = lingering.hold();
        assert!(
            tokio::time::timeout(Duration::ZERO, lingering.closed())
                .await
                .is_err()
        );
        let waiting = {
            let lingering = lingering.clone();
            tokio::spawn(async move { lingering.closed().await })
        };
        assert!(
            !crate::dns_client::tcp::tests::ended(&waiting).await,
            "two sockets are open"
        );
        drop(one);
        assert!(
            !crate::dns_client::tcp::tests::ended(&waiting).await,
            "one socket is still open"
        );
        let three = lingering.hold();
        drop(two);
        assert!(
            !crate::dns_client::tcp::tests::ended(&waiting).await,
            "a socket that came later is open"
        );
        drop(three);
        // The wait ended in time, and its task did not panic (review DQ9-003).
        let ended = tokio::time::timeout(Duration::from_secs(2), waiting).await;
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
    });
}

/// The text of a reply past the bound of its transport says that the count is a lower bound,
/// because over DoQ it is where the reads stopped (review DQ9-A-005).
#[test]
fn a_reply_past_the_bound_says_at_least() {
    let text = Broken::TooLong {
        length: 65538,
        most: 65537,
    }
    .to_string();
    assert_eq!(
        text,
        "the reply has at least 65538 octets, past the 65537 that the transport takes"
    );
}
