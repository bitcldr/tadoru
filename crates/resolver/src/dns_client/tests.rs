//! The tests of the pure parts of the DNS client: the query and its server.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use dns_proto::{Class, Name, Padded, RecordType};
use tadoru_core::{
    AttemptTime, ClientQuestion, ClientTarget, Encryption, PayloadSize, PeerName, PlainTransport,
    Transport, UrlPath,
};

use super::*;

const ALL: [Transport; 5] = [
    Transport::Udp,
    Transport::Tcp,
    Transport::Tls,
    Transport::Https,
    Transport::Quic,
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

/// Over DoH and DoQ the query goes with the ID 0 (RFC 8484 section 4.1, RFC 9250 section 4.2.1).
#[test]
fn the_queries_of_doh_and_doq_carry_the_id_zero() {
    for transport in [Transport::Https, Transport::Quic] {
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
    for transport in [Transport::Tls, Transport::Https, Transport::Quic] {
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
    assert_eq!(protocol, &Encryption::Tls);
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
            protocol: Encryption::Https {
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
    for transport in [
        Transport::Tcp,
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
    ] {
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
