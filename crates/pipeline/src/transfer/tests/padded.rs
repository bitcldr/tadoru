//! The padding of the messages of a transfer over TLS and QUIC, under the ceiling of the answer of
//! each transport, signed and unsigned, and of the terminator and of the SOA alone of a current
//! IXFR. Each signed stream checks in its chain, and each length is checked to the octet.

use super::signed::{checked, keyed, sealed, signed};
use super::*;
use crate::{Alpn, Session, TlsVersion};
use dns_proto::{MAX_MESSAGE_LEN, PADDING, Padding};

/// The client that the rules of these tests name.
const CLIENT: &str = "192.0.2.1";

/// The block of an answer.
const BLOCK: usize = Padding::RESPONSE_BLOCK as usize;

/// A context of [`CLIENT`] over `transport`, on the session of TLS 1.3 with its ALPN.
fn on(transport: Transport) -> QueryContext {
    let alpn = match transport {
        Transport::Quic => Alpn::Doq,
        _ => Alpn::Dot,
    };
    context(CLIENT, transport).with_session(Arc::new(Session {
        version: TlsVersion::Tls13,
        alpn: Some(alpn),
        client_key: None,
    }))
}

/// [`EXAMPLE`] and 120 TXT records of about 1,000 octets, so a transfer takes several messages,
/// with the key set of the signed tests.
fn wide() -> DnsService {
    let mut text = String::from(EXAMPLE);
    let strings = vec![format!("\"{}\"", "t".repeat(250)); 4].join(" ");
    for n in 0..120 {
        text.push_str(&format!("text{n} IN TXT {strings}\n"));
    }
    keyed(service(
        vec![zone_of("example.test.", &text, None, None)],
        rules(&[&[CLIENT]]),
    ))
}

/// An AXFR query that advertises `size`, or carries no OPT record.
fn advertising(size: Option<u16>) -> Message<'static> {
    let mut query = axfr();
    query.edns = size.map(Edns::new);
    query
}

/// The octets of the padding option of `message`, or `None` where it carries none.
fn padding_of(message: &[u8]) -> Option<usize> {
    let message = Message::parse(message).expect("a message that reads");
    let edns = message.edns.as_ref()?;
    edns.options()
        .find(|(code, _)| *code == PADDING)
        .map(|(_, data)| data.len())
}

/// The length that a message of `unpadded` octets pads to under `ceiling`, with `trailer` octets
/// of its TSIG record after it, or `None` where it goes unpadded: the next block at or above the
/// message with the 4 octets of the option header, cut to the ceiling and to 65,535, each less the
/// trailer.
fn target(unpadded: usize, ceiling: usize, trailer: usize) -> Option<usize> {
    let cap = ceiling.min(MAX_MESSAGE_LEN).saturating_sub(trailer);
    (unpadded + 4 <= cap).then(|| ((unpadded + 4).div_ceil(BLOCK) * BLOCK).min(cap))
}

/// Check each of `messages` against the rule of the padding under `ceiling` with `trailer`: each
/// message without its TSIG record in `bare`, and on the wire in `wire`. The message alone is the
/// length of [`target`] where it pads, and the rest of its wire is its TSIG record. Gives how many
/// messages padded.
fn holds(bare: &[Vec<u8>], wire: &[Vec<u8>], ceiling: usize, trailer: usize) -> usize {
    let mut padded = 0;
    for (at, (bare, wire)) in bare.iter().zip(wire).enumerate() {
        let pad = padding_of(bare);
        let unpadded = bare.len() - pad.map_or(0, |pad| pad + 4);
        let expected = target(unpadded, ceiling, trailer);
        match (pad, expected) {
            (Some(_), Some(target)) => {
                assert_eq!(bare.len(), target, "message {at}");
                assert!(wire.len() <= ceiling.min(MAX_MESSAGE_LEN), "message {at}");
                padded += 1;
            }
            (None, None) => {}
            (pad, expected) => {
                panic!("message {at} of {unpadded}: padding {pad:?}, a target of {expected:?}")
            }
        }
        assert!(wire.len() - bare.len() <= trailer, "message {at}");
    }
    padded
}

/// The signed transfer of `query` over `ctx`, with its messages on the wire and without their TSIG
/// records, each checked in the chain, and the octets of the trailer.
async fn signed_stream(
    service: &DnsService,
    query: &Message<'_>,
    ctx: QueryContext,
    id: u16,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, usize) {
    let (bytes, asked) = signed(query, id);
    let mut out = Vec::new();
    let streamed = service.handle_stream(&bytes, ctx, &mut out).await;
    let streamed = transfer((streamed, out));
    let trailer = streamed.seal().expect("a seal").trailer_len();
    let wire = sealed(&streamed);
    let bare = checked(&asked, &wire);
    (wire, bare, trailer)
}

/// The messages of the unsigned transfer of `query` over `ctx`.
async fn plain_stream(
    service: &DnsService,
    query: &Message<'_>,
    ctx: QueryContext,
) -> Vec<Vec<u8>> {
    transfer(ask(service, query, ctx).await)
        .messages()
        .map(|message| message.expect("no record too large"))
        .collect()
}

/// Over DoT a padded message never passes the size that the query advertised, its TSIG record
/// included, and with 65,535 advertised every message pads to its target, signed and unsigned.
/// Each stream reads back whole. Breaks: the ceiling of DoQ for DoT, or no padding at all.
#[tokio::test]
async fn over_dot_no_padded_message_passes_the_advertised_size() {
    let service = wide();
    for (size, every) in [(1232_u16, false), (65_535, true)] {
        let query = advertising(Some(size));
        let (wire, bare, trailer) =
            signed_stream(&service, &query, on(Transport::Tls), 0x6200).await;
        assert!(wire.len() > 5, "{} messages", wire.len());
        let padded = holds(&bare, &wire, usize::from(size), trailer);
        if every {
            assert_eq!(padded, wire.len(), "{size}");
        }
        let plain = plain_stream(&service, &query, on(Transport::Tls)).await;
        let padded = holds(&plain, &plain, usize::from(size), 0);
        if every {
            assert_eq!(padded, plain.len(), "{size}");
        }
        let unsigned = transfer(ask(&service, &query, on(Transport::Tls)).await);
        reads_whole_of(&unsigned);
    }
}

/// [`reads_whole`] for a transfer of a zone other than [`EXAMPLE`]: its stream reads through
/// `Reader` to its records with no error.
fn reads_whole_of(transfer: &Transfer) {
    let read = read_back(transfer, Mode::Axfr);
    assert!(matches!(read, Transferred::Whole { .. }), "{read:?}");
}

/// The edges of the option header under the ceiling. Over DoT, signed, the first message of the
/// transfer with exactly 4 octets left under the advertised size less the TSIG trailer pads to that
/// edge with an empty padding option, and with 3 it goes unpadded. Over DoQ, a message of one large
/// TXT record meets the same two edges under 65,535. Breaks: the trailer is not kept out of the
/// ceiling, or the 4 octets of the header are not counted.
#[tokio::test]
async fn the_edges_of_the_option_header_under_the_ceiling() {
    let wide_zone = wide();
    // A signed message keeps the room of its record, so the first message of a signed stream over
    // TCP, unpadded, is the length that the edges are set from.
    let tcp = context(CLIENT, Transport::Tcp);
    let (_, plain, trailer) =
        signed_stream(&wide_zone, &advertising(Some(1232)), tcp, 0x6300).await;
    let first = plain[0].len();
    for (left, pads) in [(4, true), (3, false)] {
        let size = u16::try_from(first + left + trailer).expect("a size");
        let query = advertising(Some(size));
        let (wire, bare, _) = signed_stream(&wide_zone, &query, on(Transport::Tls), 0x6301).await;
        assert_eq!(padding_of(&bare[0]), pads.then_some(0), "{left} left");
        assert_eq!(
            bare[0].len(),
            first + if pads { 4 } else { 0 },
            "{left} left"
        );
        assert!(wire[0].len() <= usize::from(size), "{left} left");
        holds(&bare, &wire, usize::from(size), trailer);
    }

    // A later message: the header (12), the owner `big.example.test.` (18), the fixed octets of a
    // record (10), the data, and the OPT record of the query (11).
    let fixed = 12 + 18 + 10 + 11;
    for (left, pads) in [(4, true), (3, false)] {
        let data = MAX_MESSAGE_LEN - trailer - left - fixed;
        let mut strings = Vec::new();
        let mut rest = data;
        while rest > 0 {
            let take = (rest - 1).min(255);
            strings.push(format!("\"{}\"", "x".repeat(take)));
            rest -= take + 1;
        }
        let text = format!("{EXAMPLE}big IN TXT {}\n", strings.join(" "));
        let big_zone = keyed(service(
            vec![zone_of("example.test.", &text, None, None)],
            rules(&[&[CLIENT]]),
        ));
        let query = advertising(Some(1232));
        let (wire, bare, trailer) =
            signed_stream(&big_zone, &query, on(Transport::Quic), 0x6302).await;
        let big = bare
            .iter()
            .position(|bare| bare.len() >= MAX_MESSAGE_LEN - trailer - 4)
            .expect("the message of the large record");
        assert_eq!(padding_of(&bare[big]), pads.then_some(0), "{left} left");
        let edge = MAX_MESSAGE_LEN - trailer - if pads { 0 } else { left };
        assert_eq!(bare[big].len(), edge, "{left} left");
        assert_eq!(wire[big].len(), edge + trailer, "{left} left");
        holds(&bare, &wire, MAX_MESSAGE_LEN, trailer);
    }
}

/// Over DoQ every message with room pads, whatever size the query advertised: a message of more
/// than 1,232 octets pads past 1,232 to its block. A query with no OPT record gets no padding in
/// any message. Break: the advertised ceiling of DoT for DoQ.
#[tokio::test]
async fn over_doq_every_message_with_room_is_padded() {
    let service = wide();
    let query = advertising(Some(1232));
    let (wire, bare, trailer) = signed_stream(&service, &query, on(Transport::Quic), 0x6400).await;
    assert_eq!(holds(&bare, &wire, MAX_MESSAGE_LEN, trailer), wire.len());
    assert!(
        bare.iter()
            .any(|bare| bare.len() > 1232 && padding_of(bare).is_some())
    );
    let bare_query = advertising(None);
    for message in plain_stream(&service, &bare_query, on(Transport::Quic)).await {
        assert!(Message::parse(&message).expect("a message").edns.is_none());
    }
}

/// The terminator of a signed transfer over DoT and DoQ pads as its messages do, keeps its code,
/// its question and its OPT record, and checks in the chain after the first message. Over TCP it
/// has no padding option. With a trailer of 1,000 under a ceiling of 512 it goes unpadded and
/// reads. The SOA alone of a current IXFR over DoT is padded as an answer. Breaks: the terminator
/// goes unpadded, padding over TCP, or its ceiling keeps no room for the trailer.
#[tokio::test]
async fn the_terminator_and_the_soa_alone_pad_over_tls_and_quic() {
    let service = wide();
    let query = advertising(Some(4096));
    for (id, transport, ceiling) in [
        (0x6500, Transport::Tls, 4096),
        (0x6501, Transport::Quic, MAX_MESSAGE_LEN),
    ] {
        // An ID of its own for each, so the book of replays takes the second request.
        let (bytes, asked) = signed(&query, id);
        let mut out = Vec::new();
        let streamed = service.handle_stream(&bytes, on(transport), &mut out).await;
        let streamed = transfer((streamed, out));
        let seal = streamed.seal().expect("a seal");
        let trailer = seal.trailer_len();
        let mut first = streamed
            .messages()
            .next()
            .and_then(Result::ok)
            .expect("a first message");
        seal.sign(&mut first).expect("room");
        let mut terminator = streamed.terminator(Rcode::SERVFAIL);
        seal.sign(&mut terminator).expect("room");
        let wire = vec![first, terminator];
        let bare = checked(&asked, &wire);
        let ended = Message::parse(&bare[1]).expect("a terminator");
        assert_eq!(ended.rcode(), Rcode::SERVFAIL, "{transport:?}");
        assert_eq!(ended.questions, query.questions, "{transport:?}");
        assert!(ended.edns.is_some(), "{transport:?}");
        assert!(padding_of(&bare[1]).is_some(), "{transport:?}");
        holds(&bare[1..], &wire[1..], ceiling, trailer);
        drop(streamed);
    }
    let tcp = transfer(ask(&service, &query, context(CLIENT, Transport::Tcp)).await);
    assert_eq!(padding_of(&tcp.terminator(Rcode::SERVFAIL)), None);
    drop(tcp);

    let small = transfer(ask(&service, &advertising(Some(512)), on(Transport::Tls)).await);
    let ended = small.padded_terminator(Rcode::SERVFAIL, 1_000);
    assert_eq!(padding_of(&ended), None);
    let ended = Message::parse(&ended).expect("a terminator");
    assert_eq!(ended.rcode(), Rcode::SERVFAIL);
    assert!(ended.edns.is_some());
    let fits = small.padded_terminator(Rcode::SERVFAIL, 0);
    assert_eq!(fits.len(), BLOCK);
    drop(small);

    let current = ask(&service, &ixfr(SERIAL), on(Transport::Tls)).await;
    let (Streamed::Once(Response::Answered), out) = &current else {
        panic!("not one answer");
    };
    assert!(padding_of(out).is_some());
    assert_eq!(out.len() % BLOCK, 0);
}
