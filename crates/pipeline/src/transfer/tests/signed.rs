//! The transfers of a signed request. The writer of a connection is played here: each message of
//! `Transfer::messages` goes through the seal of the transfer in order, and the client side of
//! `tadoru-core` checks each with `StreamCheck` before `Reader` reads it.

use super::*;
use crate::tests::browsing::Tally;
use crate::tests::tsig::{KEY, held, key, now};
use crate::transfer::{Ended, Stop};
use arc_swap::ArcSwap;
use tadoru_core::TsigAlgorithm;
use tadoru_core::tsig::{Replays, TsigAsked};

/// The client of these tests, which the rules of [`example`] and [`large`] allow.
const CLIENT: &str = "192.0.2.1";

/// The octets of the TSIG record of a message of these transfers, by hand: the key name
/// `xfr.example.test.` in full (18), the fixed octets of a record (10), the algorithm name
/// `hmac-sha256.` (13), the fixed octets of the data (16) and a MAC of 32 octets.
const TRAILER: usize = 18 + 10 + 13 + 16 + 32;

/// `service` with the key set of [`held`] and a book of its own.
pub(super) fn keyed(service: DnsService) -> DnsService {
    service.with_tsig(
        Arc::new(ArcSwap::from_pointee(held())),
        Arc::new(Replays::new()),
    )
}

/// [`EXAMPLE`] and 120 TXT records of about 1,000 octets, so a transfer takes several messages.
fn large() -> DnsService {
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

/// `message` with the ID `id`, signed by [`KEY`] now, and the client side that checks its answer.
pub(super) fn signed(message: &Message<'_>, id: u16) -> (Vec<u8>, TsigAsked) {
    let mut message = message.clone();
    message.id = id;
    let mut bytes = wire(&message);
    let asked = TsigAsked::sign(&mut bytes, key(KEY, TsigAlgorithm::HmacSha256), now())
        .expect("a signature");
    (bytes, asked)
}

/// What the stream entry answers the signed `query`.
async fn ask_signed(service: &DnsService, query: &[u8]) -> (Streamed, Vec<u8>) {
    let mut out = Vec::new();
    let streamed = service
        .handle_stream(query, context(CLIENT, Transport::Tcp), &mut out)
        .await;
    (streamed, out)
}

/// Each message of `transfer`, signed by its seal in order, as the writer signs them.
pub(super) fn sealed(transfer: &Transfer) -> Vec<Vec<u8>> {
    let seal = transfer.seal().expect("the seal of a signed transfer");
    transfer
        .messages()
        .map(|message| {
            let mut message = message.expect("no record too large");
            seal.sign(&mut message).expect("the room of the record");
            message
        })
        .collect()
}

/// The messages of a signed stream, each carrying a TSIG record, checked by `asked` in order and
/// given back without their records. The stream as a whole checks too.
pub(super) fn checked(asked: &TsigAsked, messages: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut check = asked.stream();
    let without = messages
        .iter()
        .enumerate()
        .map(|(at, message)| {
            assert!(
                dns_proto::tsig::find(message).ok().flatten().is_some(),
                "message {at} carries no TSIG record"
            );
            check
                .next(message, now())
                .unwrap_or_else(|fault| panic!("message {at} does not check: {fault:?}"))
                .into_owned()
        })
        .collect();
    check.finish().expect("the stream checks");
    without
}

/// What `Reader` gives for `messages` of a transfer of `id` in `mode`.
fn read(id: u16, messages: &[Vec<u8>], mode: Mode) -> Transferred {
    let limits = Limits {
        records: 1_000_000,
        messages: 100_000,
        octets: 1 << 30,
    };
    let apex = Name::from_text("example.test.").expect("a name");
    let mut reader = Reader::new(id, apex, mode, limits);
    for message in messages {
        match reader.read(message) {
            Ok(Step::More(next)) => reader = next,
            Ok(Step::Done(done)) => return done,
            Err(error) => panic!("the stream does not read: {error}"),
        }
    }
    panic!("the stream ended early: {}", reader.finish());
}

/// A signed AXFR and a signed IXFR from behind the zone, answered whole under the gate `Whole`,
/// each stream with a seal. Every message carries a TSIG record, the first and the closing SOA
/// included, checks in order through `StreamCheck`, and reads through `Reader` to the whole zone.
/// No refusal of a transfer counts. The control: the same queries unsigned stream with no seal,
/// and no message carries a record.
///
/// Break: a signed AXFR, and a signed IXFR that needs a stream, get a signed REFUSED with code 21.
#[tokio::test]
async fn a_signed_transfer_streams_and_each_message_checks() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let service = large();
    // The NS records, the A records and the TXT record of the zone, and the 120 texts.
    let records = 6 + 120;
    for (at, (query, mode)) in [
        (axfr(), Mode::Axfr),
        (
            ixfr(6),
            Mode::Ixfr {
                serial: Serial::new(6),
                datagram: false,
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = 0x5100 + u16::try_from(at).expect("a small count");
        let (bytes, asked) = signed(&query, id);
        let streamed = transfer(ask_signed(&service, &bytes).await);
        let messages = sealed(&streamed);
        assert!(messages.len() > 5, "{} messages", messages.len());
        let Transferred::Whole { records: got, .. } = read(id, &checked(&asked, &messages), mode)
        else {
            panic!("not a whole zone");
        };
        assert_eq!(got.len(), records, "{query:?}");
        drop(streamed);

        let plain = transfer(ask(&service, &query, context(CLIENT, Transport::Tcp)).await);
        assert!(plain.seal().is_none());
        for message in plain.messages() {
            let message = message.expect("no record too large");
            assert!(dns_proto::tsig::find(&message).ok().flatten().is_none());
        }
    }
    assert_eq!(
        tally.of(crate::telemetry::REFUSED, Some(("reason", "transfer"))),
        0
    );
}

/// A signed transfer query spends a start of its client as an unsigned one does. Under 6 starts a
/// minute: 5 signed AXFRs stream, then a signed AXFR with a record in its authority section gets
/// FORMERR, signed, and spends the sixth. The seventh, a signed AXFR, gets SERVFAIL, signed, and
/// checks.
///
/// Break: a signed query spends its start only after the rules, so its FORMERR spends none and the
/// last AXFR streams.
#[tokio::test]
async fn a_signed_transfer_spends_a_start_as_an_unsigned_one_does() {
    let service = keyed(
        DnsService::new()
            .with_zones(set(vec![zone_of("example.test.", EXAMPLE, None, None)]))
            .open_to_every_address(),
    );
    let settings = crate::Settings {
        zone_transfer: rules(&[&[CLIENT]]),
        ..service.settings()
    };
    let service = service.built_with(settings);
    for sent in 0..5_u16 {
        let (bytes, _) = signed(&axfr(), 0x5200 + sent);
        drop(transfer(ask_signed(&service, &bytes).await));
    }
    let mut malformed = axfr();
    malformed
        .authorities
        .push(soa_at("example.test.", Class::IN, 7));
    let (bytes, asked) = signed(&malformed, 0x5205);
    let (streamed, out) = ask_signed(&service, &bytes).await;
    assert!(matches!(streamed, Streamed::Once(Response::Answered)));
    let without = asked.check_reply(&out, now()).expect("a signed answer");
    assert_eq!(
        Message::parse(&without).expect("an answer").rcode(),
        Rcode::FORMERR
    );
    let (bytes, asked) = signed(&axfr(), 0x5206);
    let (streamed, out) = ask_signed(&service, &bytes).await;
    assert!(
        matches!(streamed, Streamed::Once(Response::Answered)),
        "the seventh start streams"
    );
    let without = asked.check_reply(&out, now()).expect("a signed answer");
    assert_eq!(
        Message::parse(&without).expect("an answer").rcode(),
        Rcode::SERVFAIL
    );
}

/// The octets of the hour count each message of a signed transfer with the room of its record,
/// 89 octets by hand, and so do `dns_transfer_bytes_total` and the `octets` of the line
/// `sent a zone transfer`. The edge: with one octet less than the first message and its room left
/// of the hour, the first message is `Stop::Octets` and charges nothing. With exactly that much
/// left, it goes.
///
/// Break: the hour, the counter and the line count `message.len()` alone.
#[tokio::test]
async fn the_hour_counts_each_message_with_its_room() {
    let tally = Tally::default();
    let _recorder = metrics::set_default_local_recorder(&tally);
    let service = large();
    let client: IpAddr = CLIENT.parse().expect("an address");
    let (bytes, _) = signed(&axfr(), 0x5300);
    let streamed = transfer(ask_signed(&service, &bytes).await);
    assert_eq!(
        streamed.seal().map(crate::tsig::Seal::trailer_len),
        Some(TRAILER)
    );
    let lens: Vec<usize> = streamed
        .messages()
        .map(|message| message.expect("no record too large").len())
        .collect();
    let charged = u64::try_from(lens.iter().map(|len| len + TRAILER).sum::<usize>()).unwrap();
    assert_eq!(service.inner.transfers.octets_of(client), charged);
    assert_eq!(tally.total(crate::telemetry::TRANSFER_BYTES), charged);
    let (kept, guard) = crate::capture::logging(tracing::Level::INFO);
    streamed.end(Ended::Sent);
    drop(guard);
    let logs = kept.text();
    assert!(
        logs.contains(&format!(" octets={charged} ")),
        "{charged}: {logs}"
    );

    // The edge. The order of a zone can differ from one read of it to the next, so the length of
    // the first message comes from the transfer that meets the edge: a first walk gives it, and
    // a second walk of the same transfer meets the hour that is left.
    let limit = 1_u64 << 30;
    for fits in [false, true] {
        let service = large();
        let (bytes, _) = signed(&axfr(), 0x5301);
        let streamed = transfer(ask_signed(&service, &bytes).await);
        let len = streamed
            .messages()
            .next()
            .and_then(Result::ok)
            .expect("a first message")
            .len();
        let first = u64::try_from(len + TRAILER).unwrap();
        assert_eq!(service.inner.transfers.octets_of(client), first);
        let left = if fits { first } else { first - 1 };
        service
            .inner
            .transfers
            .spend(client, limit - first - left, Instant::now());
        let before = service.inner.transfers.octets_of(client);
        assert_eq!(before, limit - left);
        let given = streamed.messages().next().expect("a first item");
        match fits {
            true => {
                assert_eq!(given.map(|message| message.len()), Ok(len));
                assert_eq!(service.inner.transfers.octets_of(client), limit);
            }
            false => {
                assert_eq!(given, Err(Stop::Octets));
                assert_eq!(service.inner.transfers.octets_of(client), before);
            }
        }
    }
}

/// A message near 65,535 octets still fits with its record. A TXT record whose later message is
/// 65,535 octets less the room goes in a signed transfer, and the signed message is 65,535
/// exactly. A record one octet longer is `Stop::Oversized` for the signed transfer, and still goes
/// to an unsigned one, whose message is then 65,535 less the room plus one.
///
/// Break: `messages` keeps no room in `Pack`, so the signed transfer gives the longer record and
/// its seal refuses it.
#[tokio::test]
async fn a_message_near_65535_still_fits_with_its_record() {
    // A later message: the header (12), the owner `big.example.test.` (18), the fixed octets of a
    // record (10), the data, and the OPT record of the query (11), which every message carries.
    // The data of a TXT record is its strings, each with its length.
    let fixed = 12 + 18 + 10 + 11;
    for (data, signed_fits) in [
        (65_535 - TRAILER - fixed, true),
        (65_536 - TRAILER - fixed, false),
    ] {
        let mut strings = Vec::new();
        let mut left = data;
        while left > 0 {
            let take = (left - 1).min(255);
            strings.push(format!("\"{}\"", "x".repeat(take)));
            left -= take + 1;
        }
        let text = format!("{EXAMPLE}big IN TXT {}\n", strings.join(" "));
        let service = keyed(service(
            vec![zone_of("example.test.", &text, None, None)],
            rules(&[&[CLIENT]]),
        ));
        let (bytes, asked) = signed(&axfr(), 0x5400);
        let streamed = transfer(ask_signed(&service, &bytes).await);
        let seal = streamed.seal().expect("a seal");
        let mut messages = Vec::new();
        let mut stopped = None;
        for item in streamed.messages() {
            match item {
                Ok(mut message) => {
                    seal.sign(&mut message).expect("the room of the record");
                    messages.push(message);
                }
                Err(stop) => stopped = Some(stop),
            }
        }
        let longest = messages.iter().map(Vec::len).max().unwrap_or(0);
        match signed_fits {
            true => {
                assert_eq!(stopped, None);
                assert_eq!(longest, 65_535);
                checked(&asked, &messages);
            }
            false => {
                assert!(matches!(stopped, Some(Stop::Oversized(_))), "{stopped:?}");
                let plain = transfer(ask(&service, &axfr(), context(CLIENT, Transport::Tcp)).await);
                let lens: Vec<usize> = plain
                    .messages()
                    .map(|message| message.expect("an unsigned message fits").len())
                    .collect();
                assert_eq!(lens.iter().max(), Some(&(65_535 - TRAILER + 1)));
            }
        }
    }
}
