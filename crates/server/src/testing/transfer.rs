//! What the tests of a zone transfer share: the zone of TXT records, the rule that opens it, the
//! reader of a stream, and the TSIG key with the check of a signed stream. The tests of a transfer
//! over TCP and over QUIC both use them.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use arc_swap::ArcSwap;
use dns_proto::Name;
use dns_proto::transfer::{Limits, Mode, Reader, TransferError, Transferred};
use pipeline::DnsService;
use tadoru_core::tsig::{Replays, StreamCheck, TsigAsked};
use tadoru_core::{TsigAlgorithm, TsigKey, TsigKeys};

/// The zone of these tests: `example.test` with `texts` TXT records of about 1,000 octets each,
/// so about 15 of them fill a message of 16,000 octets.
pub(crate) fn texts(texts: usize) -> String {
    let mut text = String::from(
        "$TTL 300\n\
         @  IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
         @  IN NS  ns.example.test.\n\
         @  IN A   127.0.0.1\n\
         ns IN A   127.0.0.1\n",
    );
    let strings = vec![format!("\"{}\"", "t".repeat(250)); 4].join(" ");
    for n in 0..texts {
        text.push_str(&format!("text{n} IN TXT {strings}\n"));
    }
    text
}

/// A service that holds the zone of `text`, open to a transfer from the addresses in `from`.
pub(crate) fn open(text: &str, from: &[&str]) -> DnsService {
    let read = zone::Zone::read(
        zone::ZoneId::new("example-test").expect("an id this fixture wrote"),
        Name::from_text("example.test.").expect("an apex this fixture wrote"),
        text,
    )
    .expect("a zone this fixture wrote")
    .with_overrides(super::every_address());
    let zones = Arc::new(
        zone::Zones::new(vec![read], zone::Served::Upstream).expect("one zone is one name"),
    );
    let rule = zone::TransferRule::new(
        from.iter()
            .map(|network| dns_proto::IpNet::parse(network).expect("a network this test wrote"))
            .collect(),
    )
    .expect("a rule this fixture wrote");
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        pipeline::Settings {
            zones,
            zone_transfer: zone::TransferRules::new(vec![rule]).expect("one rule"),
            ..service.settings()
        },
    );
    service
}

/// How many records other than the SOA a whole transfer of the zone of `texts(n)` holds.
pub(crate) const fn records_of(texts: usize) -> usize {
    // The NS record, the two A records, and the TXT records.
    texts + 3
}

/// The ID of a message.
pub(crate) fn id_of(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[0], message[1]])
}

/// The reader of a secondary for an AXFR of `example.test` with the ID `id`, with limits that no
/// test reaches.
pub(crate) fn axfr_reader(id: u16) -> Reader {
    Reader::new(
        id,
        Name::from_text("example.test.").expect("an apex this fixture wrote"),
        Mode::Axfr,
        Limits {
            records: 1_000_000,
            messages: 100_000,
            octets: 1 << 30,
        },
    )
}

/// The records of a whole transfer, or the error that ended it.
pub(crate) fn whole(read: Result<Transferred, TransferError>) -> Result<usize, TransferError> {
    match read? {
        Transferred::Whole { records, .. } => Ok(records.len()),
        other => panic!("not a whole zone: {other:?}"),
    }
}

/// The key of the service and of its clients.
pub(crate) const KEY: &str = "xfr.example.test.";

/// The secret of [`KEY`] in the set of the service.
pub(crate) const SECRET: &[u8] = b"the secret of a test, 32 octets.";

/// [`KEY`] with `secret`.
pub(crate) fn key(secret: &[u8]) -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text(KEY).expect("a key name this fixture wrote"),
            TsigAlgorithm::HmacSha256,
            secret,
        )
        .expect("a key this fixture wrote"),
    )
}

/// `service` with [`KEY`] in its set, and a book of its own.
pub(crate) fn keyed(service: DnsService) -> DnsService {
    let mut keys = TsigKeys::new();
    keys.add(
        TsigKey::new(
            &Name::from_text(KEY).expect("a key name this fixture wrote"),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .expect("a key this fixture wrote"),
    )
    .expect("one key is one name");
    service.with_tsig(
        Arc::new(ArcSwap::from_pointee(keys)),
        Arc::new(Replays::new()),
    )
}

/// The seconds of the wall clock.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock past 1970")
        .as_secs()
}

/// `query` signed by [`KEY`] with `secret`, and the client side that checks its answer.
pub(crate) fn signing(mut query: Vec<u8>, secret: &[u8]) -> (Vec<u8>, TsigAsked) {
    let asked = TsigAsked::sign(&mut query, key(secret), now()).expect("a query this test wrote");
    (query, asked)
}

/// The messages that `check` gives back for `messages`, each checked in order. Every message
/// carries a TSIG record: a check of a stream takes unsigned messages between signed ones.
pub(crate) fn checked(check: &mut StreamCheck, messages: &[Vec<u8>]) -> Vec<Vec<u8>> {
    messages
        .iter()
        .enumerate()
        .map(|(at, message)| {
            assert!(
                dns_proto::tsig::find(message)
                    .expect("a message that parses")
                    .is_some(),
                "message {at} carries no TSIG record"
            );
            check
                .next(message, now())
                .unwrap_or_else(|fault| panic!("message {at} does not check: {fault:?}"))
                .into_owned()
        })
        .collect()
}
