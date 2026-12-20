//! A signed try over TLS: the SOA query and the transfer under a TSIG key, as over TCP, and the
//! padding of a signed query, which ends on the block of 128 octets with its TSIG record.

use std::sync::Arc;

use dns_proto::{Name, Rcode, Serial};
use tadoru_core::tsig::testing::stream_for_tests;
use tadoru_core::tsig::{Judged, Replays, Signed, TsigAlgorithm, judge};
use tadoru_core::{Transport, TsigKey, TsigKeys};

use super::exchange::{
    LIMITS, Primary, answer, apex, coded, soa, soa_data, until, whole, whole_zone,
};
use super::fake::Reply;
use super::open;
use crate::check_soa::CheckFailed;
use crate::client::unix_now;
use crate::transfer::TransferFailed;
use crate::xot::{XotAsk, XotCheckFailed, XotTransferFailed};

const SECRET: &[u8] = b"the secret of a test, 32 octets.";

fn key() -> Arc<TsigKey> {
    Arc::new(
        TsigKey::new(
            &Name::from_text("xfr.lab.example.").unwrap(),
            TsigAlgorithm::HmacSha256,
            SECRET,
        )
        .unwrap(),
    )
}

/// The judge of the primary over the query `wire`, which the key of the test signed.
fn signed(wire: &[u8]) -> Signed {
    let key = key();
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(key.name(), key.algorithm(), SECRET).unwrap())
        .unwrap();
    match judge(wire, &keys, &Replays::new(), Transport::Tcp, unix_now()) {
        Judged::Signed(signed) => signed,
        other => panic!("a query that the key signs: {other:?}"),
    }
}

/// `bodies`, each signed for the query `wire`.
fn signed_frames(wire: &[u8], bodies: impl FnOnce(&[u8]) -> Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let signed = signed(wire);
    let bodies = bodies(signed.request());
    let signs = vec![true; bodies.len()];
    stream_for_tests(&signed, &bodies, &signs, unix_now()).unwrap()
}

/// A signed SOA query and a signed AXFR read their signed answers, and each signed query, its TSIG
/// record included, ends on the block of 128 octets. An unsigned answer to a signed query fails.
///
/// Break: no TSIG check over TLS, or the padding with no room for the TSIG record.
#[tokio::test]
async fn a_signed_try_over_tls_checks_each_answer() {
    let mut primary = Primary::start(|_, query| match super::exchange::kind(query) {
        dns_proto::RecordType::SOA => Reply::of(signed_frames(query, |query| {
            vec![answer(query, vec![soa(7)])]
        })),
        _ => Reply::of(signed_frames(query, whole)),
    })
    .await;
    let gate = open();
    let key = key();
    let mut link = primary.link(&gate).await;
    let checked = link.check_soa(&apex(), Some(&key), until()).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    let received = link
        .transfer(&apex(), XotAsk::Axfr, Some(&key), LIMITS, until())
        .await
        .unwrap();
    assert_eq!(received.transferred(), &whole_zone());
    link.close(until()).await;
    let seen = primary.fake.seen(1).await;
    for query in &seen[0].queries {
        assert_eq!(
            query.len() % 128,
            0,
            "a signed query of {} octets",
            query.len()
        );
    }

    let mut unsigned =
        Primary::start(|_, query| Reply::of(vec![answer(signed(query).request(), vec![soa(7)])]))
            .await;
    let mut link = unsigned.link(&gate).await;
    let failed = link.check_soa(&apex(), Some(&key), until()).await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Tsig { .. })
        ),
        "{failed:?}"
    );
}

/// An unsigned REFUSED to a signed IXFR allows no fall back: the check of the stream fails, and
/// the link breaks.
///
/// Break: a fall back with no TSIG check of the refusal.
#[tokio::test]
async fn an_unsigned_refusal_under_a_key_breaks_the_link() {
    let mut primary = Primary::start(|_, query| {
        Reply::of(vec![coded(signed(query).request(), Rcode::REFUSED, None)])
    })
    .await;
    let gate = open();
    let key = key();
    let mut link = primary.link(&gate).await;
    let copy = soa_data(5);
    let failed = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), Some(&key), LIMITS, until())
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotTransferFailed::transfer),
            Some(TransferFailed::Tsig { .. })
        ),
        "{failed:?}"
    );
    assert!(!link.is_open());
}
