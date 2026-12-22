//! The words of a failed link and of a refused exchange without the primary, which a try writes
//! after the primary and the reason, and which the display of each failure reuses.

use std::net::SocketAddr;

use dns_proto::{Rcode, RecordType};

use super::exchange::{LIMITS, Primary, apex, coded, kind, soa_data, until};
use super::fake::Reply;
use super::open;
use crate::UpstreamError;
use crate::check_soa::CheckFailed;
use crate::transfer::TransferFailed;
use crate::xot::extended::Extended;
use crate::xot::{LinkFailed, XotAsk, XotCheckFailed, XotTransferFailed, ZoneTlsError};

/// The primary of the failures of these tests.
fn primary() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 7], 8853))
}

/// Each failure with a reason, one of each variant.
fn with_reasons() -> Vec<LinkFailed> {
    let primary = primary();
    vec![
        LinkFailed::Connect { primary },
        LinkFailed::Refused { primary },
        LinkFailed::Handshake {
            primary,
            category: String::from("the connection ended: unexpected end of file"),
        },
        LinkFailed::Certificate {
            primary,
            category: "the certificate has expired",
        },
        LinkFailed::Pin { primary },
        LinkFailed::Alpn {
            primary,
            alpn: "dot",
        },
        LinkFailed::ClientCertificate { primary, alert: 42 },
        LinkFailed::NoIdentity { primary },
        LinkFailed::Unbuilt {
            primary,
            source: ZoneTlsError(rustls::Error::General(String::from("a test"))),
        },
    ]
}

/// The words of a failure with a reason hold no part of the address of the primary, and its
/// display is the primary, a colon, and the words. A failure of DNS over QUIC reads with no colon.
/// A failure with no reason has no words.
///
/// Break: words with the primary in them, or the failure of DNS over QUIC with a colon.
#[test]
fn the_words_of_a_failed_link_hold_no_primary_and_the_display_reuses_them() {
    let address = primary();
    for failed in with_reasons() {
        assert!(failed.reason().is_some(), "{failed:?}");
        let words = failed.words().expect("words for a failure with a reason");
        assert!(!words.contains("192.0.2.7"), "{words}");
        assert!(!words.contains("8853"), "{words}");
        assert_eq!(failed.to_string(), format!("{address}: {words}"));
    }
    let quic = LinkFailed::QuicProtocol {
        primary: address,
        reason: "an ID that is not 0",
    };
    let words = quic.words().expect("words of DNS over QUIC");
    assert!(words.starts_with("broke DNS over QUIC: "), "{words}");
    assert!(!words.contains("192.0.2.7"), "{words}");
    assert_eq!(quic.to_string(), format!("{address} {words}"));
    for failed in [
        LinkFailed::NotOfZone { primary: address },
        LinkFailed::Withdrawn { primary: address },
        LinkFailed::Broken { primary: address },
        LinkFailed::Stray { primary: address },
    ] {
        assert_eq!(failed.words(), None, "{failed}");
        assert!(failed.to_string().contains("192.0.2.7:8853"), "{failed}");
    }
}

/// A refusal of the SOA query and of the IXFR gives its words without the primary, with the code
/// and the escaped text of its Extended DNS Error, and the display is the primary and the words.
/// Every other failure of an exchange has none.
///
/// Break: the Extended DNS Error left out of the words of a refusal.
#[tokio::test]
async fn a_refusal_gives_its_words_with_the_extended_error_and_no_primary() {
    let mut primary = Primary::start(|index, query| match (kind(query), index) {
        (RecordType::SOA, 0) => Reply::of(vec![coded(query, Rcode::REFUSED, Some((18, "no é")))]),
        (RecordType::IXFR, _) => {
            Reply::of(vec![coded(query, Rcode::NOTIMP, Some((21, "not here")))])
        }
        _ => Reply::of(vec![coded(query, Rcode::SERVFAIL, None)]),
    })
    .await;
    let address = primary.fake.address;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let refused = link.check_soa(&apex(), None, until()).await.unwrap_err();
    assert!(
        matches!(refused, XotCheckFailed::Refused { .. }),
        "{refused}"
    );
    let words = refused.refusal().expect("the words of a refusal");
    assert_eq!(
        words,
        "refused the SOA query over the link, with the Extended DNS Error 18 (Prohibited): \
         no \\xc3\\xa9"
    );
    assert_eq!(refused.to_string(), format!("{address} {words}"));
    let copy = soa_data(5);
    let refused = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await
        .unwrap_err();
    assert!(
        matches!(refused, XotTransferFailed::Refused { .. }),
        "{refused}"
    );
    let words = refused.refusal().expect("the words of a refusal");
    assert!(
        words.starts_with("answered the IXFR with NOTIMP, with the Extended DNS Error 21"),
        "{words}"
    );
    assert!(words.ends_with(": not here"), "{words}");
    assert!(!words.contains(&address.to_string()), "{words}");
    assert_eq!(refused.to_string(), format!("{address} {words}"));

    let failed = link.check_soa(&apex(), None, until()).await.unwrap_err();
    assert!(matches!(failed, XotCheckFailed::Check { .. }), "{failed}");
    assert_eq!(failed.refusal(), None);
    let broken = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
        .unwrap_err();
    assert!(
        matches!(broken, XotTransferFailed::Link(LinkFailed::Broken { .. })),
        "{broken}"
    );
    assert_eq!(broken.refusal(), None);
    let failed = XotCheckFailed::Link(LinkFailed::Broken { primary: address });
    assert_eq!(failed.refusal(), None);
    let mut link = primary.link(&gate).await;
    let failed = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
        .unwrap_err();
    assert!(
        matches!(failed, XotTransferFailed::Transfer { .. }),
        "{failed}"
    );
    assert_eq!(failed.refusal(), None);
}

/// Each failure of a link and of an exchange displays the text that it displayed before its words
/// went apart from the primary, word for word.
///
/// Break: one word of the words changed.
#[test]
fn each_failure_displays_its_text_of_before_word_for_word() {
    let p = primary();
    let unbuilt = rustls::Error::General(String::from("a test"));
    let socket = UpstreamError::NoSocketsLeft { limit: 1 };
    let socket_text = socket.to_string();
    let links: Vec<(LinkFailed, String)> = vec![
        (
            LinkFailed::Connect { primary: p },
            format!("{p}: the connect and the handshake of TLS did not end in time"),
        ),
        (
            LinkFailed::Refused { primary: p },
            format!("{p}: the primary refused the connection"),
        ),
        (
            LinkFailed::Handshake {
                primary: p,
                category: String::from("a category"),
            },
            format!("{p}: the handshake of TLS failed: a category"),
        ),
        (
            LinkFailed::Certificate {
                primary: p,
                category: "expired",
            },
            format!("{p}: the certificate of the primary was refused: expired"),
        ),
        (
            LinkFailed::Pin { primary: p },
            format!("{p}: the key of the primary matches no pin of primary_pins"),
        ),
        (
            LinkFailed::Alpn {
                primary: p,
                alpn: "doq",
            },
            format!("{p}: the primary agreed no ALPN doq"),
        ),
        (
            LinkFailed::ClientCertificate {
                primary: p,
                alert: 116,
            },
            format!("{p}: the primary refused the client certificate, with the alert 116"),
        ),
        (
            LinkFailed::NoIdentity { primary: p },
            format!(
                "{p}: the zone shows the client identity of this node, and it has none that \
                 reads, so nothing went out"
            ),
        ),
        (
            LinkFailed::NotOfZone { primary: p },
            format!("{p} is not a primary of the zone, so nothing went out"),
        ),
        (
            LinkFailed::Withdrawn { primary: p },
            format!(
                "a revision changed how the zone asks its primaries, so nothing more went to {p}"
            ),
        ),
        (
            LinkFailed::Broken { primary: p },
            format!("{p}: the link broke in an earlier exchange, so nothing went out"),
        ),
        (
            LinkFailed::Stray { primary: p },
            format!("{p} sent a frame that answers no query of the link"),
        ),
        (
            LinkFailed::QuicProtocol {
                primary: p,
                reason: "an ID that is not 0",
            },
            format!("{p} broke DNS over QUIC: an ID that is not 0"),
        ),
        (
            LinkFailed::Unbuilt {
                primary: p,
                source: ZoneTlsError(unbuilt.clone()),
            },
            format!("{p}: the TLS client of the zone could not be built: {unbuilt}"),
        ),
        (LinkFailed::Socket(socket), socket_text),
    ];
    for (failed, before) in links {
        assert_eq!(failed.to_string(), before, "{failed:?}");
    }
    let extended = || Some(Extended::of_parts_for_tests(18, "no é"));
    let with = ", with the Extended DNS Error 18 (Prohibited): no \\xc3\\xa9";
    let checks = [
        (
            XotCheckFailed::Link(LinkFailed::Broken { primary: p }),
            format!("{p}: the link broke in an earlier exchange, so nothing went out"),
        ),
        (
            XotCheckFailed::Refused {
                primary: p,
                extended: None,
            },
            format!("{p} refused the SOA query over the link"),
        ),
        (
            XotCheckFailed::Refused {
                primary: p,
                extended: extended(),
            },
            format!("{p} refused the SOA query over the link{with}"),
        ),
        (
            XotCheckFailed::Check {
                failed: Box::new(CheckFailed::Code {
                    primary: p,
                    rcode: Rcode::SERVFAIL,
                }),
                extended: extended(),
            },
            format!("{p} answered the SOA query with SERVFAIL{with}"),
        ),
    ];
    for (failed, before) in checks {
        assert_eq!(failed.to_string(), before, "{failed:?}");
    }
    let transfers = [
        (
            XotTransferFailed::Link(LinkFailed::Stray { primary: p }),
            format!("{p} sent a frame that answers no query of the link"),
        ),
        (
            XotTransferFailed::Refused {
                primary: p,
                rcode: Rcode::FORMERR,
                extended: None,
            },
            format!("{p} answered the IXFR with FORMERR"),
        ),
        (
            XotTransferFailed::Refused {
                primary: p,
                rcode: Rcode::REFUSED,
                extended: extended(),
            },
            format!("{p} answered the IXFR with REFUSED{with}"),
        ),
        (
            XotTransferFailed::Transfer {
                failed: Box::new(TransferFailed::Overran { primary: p }),
                extended: None,
            },
            format!("the transfer from {p} did not end before its deadline"),
        ),
    ];
    for (failed, before) in transfers {
        assert_eq!(failed.to_string(), before, "{failed:?}");
    }
}
