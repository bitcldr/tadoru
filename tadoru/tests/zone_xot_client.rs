//! The client of a zone transfer over TLS and over QUIC, `resolver::xot`, against the built binary
//! as its primary (RFC 9103). The secondary side of `zone_xot.rs`: the same server, and in place of
//! a hand-made client the client of the library for the encrypted primaries of a secondary zone.
//! Each test reads both transports from one server: the entry `tls://` first, then `quic://`.
//!
//! The client trusts the server by the pin of the key of its certificate alone, over an empty store
//! of roots, so no chain to an authority is read. Each check that lets a zone through has its
//! refusal beside it: a pin of another key and the pin of the authority beside the pin of the
//! leaf, and a client certificate that no rule names, or none, beside the one that a rule names.
//! An IXFR from an older serial reads its difference, and one from the serial of the server reads
//! that SOA alone.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dns_proto::transfer::{Limits, TransferError, Transferred};
use dns_proto::{InfoCode, KeyPin, Name, RData, Rcode, Serial};
use resolver::UpstreamClient;
use resolver::check_soa::Checked;
use resolver::transfer::{Received, TransferFailed};
use resolver::xot::{
    LinkFailed, PrimaryPolicy, SharedGate, XotAsk, XotCheckFailed, XotClients, XotTransferFailed,
    ZoneTls, pin_of,
};
use rustls::RootCertStore;
use tadoru_core::{EncryptedPrimary, PrimaryProtocol};

mod common;
mod witness;

#[path = "common/xot.rs"]
mod xot;

use xot::{
    FOUR, HOST, Identity, ONE, Primary, THREE, WAIT, lines_with, one_difference, over_tcp,
    sent_lines, sent_over, whole,
};

/// The deadline of a link and of what it asks, as a try of a secondary zone has one.
const UNTIL: Duration = Duration::from_secs(30);

/// The transports of an encrypted primary, in the order in which each test reads them.
const BOTH: [PrimaryProtocol; 2] = [PrimaryProtocol::Tls, PrimaryProtocol::Quic];

/// Limits of a transfer that no test reaches.
const LIMITS: Limits = Limits {
    records: 1_000,
    messages: 100,
    octets: 1 << 20,
};

/// The entry of `primary` over `over`, by the name on its certificate, at its address on loopback.
fn entry(primary: &Primary, over: PrimaryProtocol) -> EncryptedPrimary {
    let port = match over {
        PrimaryProtocol::Tls => primary.tls.port(),
        PrimaryProtocol::Quic => primary.quic.port(),
    };
    EncryptedPrimary::parse(&format!("{}://{HOST}:{port} (127.0.0.1)", over.scheme()))
        .expect("an entry this test writes")
}

/// The apex of the zone of the server.
fn apex() -> Name<'static> {
    Name::from_text("lab.test.")
        .expect("a name this test writes")
        .into_owned()
}

/// The client side of a secondary zone with the two entries of a server: the clients, the policy
/// and the TLS of the zone, and a client of DNS from one source address.
struct Secondary {
    clients: XotClients,
    policy: PrimaryPolicy,
    zone: ZoneTls,
    client: UpstreamClient,
}

/// What one link gave: its SOA check, then each transfer in turn.
struct Taken {
    soa: Result<Checked, XotCheckFailed>,
    transfers: Vec<Result<Transferred, XotTransferFailed>>,
}

impl Secondary {
    /// A zone that asks `primary` from `source`, trusts the keys of `pins`, shows `identity` as the
    /// client identity of the node, and shows it to the primary where `shows` says so.
    fn new(
        primary: &Primary,
        source: Ipv4Addr,
        pins: &[KeyPin],
        identity: Option<&Identity>,
        shows: bool,
    ) -> Self {
        let clients = XotClients::new(Arc::new(RootCertStore::empty()));
        clients.show(identity.map(Identity::shown));
        let entries = BOTH.map(|over| entry(primary, over)).to_vec();
        let policy = PrimaryPolicy::new(entries, pins.to_vec(), shows);
        let zone = ZoneTls::new(&clients, policy.clone()).expect("the TLS of the zone");
        Self {
            clients,
            policy,
            zone,
            client: UpstreamClient::new().with_sources(&[IpAddr::V4(source)]),
        }
    }

    /// One link to `primary` over `over`: the SOA check of the zone, then each of `asks`, then the
    /// close, all on the runtime of `primary`.
    fn take(
        &mut self,
        primary: &Primary,
        over: PrimaryProtocol,
        asks: &[XotAsk<'_>],
    ) -> Result<Taken, LinkFailed> {
        let entry = entry(primary, over);
        let apex = apex();
        primary.runtime.block_on(async {
            let gate: SharedGate = Arc::new(|| true);
            let until = tokio::time::Instant::now() + UNTIL;
            let mut link = self
                .client
                .link(
                    &self.clients,
                    &mut self.zone,
                    &self.policy,
                    &entry,
                    until,
                    &gate,
                )
                .await?;
            let soa = link.check_soa(&apex, None, until).await;
            let mut transfers = Vec::new();
            for ask in asks {
                let transfer = link.transfer(&apex, *ask, None, LIMITS, until).await;
                transfers.push(transfer.map(Received::into_transferred));
            }
            link.close(until).await;
            Ok(Taken { soa, transfers })
        })
    }

    /// [`Secondary::take`], which must link.
    fn taken(&mut self, primary: &Primary, over: PrimaryProtocol, asks: &[XotAsk<'_>]) -> Taken {
        self.take(primary, over, asks).unwrap_or_else(|failed| {
            panic!("no link over {}: {failed}\n{}", over.word(), primary.log())
        })
    }
}

/// The serial of a check that read one.
fn serial(soa: &Result<Checked, XotCheckFailed>) -> Serial {
    match soa {
        Ok(checked) => checked.serial(),
        Err(failed) => panic!("no SOA: {failed}"),
    }
}

/// The transfer of `taken` at `index`, in the form that the helpers of the fixture read.
fn read(taken: &Taken, index: usize) -> Result<Transferred, TransferError> {
    match &taken.transfers[index] {
        Ok(transferred) => Ok(transferred.clone()),
        Err(failed) => panic!("transfer {index} failed: {failed}"),
    }
}

/// The refusal that the server gives a client that no rule names: REFUSED in the first message,
/// with the Extended DNS Error 18 and no text, read as a stream that the reader refused.
fn refused_by_the_rule(transfer: &Result<Transferred, XotTransferFailed>) {
    match transfer {
        Err(XotTransferFailed::Transfer {
            failed,
            extended: Some(extended),
        }) => {
            assert!(
                matches!(
                    **failed,
                    TransferFailed::Stream {
                        source: TransferError::Rcode(Rcode::REFUSED),
                        ..
                    }
                ),
                "{failed}"
            );
            assert_eq!(
                (extended.code(), extended.text()),
                (InfoCode::PROHIBITED, "")
            );
        }
        other => panic!("not the refusal of the rule: {other:?}"),
    }
}

/// The client takes the zone `lab.test` from the binary over TLS and over QUIC by the pin of the
/// key of its certificate, with no root to check a chain. On one link of each transport, the SOA
/// check reads serial 100, and the AXFR reads the whole zone of three records at serial 100. The
/// log names one transfer over each transport, and the metrics count one sent over TLS, one over
/// QUIC and none over TCP. A pin of another key fails the link with `tls-pin` on both, and so does
/// the pin of the authority that signed the certificate: a key above the leaf never matches.
///
/// Breaks: the pin check takes any key; the pin check also takes a key of a certificate above the
/// leaf; the client offers `dot` over QUIC.
#[test]
fn the_client_takes_the_zone_over_tls_and_quic_by_the_pin_of_the_certificate() {
    let primary =
        Primary::start("\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n");
    let other = Identity::new("other.lab.test").pin;
    let authority = pin_of(&primary.ca).expect("the pin of the authority");
    for pin in [other, authority] {
        let mut refused = Secondary::new(&primary, ONE, &[pin], None, false);
        for over in BOTH {
            let address = *entry(&primary, over).address();
            match refused.take(&primary, over, &[XotAsk::Axfr]) {
                Err(failed @ LinkFailed::Pin { primary: at }) if at == address => {
                    assert_eq!(failed.reason(), Some("tls-pin"));
                }
                Err(failed) => panic!("over {}, {pin}: not a pin: {failed}", over.word()),
                Ok(_) => panic!("over {}, the pin {pin} linked", over.word()),
            }
        }
    }

    let mut secondary = Secondary::new(&primary, ONE, &[primary.leaf_pin], None, false);
    for over in BOTH {
        let taken = secondary.taken(&primary, over, &[XotAsk::Axfr]);
        assert_eq!(serial(&taken.soa), Serial::new(100), "over {}", over.word());
        whole(&read(&taken, 0), 2);
    }
    primary.eventually(
        "a line and a count of the transfers over TLS and QUIC",
        |deadline| {
            let (log, page) = (primary.log(), primary.metrics_page(deadline));
            ["tls", "quic"].iter().all(|transport| {
                sent_lines(&log, transport) > 0 && sent_over(&page, transport) > 0.0
            })
        },
    );
    let page = primary.metrics_page(Instant::now() + WAIT);
    let log = primary.log();
    for transport in ["tls", "quic"] {
        assert_eq!(sent_lines(&log, transport), 1, "{transport}:\n{log}");
        assert_eq!(sent_over(&page, transport), 1.0, "{page}");
    }
    assert_eq!(sent_over(&page, "tcp"), 0.0, "{page}");
}

/// The client takes an IXFR from the binary over TLS and over QUIC after a change. An update over
/// plain TCP moves the zone of 24 hosts from serial 100 to 101. Each transport has two links. The
/// first reads the SOA at 101. On the second, the SOA check reads 101 again, the IXFR from the SOA
/// at 100 reads one difference that adds `a.lab.test.` alone, and the IXFR from the SOA that the
/// first link read gives that SOA alone, at 101.
///
/// Breaks: the client sends an AXFR for an IXFR; the server answers an IXFR over TLS and QUIC with
/// the whole zone.
#[test]
fn the_client_takes_an_ixfr_after_a_change_over_tls_and_quic() {
    let primary = Primary::start_wide(
        "\n[[transfer.allow]]\nfrom = [\"127.0.0.1\"]\nencrypted = true\n\
         [[update.allow]]\nfrom = [\"127.0.0.1\"]\nnames = [\"*.lab.test\"]\ntypes = [\"A\"]\n",
    );
    let older = {
        let mut secondary = Secondary::new(&primary, ONE, &[primary.leaf_pin], None, false);
        let taken = secondary.taken(&primary, PrimaryProtocol::Tls, &[]);
        assert_eq!(serial(&taken.soa), Serial::new(100));
        taken.soa.expect("the SOA at 100").soa().clone()
    };
    let mut update = vec![0x51, 0x52, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    update.extend_from_slice(b"\x03lab\x04test\x00\x00\x06\x00\x01\x01a\x03lab\x04test\x00");
    update.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 7]);
    assert_eq!(over_tcp(&primary, ONE, &update).rcode(), Rcode::NOERROR);

    let mut secondary = Secondary::new(&primary, ONE, &[primary.leaf_pin], None, false);
    for over in BOTH {
        let newer = {
            let taken = secondary.taken(&primary, over, &[]);
            taken.soa.expect("the SOA at 101").soa().clone()
        };
        assert_eq!(newer.serial, Serial::new(101), "over {}", over.word());
        let taken = secondary.taken(
            &primary,
            over,
            &[XotAsk::Ixfr(&older), XotAsk::Ixfr(&newer)],
        );
        assert_eq!(serial(&taken.soa), Serial::new(101), "over {}", over.word());
        one_difference(read(&taken, 0));
        match read(&taken, 1) {
            Ok(Transferred::Current { soa }) => {
                assert!(
                    matches!(&soa.rdata, RData::Soa(soa) if soa.serial == Serial::new(101)),
                    "{soa}"
                );
            }
            other => panic!("over {}: not the SOA alone: {other:?}", over.word()),
        }
    }
}

/// A rule of `client_certificate` gives the zone to the client of this server that shows the
/// certificate whose pin it names, and refuses another one. The start logs that the
/// configurations ask for client certificates. Client A shows certificate A, and takes the whole
/// zone over TLS and over QUIC; the log names its pin as `client_key` on two transfers. Client B
/// shows certificate B, and client C shows none: each links, reads serial 100 from the SOA check,
/// and gets REFUSED with code 18 and no text to its AXFR over both, as a stream that the reader
/// refused. The log names no transfer to B or C.
///
/// Breaks: the rule names the pin of B; a rule takes any client key; the zone shows no certificate
/// where the policy asks for one; the server reads no client key over QUIC.
#[test]
fn a_pinned_rule_gives_the_zone_to_the_client_certificate_that_it_names_and_refuses_another() {
    let a = Identity::new("a.client.test");
    let b = Identity::new("b.client.test");
    let primary = Primary::start(&format!(
        "\n[[transfer.allow]]\nclient_certificate = [\"{}\"]\n",
        a.pin
    ));
    primary.wait_for_line("the configurations of DoT and DoQ now ask for client certificates");

    let mut with_a = Secondary::new(&primary, ONE, &[primary.leaf_pin], Some(&a), true);
    for over in BOTH {
        let taken = with_a.taken(&primary, over, &[XotAsk::Axfr]);
        assert_eq!(serial(&taken.soa), Serial::new(100), "over {}", over.word());
        whole(&read(&taken, 0), 2);
    }
    let others = [
        (
            THREE,
            Secondary::new(&primary, THREE, &[primary.leaf_pin], Some(&b), true),
        ),
        (
            FOUR,
            Secondary::new(&primary, FOUR, &[primary.leaf_pin], None, false),
        ),
    ];
    for (source, mut secondary) in others {
        for over in BOTH {
            let taken = secondary.taken(&primary, over, &[XotAsk::Axfr]);
            assert_eq!(
                serial(&taken.soa),
                Serial::new(100),
                "{source} over {}",
                over.word()
            );
            refused_by_the_rule(&taken.transfers[0]);
        }
    }

    let keyed_lines = || {
        lines_with(
            &primary.log(),
            &["sent a zone transfer", &format!("client_key={}", a.pin)],
        )
        .len()
    };
    primary.eventually("two lines of transfers that name the pin of A", |_| {
        keyed_lines() >= 2
    });
    let log = primary.log();
    assert_eq!(keyed_lines(), 2, "{log}");
    assert_eq!(
        lines_with(&log, &["sent a zone transfer"]).len(),
        2,
        "{log}"
    );
    for transport in ["tls", "quic"] {
        assert_eq!(sent_lines(&log, transport), 1, "{transport}:\n{log}");
    }
}
