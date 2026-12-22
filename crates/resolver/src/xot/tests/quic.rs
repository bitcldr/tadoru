//! A link over QUIC against a fake primary of DoQ: the gated socket alone, the endpoint and the
//! streams of a try, the FIN of each answer, the checks of RFC 9250 section 4.3.3, the cases of a
//! link over TLS over DoQ, the map of the errors of quinn, a cancel, and a revocation counted at a
//! relay.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use dns_proto::transfer::{TransferError, Transferred};
use dns_proto::{Edns, Message, Rcode, RecordType};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rustls::RootCertStore;
use tokio::time::Instant;

use super::exchange::{
    LIMITS, answer, apex, coded, kind, parsed, soa, soa_data, until, whole, whole_zone,
};
use super::fake::{Authority, Cert, Clients, Setup, self_signed};
use super::quic_fake::{QuicAnswers, QuicFake, QuicOptions, QuicReply, UdpRelay};
use super::{NAME, open, zone_policy};
use crate::UpstreamClient;
use crate::connect_exact::CONNECT_WAIT;
use crate::transfer::TransferFailed;
use crate::xot::hooks::Step;
use crate::xot::socket::GatedSocket;
use crate::xot::{
    Link, LinkFailed, PrimaryPolicy, SharedGate, XotAsk, XotCheckFailed, XotClients,
    XotTransferFailed, ZoneTls,
};

/// A socket of a test that counts its sends and never receives.
#[derive(Debug, Default)]
pub(super) struct Counting {
    pub(super) sends: AtomicUsize,
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for Counting {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, _transmit: &Transmit<'_>) -> io::Result<()> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _buffers: &mut [io::IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)))
    }

    fn max_transmit_segments(&self) -> usize {
        64
    }
}

fn transmit(contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination: SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

/// A send whose gate failed answers that it went, and sends nothing.
///
/// Break: `try_send` not gated, or an error after the gate fails.
#[test]
fn a_closed_gate_answers_ok_and_sends_nothing() {
    let inner = Arc::new(Counting::default());
    let socket = GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(|| false),
        until(),
        Arc::default(),
    );
    assert!(socket.try_send(&transmit(b"datagram")).is_ok());
    assert_eq!(inner.sends.load(Ordering::SeqCst), 0);
    let open = GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(|| true),
        until(),
        Arc::default(),
    );
    assert!(open.try_send(&transmit(b"datagram")).is_ok());
    assert_eq!(inner.sends.load(Ordering::SeqCst), 1);
}

/// The gated socket takes one datagram for each send, whatever its inner socket takes.
///
/// Break: more than one datagram for each send.
#[test]
fn a_gated_socket_sends_one_datagram_for_each_call_over_an_inner_socket_of_64() {
    let socket = GatedSocket::new(
        Arc::new(Counting::default()),
        Arc::new(|| true),
        until(),
        Arc::default(),
    );
    assert_eq!(socket.max_transmit_segments(), 1);
}

/// The driver of the connection and the driver of the endpoint pass the gate one at a time. A
/// sends past its gate and pauses before its send. B reaches its attempt to take the lock. The
/// turn moves, A sends, and B fails its gate.
///
/// Break: the gate asked outside the lock of a send.
#[test]
fn two_senders_pass_the_gate_one_at_a_time() {
    let inner = Arc::new(Counting::default());
    let turn = Arc::new(AtomicU64::new(1));
    let read = Arc::clone(&turn);
    let socket = Arc::new(GatedSocket::new(
        Arc::clone(&inner) as _,
        Arc::new(move || read.load(Ordering::SeqCst) == 1),
        until(),
        Arc::default(),
    ));
    let (paused, reached) = (Step::held(), Step::passing());
    socket.hooks.plan(None, Some(Arc::clone(&paused)));
    socket.hooks.plan(Some(Arc::clone(&reached)), None);
    let first = {
        let socket = Arc::clone(&socket);
        std::thread::spawn(move || socket.try_send(&transmit(b"a")).is_ok())
    };
    paused.wait_reached();
    let second = {
        let socket = Arc::clone(&socket);
        std::thread::spawn(move || socket.try_send(&transmit(b"b")).is_ok())
    };
    reached.wait_reached();
    std::thread::sleep(Duration::from_millis(50));
    turn.store(2, Ordering::SeqCst);
    paused.release();
    assert!(first.join().unwrap());
    assert!(second.join().unwrap());
    assert_eq!(inner.sends.load(Ordering::SeqCst), 1);
}

/// A fake primary over DoQ with a pinned certificate, and the TLS of its zone.
pub(super) struct Primary {
    pub(super) fake: QuicFake,
    pub(super) clients: XotClients,
    pub(super) policy: PrimaryPolicy,
    pub(super) zone: ZoneTls,
    pub(super) entry: tadoru_core::EncryptedPrimary,
    pub(super) leaf: Cert,
}

impl Primary {
    pub(super) async fn start(
        answers: impl Fn(usize, &[u8]) -> QuicReply + Send + Sync + 'static,
    ) -> Self {
        Self::with(answers, |_| {}, None).await
    }

    async fn with(
        answers: impl Fn(usize, &[u8]) -> QuicReply + Send + Sync + 'static,
        setup: impl FnOnce(&mut Setup),
        window: Option<u32>,
    ) -> Self {
        let options = QuicOptions {
            window,
            holds: window.is_some(),
            ..QuicOptions::default()
        };
        Self::with_options(answers, setup, options).await
    }

    pub(super) async fn with_options(
        answers: impl Fn(usize, &[u8]) -> QuicReply + Send + Sync + 'static,
        setup: impl FnOnce(&mut Setup),
        options: QuicOptions,
    ) -> Self {
        let leaf = self_signed(&[NAME]);
        let mut fake_setup = Setup::dot(leaf.certified());
        setup(&mut fake_setup);
        let shows = fake_setup.clients != Clients::Off;
        let answers: QuicAnswers = Arc::new(answers);
        let fake = QuicFake::start_with(fake_setup, answers, options).await;
        let entry = entry_of(NAME, fake.address);
        let policy = zone_policy(&entry, &[leaf.pin()], shows);
        let clients = XotClients::new(Arc::new(RootCertStore::empty()));
        let zone = ZoneTls::new(&clients, policy.clone()).unwrap();
        Self {
            fake,
            clients,
            policy,
            zone,
            entry,
            leaf,
        }
    }

    pub(super) async fn linked<'g>(
        &mut self,
        gate: &'g SharedGate,
    ) -> Result<Link<'g>, LinkFailed> {
        UpstreamClient::new()
            .link(
                &self.clients,
                &mut self.zone,
                &self.policy,
                &self.entry,
                until(),
                gate,
            )
            .await
    }

    pub(super) async fn link<'g>(&mut self, gate: &'g SharedGate) -> Link<'g> {
        self.linked(gate).await.expect("a link")
    }
}

pub(super) fn entry_of(name: &str, address: SocketAddr) -> tadoru_core::EncryptedPrimary {
    tadoru_core::EncryptedPrimary::parse(&format!("quic://{name}:{} (127.0.0.1)", address.port()))
        .unwrap()
}

/// A try over QUIC binds an endpoint of its own from the source of the source rule, and its close
/// ends the connection with `DOQ_NO_ERROR` and gives the place of the budget back.
///
/// Break: the endpoint kept after the try.
#[tokio::test]
async fn a_try_over_quic_binds_an_endpoint_of_its_own_from_the_source_rule_and_closes_it_with_doq_no_error()
 {
    let mut primary =
        Primary::start(|_, query| QuicReply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    let client = UpstreamClient::new().with_sources(&[source]);
    let mut link = client
        .link(
            &primary.clients,
            &mut primary.zone,
            &primary.policy,
            &primary.entry,
            until(),
            &gate,
        )
        .await
        .unwrap();
    assert_eq!(client.budget().in_flight(), 1);
    link.check_soa(&apex(), None, until()).await.unwrap();
    link.close(until()).await;
    let seen = primary.fake.seen(1).await;
    assert_eq!(seen[0].source.map(|source| source.ip()), Some(source));
    assert_eq!(seen[0].close_code(), Some(0));
    let back = tokio::time::timeout(Duration::from_secs(5), async {
        while client.budget().in_flight() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "the place of the budget never came back");
}

/// Each query goes on a stream of its own, with the ID 0 and a FIN, one connection for all. The
/// fake reads each query to its FIN before it answers, so a read before the FIN gets nothing.
///
/// Break: one stream for two queries, or the read before the FIN of the query.
#[tokio::test]
async fn each_query_goes_on_a_stream_of_its_own_with_id_0_and_a_fin_before_its_read() {
    let mut primary = Primary::start(|_, query| match kind(query) {
        RecordType::SOA => QuicReply::of(vec![answer(query, vec![soa(7)])]),
        RecordType::IXFR => QuicReply::of(vec![coded(query, Rcode::NOTIMP, None)]),
        _ => QuicReply::of(whole(query)),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    let copy = soa_data(5);
    let refused = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    assert!(
        matches!(refused, Err(XotTransferFailed::Refused { .. })),
        "{refused:?}"
    );
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert_eq!(received.unwrap().transferred(), &whole_zone());
    link.close(until()).await;
    let seen = primary.fake.seen(1).await;
    let kinds: Vec<_> = seen[0].queries.iter().map(|query| kind(query)).collect();
    assert_eq!(kinds, [RecordType::SOA, RecordType::IXFR, RecordType::AXFR]);
    for query in &seen[0].queries {
        assert_eq!(parsed(query).id, 0);
        assert_eq!(query.len() % 128, 0, "a query of {} octets", query.len());
    }
}

/// The frames of a whole SOA answer and of a whole zone end with the FIN. Octets after the last
/// message, after the SOA answer, or a frame cut by the FIN, break the protocol and close with
/// `DOQ_PROTOCOL_ERROR`. A FIN between two messages before the end leaves the transfer unfinished.
///
/// Break: no wait for the FIN after a whole answer, octets after it taken, or a cut frame read as
/// unfinished.
#[tokio::test]
async fn the_fin_after_the_last_message_ends_each_answer() {
    let mut whole_one = Primary::start(|_, query| QuicReply::of(whole(query))).await;
    let gate = open();
    let mut link = whole_one.link(&gate).await;
    assert_eq!(
        link.transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await
            .unwrap()
            .transferred(),
        &whole_zone()
    );

    let after_soa = |_: usize, query: &[u8]| {
        let mut reply = QuicReply::of(vec![answer(query, vec![soa(7)])]);
        reply.raw = vec![0x00, 0x01, 0xff];
        reply
    };
    let mut primary = Primary::start(after_soa).await;
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::QuicProtocol {
                reason: "octets after the answer",
                ..
            }))
        ),
        "{failed:?}"
    );
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].close_code(), Some(2));

    let cases: [(&str, Answer, &str); 2] = [
        (
            "after the last message",
            |query| {
                let mut reply = QuicReply::of(whole(query));
                reply.frames.push(answer(query, vec![soa(7)]));
                reply
            },
            "octets after the answer",
        ),
        (
            "a cut frame",
            |query| {
                let mut reply = QuicReply::of(whole(query)[..2].to_vec());
                reply.raw = vec![0x00, 0x40, 0x12];
                reply
            },
            "a frame cut by the end of its stream",
        ),
    ];
    for (case, reply, words) in cases {
        let mut primary = Primary::start(move |_, query| reply(query)).await;
        let mut link = primary.link(&gate).await;
        match link
            .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await
        {
            Err(XotTransferFailed::Link(LinkFailed::QuicProtocol { reason, .. })) => {
                assert_eq!(reason, words, "{case}");
            }
            other => panic!("{case}: {other:?}"),
        }
        drop(link);
        assert_eq!(
            primary.fake.seen(1).await[0].close_code(),
            Some(2),
            "{case}"
        );
    }

    let mut early = Primary::start(|_, query| QuicReply::of(whole(query)[..2].to_vec())).await;
    let mut link = early.link(&gate).await;
    let failed = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotTransferFailed::transfer),
            Some(TransferFailed::Stream {
                source: TransferError::Unfinished,
                ..
            })
        ),
        "{failed:?}"
    );
}

/// The reply of a fake to one query.
type Answer = fn(&[u8]) -> QuicReply;

/// An SOA answer whose stream never ends fails within the wait of the check.
///
/// Break: no wait for the FIN after a whole SOA answer.
#[tokio::test]
async fn an_soa_answer_without_its_fin_fails_within_the_wait() {
    let mut primary = Primary::start(|_, query| {
        let mut reply = QuicReply::of(vec![answer(query, vec![soa(7)])]);
        reply.fin = false;
        reply
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(failed.is_err(), "{failed:?}");
    assert!(!link.is_open());
}

/// A refusal of the IXFR whose stream never ends allows no fall back: the link breaks, and no
/// stream of the AXFR opens.
///
/// Break: no wait for the FIN after a refusal that allows the fall back.
#[tokio::test]
async fn a_refusal_without_its_fin_allows_no_fall_back() {
    let mut primary = Primary::start(|_, query| {
        let mut reply = QuicReply::of(vec![coded(query, Rcode::REFUSED, None)]);
        reply.fin = false;
        reply
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let copy = soa_data(5);
    let short = Instant::now() + Duration::from_secs(3);
    let failed = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, short)
        .await;
    assert!(
        !matches!(failed, Err(XotTransferFailed::Refused { .. })) && failed.is_err(),
        "{failed:?}"
    );
    assert!(!link.is_open());
    let again = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(
        matches!(
            again,
            Err(XotTransferFailed::Link(LinkFailed::Broken { .. }))
        ),
        "{again:?}"
    );
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].queries.len(), 1);
}

/// `message` with the option edns-tcp-keepalive in its OPT record.
fn with_keepalive(message: Vec<u8>) -> Vec<u8> {
    let mut parsed = Message::parse(&message).unwrap().into_owned();
    let edns = parsed.edns.take().unwrap();
    let mut options = Vec::new();
    for (code, value) in edns.options() {
        options.extend(code.to_be_bytes());
        options.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        options.extend(value);
    }
    options.extend([0x00, 0x0b, 0x00, 0x00]);
    let mut wire = Vec::new();
    parsed.edns = Some(Edns::new(edns.payload_size));
    parsed.write(&mut wire).unwrap();
    // The OPT record is the last record: its length of data and its data go at the end.
    let length = wire.len();
    let data = u16::try_from(options.len()).unwrap();
    wire[length - 2..].copy_from_slice(&data.to_be_bytes());
    wire.extend(options);
    wire
}

/// edns-tcp-keepalive in the second message of an AXFR breaks the protocol, and the client closes
/// with `DOQ_PROTOCOL_ERROR`. The same stream without it reads whole.
///
/// Break: no check of the option, or the check after the reader.
#[tokio::test]
async fn edns_tcp_keepalive_in_the_second_message_of_an_axfr_fails_with_quic_protocol_and_doq_protocol_error()
 {
    let mut primary = Primary::start(|_, query| {
        let mut frames = whole(query);
        frames[1] = with_keepalive(frames[1].clone());
        QuicReply::of(frames)
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    match link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
    {
        Err(XotTransferFailed::Link(failed @ LinkFailed::QuicProtocol { .. })) => {
            assert_eq!(failed.reason(), Some("quic-protocol"));
            assert_eq!(
                failed.to_string(),
                format!(
                    "{} broke DNS over QUIC: a message with the option edns-tcp-keepalive",
                    primary.fake.address
                )
            );
        }
        other => panic!("{other:?}"),
    }
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].close_code(), Some(2));
}

/// edns-tcp-keepalive in an SOA answer breaks the protocol too.
///
/// Break: the check of the option on the transfer alone.
#[tokio::test]
async fn edns_tcp_keepalive_in_the_soa_answer_fails_with_quic_protocol() {
    let mut primary =
        Primary::start(|_, query| QuicReply::of(vec![with_keepalive(answer(query, vec![soa(7)]))]))
            .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::QuicProtocol { .. }))
        ),
        "{failed:?}"
    );
}

/// An ID of 1 breaks the protocol, in an SOA answer and in the first and a later message of a
/// transfer. The ID 0 is the control of each.
///
/// Break: no check of the ID, or the close left to the drop.
#[tokio::test]
async fn an_id_of_1_fails_with_quic_protocol_and_doq_protocol_error() {
    let with_one = |mut message: Vec<u8>| {
        message[..2].copy_from_slice(&[0, 1]);
        message
    };
    let mut soa_one =
        Primary::start(move |_, query| QuicReply::of(vec![with_one(answer(query, vec![soa(7)]))]))
            .await;
    let gate = open();
    let mut link = soa_one.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::QuicProtocol {
                reason: "a message with an ID other than 0",
                ..
            }))
        ),
        "{failed:?}"
    );
    drop(link);
    assert_eq!(soa_one.fake.seen(1).await[0].close_code(), Some(2));
    for at in [0, 1] {
        let mut primary = Primary::start(move |_, query| {
            let mut frames = whole(query);
            frames[at] = with_one(frames[at].clone());
            QuicReply::of(frames)
        })
        .await;
        let mut link = primary.link(&gate).await;
        let failed = link
            .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await;
        assert!(
            matches!(
                failed,
                Err(XotTransferFailed::Link(LinkFailed::QuicProtocol { .. }))
            ),
            "{at}: {failed:?}"
        );
        drop(link);
        assert_eq!(primary.fake.seen(1).await[0].close_code(), Some(2), "{at}");
    }
}

/// The trust of a link over DoQ, as over TLS: a pin and another pin, another name with the chain,
/// an authority outside the store, another key, and no ALPN in common.
///
/// Break: the chain or the pins mapped another way over QUIC, or the close 0x178 mapped to a
/// failure of the handshake.
#[tokio::test]
async fn a_link_over_doq_authenticates_the_primary_as_over_tls() {
    let gate = open();
    let mut pinned =
        Primary::start(|_, query| QuicReply::of(vec![answer(query, vec![soa(7)])])).await;
    assert!(pinned.linked(&gate).await.is_ok());
    pinned.policy = zone_policy(&pinned.entry, &[self_signed(&[NAME]).pin()], false);
    let failed = pinned.linked(&gate).await;
    assert!(matches!(failed, Err(LinkFailed::Pin { .. })), "{failed:?}");

    let (outside, inside) = (Authority::new(), Authority::new());
    let mut setup = Setup::dot(outside.issue(&[NAME]).certified());
    setup.answers = None;
    let fake = QuicFake::start(
        setup,
        Arc::new(|_, query: &[u8]| QuicReply::of(whole(query))),
        None,
    )
    .await;
    for (name, roots, words) in [
        (NAME, inside.roots(), "an unknown authority"),
        ("ns2.lab.test", outside.roots(), "the name does not match"),
    ] {
        let entry = entry_of(name, fake.address);
        let policy = zone_policy(&entry, &[], false);
        let clients = XotClients::new(roots);
        let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
        let failed = UpstreamClient::new()
            .link(&clients, &mut zone, &policy, &entry, until(), &gate)
            .await;
        match failed {
            Err(LinkFailed::Certificate { category, .. }) => assert_eq!(category, words, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }

    let (leaf, other) = (self_signed(&[NAME]), self_signed(&[NAME]));
    let forged = QuicFake::start(
        Setup::dot(leaf.with_key_of(&other)),
        Arc::new(|_, query: &[u8]| QuicReply::of(whole(query))),
        None,
    )
    .await;
    let entry = entry_of(NAME, forged.address);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    match UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, until(), &gate)
        .await
    {
        Err(LinkFailed::Handshake { category, .. }) => {
            assert_eq!(
                category,
                "the handshake was not signed by the key of the certificate"
            );
        }
        other => panic!("{other:?}"),
    }

    let mut setup = Setup::dot(leaf.certified());
    setup.alpn = Some(b"xx");
    let foreign = QuicFake::start(
        setup,
        Arc::new(|_, query: &[u8]| QuicReply::of(whole(query))),
        None,
    )
    .await;
    let entry = entry_of(NAME, foreign.address);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let failed = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, until(), &gate)
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Alpn { alpn: "doq", .. })),
        "{failed:?}"
    );
}

/// The sessions and the identity over DoQ: a second link resumes, a replace makes a full handshake
/// that shows the new key, a change of the pins drops the sessions of DoQ, a removal connects
/// nowhere, and a zone that shows none keeps its sessions over a replace.
///
/// Break: the configuration of DoQ built as a clone of the one of DoT, or kept across a change of
/// the pins.
#[tokio::test]
async fn the_sessions_of_doq_follow_the_policy_and_the_identity() {
    let gate = open();
    let mut primary = Primary::with(
        |_, query| QuicReply::of(vec![answer(query, vec![soa(7)])]),
        |setup| setup.clients = Clients::Asked,
        None,
    )
    .await;
    let (first, second) = (self_signed(&["a.lab.test"]), self_signed(&["b.lab.test"]));
    primary.clients.show(Some(first.certified()));
    for _ in 0..2 {
        let mut link = primary.link(&gate).await;
        link.check_soa(&apex(), None, until()).await.unwrap();
        link.close(until()).await;
    }
    assert_eq!(
        primary.zone.doq_for_tests().verified_for_tests(),
        1,
        "the second link did not resume"
    );
    primary.clients.show(Some(second.certified()));
    let mut link = primary.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    link.close(until()).await;
    assert_eq!(
        primary.zone.doq_for_tests().verified_for_tests(),
        1,
        "the replace resumed in place of a full handshake"
    );
    let pins: Vec<_> = primary
        .fake
        .seen(3)
        .await
        .iter()
        .map(|seen| seen.client_pin)
        .collect();
    assert_eq!(pins.last(), Some(&Some(second.pin())));

    primary.policy = zone_policy(&primary.entry, &[self_signed(&[NAME]).pin()], true);
    let failed = primary.linked(&gate).await;
    assert!(matches!(failed, Err(LinkFailed::Pin { .. })), "{failed:?}");

    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], true);
    primary.clients.show(None);
    let failed = primary.linked(&gate).await;
    assert!(
        matches!(failed, Err(LinkFailed::NoIdentity { .. })),
        "{failed:?}"
    );

    let mut plain =
        Primary::start(|_, query| QuicReply::of(vec![answer(query, vec![soa(7)])])).await;
    plain.clients.show(Some(first.certified()));
    let mut link = plain.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    link.close(until()).await;
    plain.clients.show(Some(second.certified()));
    let mut link = plain.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    link.close(until()).await;
    assert_eq!(
        plain.zone.doq_for_tests().verified_for_tests(),
        1,
        "a zone that shows none lost its sessions"
    );
}

/// The exchanges over DoQ, as over TLS: a refused SOA query then the IXFR, a refused IXFR then the
/// AXFR, a late refusal that breaks the link, and empty padded messages.
///
/// Break: a fall back after a late refusal, or a plain reader.
#[tokio::test]
async fn the_exchanges_over_doq_fall_back_and_read_padded_as_over_tls() {
    let gate = open();
    let mut primary = Primary::start(|_, query| match kind(query) {
        RecordType::SOA => QuicReply::of(vec![coded(query, Rcode::REFUSED, Some((18, "no")))]),
        RecordType::IXFR => QuicReply::of(vec![coded(query, Rcode::REFUSED, None)]),
        _ => {
            let mut frames = whole(query);
            frames.insert(1, answer(query, Vec::new()));
            QuicReply::of(frames)
        }
    })
    .await;
    let mut link = primary.link(&gate).await;
    let refused = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(refused, Err(XotCheckFailed::Refused { .. })),
        "{refused:?}"
    );
    let copy = soa_data(5);
    let refused = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    assert!(
        matches!(refused, Err(XotTransferFailed::Refused { .. })),
        "{refused:?}"
    );
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert_eq!(received.unwrap().transferred(), &whole_zone());

    let mut late = Primary::start(|_, query| {
        QuicReply::of(vec![
            answer(query, vec![soa(7)]),
            coded(query, Rcode::REFUSED, None),
        ])
    })
    .await;
    let mut link = late.link(&gate).await;
    let failed = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    assert!(
        !matches!(failed, Err(XotTransferFailed::Refused { .. })) && failed.is_err(),
        "{failed:?}"
    );
    assert!(!link.is_open());
}

/// A primary that needs a client certificate refuses a zone that shows none, with a real alert of
/// TLS: the first exchange fails with `tls-client-certificate`.
///
/// Break: a crypto code of a close not unwrapped from the errors of the streams.
#[tokio::test]
async fn a_primary_that_refuses_the_client_certificate_over_quic_fails_with_tls_client_certificate()
{
    let mut primary = Primary::with(
        |_, query| QuicReply::of(vec![answer(query, vec![soa(7)])]),
        |setup| setup.clients = Clients::Required,
        None,
    )
    .await;
    primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
    let gate = open();
    let failed = match primary.linked(&gate).await {
        Err(failed) => failed,
        Ok(mut link) => match link.check_soa(&apex(), None, until()).await {
            Err(XotCheckFailed::Link(failed)) => failed,
            other => panic!("{other:?}"),
        },
    };
    assert!(
        matches!(failed, LinkFailed::ClientCertificate { alert: 116, .. }),
        "{failed:?}"
    );
}

/// The map of a close of the primary with the alert 116 over typed values: as `Connecting` gives
/// it, and inside the errors of a write and of a read in their `io::Error`, as a gated stream gives
/// them, through the map of the link. An application close of the same code is a lost connection.
///
/// Break: an application close of 0x174 read as a certificate alert, or the crypto code of a close
/// not unwrapped from a `WriteError` or a `ReadError`.
#[test]
fn a_client_certificate_alert_reads_the_same_wherever_it_comes() {
    let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 853));
    let closed = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
        error_code: quinn::TransportErrorCode::crypto(116),
        frame_type: None,
        reason: bytes::Bytes::new(),
    });
    let alert =
        |failed: &LinkFailed| matches!(failed, LinkFailed::ClientCertificate { alert: 116, .. });
    for in_handshake in [true, false] {
        assert!(alert(&LinkFailed::of_quic(primary, &closed, in_handshake)));
    }
    let read = io::Error::from(quinn::ReadError::ConnectionLost(closed.clone()));
    let write = io::Error::from(quinn::WriteError::ConnectionLost(closed.clone()));
    for error in [read, write] {
        let failed = LinkFailed::of_stream_error(primary, &error).expect("the cause in the error");
        assert!(alert(&failed), "{failed:?}");
    }
    let application = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: quinn::VarInt::from_u32(0x174),
        reason: bytes::Bytes::new(),
    });
    let failed = LinkFailed::of_quic(primary, &application, false);
    assert!(
        matches!(
            failed,
            LinkFailed::Socket(crate::UpstreamError::ConnectionLost { .. })
        ),
        "{failed:?}"
    );
}

/// An ALPN that the client did not offer, over QUIC, is the alert 47 of rustls, which tells
/// nothing more: it reads as a failure of the handshake.
///
/// Break: the alert 47 mapped to another reason.
#[test]
fn an_unoffered_alpn_over_quic_reads_as_tls_handshake_with_the_alert_47() {
    let primary = SocketAddr::from((Ipv4Addr::LOCALHOST, 853));
    let code = u64::from(quinn::TransportErrorCode::crypto(47));
    match LinkFailed::of_local_code(primary, code, true) {
        failed @ LinkFailed::Handshake { .. } => {
            assert_eq!(failed.reason(), Some("tls-handshake"));
            assert_eq!(
                failed.to_string(),
                format!(
                    "{primary}: the handshake of TLS failed: the handshake failed with the alert 47"
                )
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A reset of the answer stream breaks the link with the code of the reset in fixed words.
///
/// Break: a reset read as a lost connection, with the link left open.
#[tokio::test]
async fn a_reset_answer_breaks_the_link() {
    let mut primary = Primary::start(|_, _| QuicReply {
        reset: Some(7),
        ..QuicReply::of(Vec::new())
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    match link.check_soa(&apex(), None, until()).await {
        Err(XotCheckFailed::Link(failed @ LinkFailed::Socket(_))) => {
            assert!(
                failed
                    .to_string()
                    .contains("the primary reset the answer stream (code 7)"),
                "{failed}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(!link.is_open());
}

/// A closed UDP port gives no error of ICMP to quinn, so the handshake ends at the wait of a
/// connect.
///
/// Break: the wait of the handshake on `until` in place of the wait of a connect.
#[tokio::test(start_paused = true)]
async fn a_closed_udp_port_fails_with_tls_connect_at_connect_wait() {
    let port = {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    };
    let entry = entry_of(NAME, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let leaf = self_signed(&[NAME]);
    let policy = zone_policy(&entry, &[leaf.pin()], false);
    let clients = XotClients::new(Arc::new(RootCertStore::empty()));
    let mut zone = ZoneTls::new(&clients, policy.clone()).unwrap();
    let gate = open();
    let start = Instant::now();
    let failed = UpstreamClient::new()
        .link(&clients, &mut zone, &policy, &entry, until(), &gate)
        .await;
    assert!(
        matches!(failed, Err(LinkFailed::Connect { .. })),
        "{failed:?}"
    );
    assert_eq!(start.elapsed(), CONNECT_WAIT);
}

/// A primary that closes the connection inside a transfer ends the try as a lost connection.
///
/// Break: a close of the application read as a failure of the handshake.
#[tokio::test]
async fn a_primary_that_closes_the_connection_inside_a_transfer_ends_the_try() {
    let mut primary = Primary::start(|_, query| QuicReply {
        close: Some(5),
        ..QuicReply::of(whole(query)[..1].to_vec())
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(
        matches!(
            failed,
            Err(XotTransferFailed::Link(LinkFailed::Socket(
                crate::UpstreamError::ConnectionLost { .. }
            )))
        ),
        "{failed:?}"
    );
}

/// After the turn moves, the client sends at most one datagram: quinn retransmits on its timer,
/// and the gated socket drops each. Once the datagrams of the primary come again, the transfer
/// ends as withdrawn within a short bound, so the driver still runs. With the gate open, the
/// retransmits arrive.
///
/// Break: `try_send` not gated, or an error after the gate fails.
#[tokio::test]
async fn a_revocation_sends_no_datagram_after_the_gate_fails() {
    for revoked in [true, false] {
        let mut primary = Primary::start(|_, query| {
            let mut reply = QuicReply::of(whole(query));
            reply.delay = Duration::from_secs(3);
            reply
        })
        .await;
        let relay = UdpRelay::start(primary.fake.address).await;
        primary.entry = entry_of(NAME, relay.address);
        primary.policy = zone_policy(&primary.entry, &[primary.leaf.pin()], false);
        let holding = Arc::new(AtomicBool::new(true));
        let held = Arc::clone(&holding);
        let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
        let mut link = primary.link(&gate).await;
        // The datagrams of the primary go from here, so the query is never acknowledged and the
        // client sends it again on its timer.
        relay.drop_down.store(true, Ordering::SeqCst);
        let short = Instant::now() + Duration::from_secs(6);
        let zone_apex = apex();
        let transfer = link.transfer(&zone_apex, XotAsk::Axfr, None, LIMITS, short);
        let watch = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if revoked {
                holding.store(false, Ordering::SeqCst);
            }
            let moved = Instant::now();
            tokio::time::sleep(Duration::from_secs(2)).await;
            let sent = relay.sent_since(moved);
            relay.drop_down.store(false, Ordering::SeqCst);
            (sent, Instant::now())
        };
        let (got, (sent, released)) = tokio::join!(transfer, watch);
        match revoked {
            true => {
                assert!(sent <= 1, "{sent} datagrams after the revocation");
                assert!(
                    matches!(
                        got,
                        Err(XotTransferFailed::Link(LinkFailed::Withdrawn { .. }))
                    ),
                    "{got:?}"
                );
                assert!(
                    released.elapsed() < Duration::from_secs(4),
                    "the driver stopped"
                );
            }
            false => assert!(sent > 1, "{sent}: no retransmit with the gate open"),
        }
    }
}

/// An exchange dropped while the primary holds its stream to 8 octets resets the stream of the
/// query and stops its answer, both with the code 3, and sends no FIN.
///
/// Break: no reset of a query that drops early, or no stop with code 3.
#[tokio::test]
async fn a_dropped_exchange_with_a_held_write_resets_its_stream() {
    let mut primary = Primary::with(
        |_, query| QuicReply::of(vec![answer(query, vec![soa(7)])]),
        |_| {},
        Some(8),
    )
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let dropped = tokio::time::timeout(
        Duration::from_millis(300),
        link.check_soa(&apex(), None, until()),
    )
    .await;
    assert!(dropped.is_err(), "the held check ended: {dropped:?}");
    let again = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
        "{again:?}"
    );
    // The link lives on for a while, so its driver sends the reset and the stop: a close sends no
    // frame of a stream after it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(link);
    let seen = primary.fake.seen(1).await;
    assert_eq!(primary.fake.streams(), 1);
    assert_eq!(seen[0].queries.len(), 0);
    assert_eq!(seen[0].resets, [3]);
    assert_eq!(seen[0].stops, [3]);
}

/// A cancel while the answer is read stops the stream of the answer with the code 3.
///
/// Break: a query marked done at its `finish`.
#[tokio::test]
async fn a_cancel_while_the_answer_is_read_stops_the_stream() {
    let mut primary = Primary::start(|_, query| {
        let mut reply = QuicReply::of(vec![answer(query, vec![soa(7)])]);
        reply.delay = Duration::from_secs(5);
        reply
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let dropped = tokio::time::timeout(
        Duration::from_millis(300),
        link.check_soa(&apex(), None, until()),
    )
    .await;
    assert!(dropped.is_err());
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(link);
    let seen = primary.fake.seen(1).await;
    assert_eq!(seen[0].queries.len(), 1);
    assert_eq!(seen[0].stops, [3]);
}

/// A gate that fails before a query opens no stream.
///
/// Break: a stream that opens past a failed gate.
#[tokio::test]
async fn a_gate_that_fails_before_a_stream_opens_no_stream() {
    let mut primary =
        Primary::start(|_, query| QuicReply::of(vec![answer(query, vec![soa(7)])])).await;
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let mut link = primary.link(&gate).await;
    holding.store(false, Ordering::SeqCst);
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed,
            Err(XotCheckFailed::Link(LinkFailed::Withdrawn { .. }))
        ),
        "{failed:?}"
    );
    // After the revocation no close goes out either, so the fake never sees the connection end.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(primary.fake.streams(), 0);
}

/// The answer of a whole AXFR reads the zone, as the control of the checks above.
#[tokio::test]
async fn an_axfr_over_doq_reads_the_zone_whole() {
    let mut primary = Primary::start(|_, query| QuicReply::of(whole(query))).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(matches!(
        received.unwrap().transferred(),
        Transferred::Whole { .. }
    ));
}
