//! The exchanges of a link against a fake primary: the SOA query, the IXFR and the AXFR on one
//! connection, the refusals that let the next query go and those that break the link, padded
//! streams, the client certificate, the writes, a dropped exchange, the close, and the gate.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use dns_proto::transfer::{Bound, Limits, TransferError, Transferred};
use dns_proto::{
    Class, Expire, ExtendedError, InfoCode, Message, Name, PADDING, RData, Rcode, Record,
    RecordType, Serial, Soa, Ttl,
};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::fake::{Clients, Fake, Reply, Setup, self_signed};
use super::{NAME, UNTIL, by_name, open, zone_policy};
use crate::UpstreamClient;
use crate::check_soa::CheckFailed;
use crate::transfer::TransferFailed;
use crate::xot::hooks::{BEFORE_FRAME, HOLDS, Holds};
use crate::xot::{
    Link, LinkFailed, PrimaryPolicy, SharedGate, XotAsk, XotCheckFailed, XotClients,
    XotTransferFailed, ZoneTls,
};

/// Limits that no test of a whole answer reaches.
pub(super) const LIMITS: Limits = Limits {
    records: 1_000,
    messages: 1_000,
    octets: 1 << 20,
};

pub(super) fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

pub(super) fn apex() -> Name<'static> {
    name("lab.example.")
}

pub(super) fn soa_data(serial: u32) -> Soa<'static> {
    Soa {
        mname: name("ns1.lab.example."),
        rname: name("hostmaster.lab.example."),
        serial: Serial::new(serial),
        refresh: 3600,
        retry: 900,
        expire: 604_800,
        minimum: 300,
    }
}

pub(super) fn soa(serial: u32) -> Record<'static> {
    Record::new(
        apex(),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::Soa(soa_data(serial)),
    )
}

fn address(owner: &str, last: u8) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(3600).unwrap(),
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

/// The records of the zone at serial 7, after its SOA.
pub(super) fn zone() -> Vec<Record<'static>> {
    vec![
        Record::new(
            apex(),
            Class::IN,
            Ttl::new(3600).unwrap(),
            RData::Ns(name("ns1.lab.example.")),
        ),
        address("ns1.lab.example.", 1),
        address("www.lab.example.", 2),
    ]
}

/// The query of `wire`, without a TSIG record.
pub(super) fn parsed(wire: &[u8]) -> Message<'static> {
    Message::parse(wire).unwrap().into_owned()
}

/// The type of the question of the query `wire`.
pub(super) fn kind(wire: &[u8]) -> RecordType {
    parsed(wire).questions[0].qtype
}

/// A message of the answer to `query`: NOERROR, AA, the question, `records`, and an OPT record.
pub(super) fn answer(query: &[u8], records: Vec<Record<'static>>) -> Vec<u8> {
    let query = parsed(query);
    let mut reply = Message::response_to(&query, u16::MAX).into_owned();
    reply.flags = reply.flags.with_authoritative(true);
    reply.answers = records;
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// An answer to `query` with `rcode`, and the Extended DNS Error `extended` where there is one.
pub(super) fn coded(query: &[u8], rcode: Rcode, extended: Option<(u16, &str)>) -> Vec<u8> {
    let query = parsed(query);
    let mut reply = Message::response_to(&query, u16::MAX).into_owned();
    reply.set_rcode(rcode);
    if let (Some((code, text)), Some(edns)) = (extended, reply.edns.take()) {
        let error = ExtendedError::new(InfoCode::new(code)).with_text(text.to_owned());
        reply.edns = Some(edns.with_extended_errors(&[error]));
    }
    let mut wire = Vec::new();
    reply.write(&mut wire).unwrap();
    wire
}

/// The whole zone at serial 7 in three messages.
pub(super) fn whole(query: &[u8]) -> Vec<Vec<u8>> {
    let records = zone();
    vec![
        answer(query, vec![soa(7), records[0].clone()]),
        answer(query, records[1..].to_vec()),
        answer(query, vec![soa(7)]),
    ]
}

pub(super) fn whole_zone() -> Transferred {
    Transferred::Whole {
        soa: soa(7),
        records: zone(),
    }
}

/// A fake primary with a pinned certificate that answers by `answers`, and the TLS of its zone.
pub(super) struct Primary {
    pub(super) fake: Fake,
    pub(super) clients: XotClients,
    pub(super) policy: PrimaryPolicy,
    pub(super) zone: ZoneTls,
    pub(super) entry: tadoru_core::EncryptedPrimary,
}

impl Primary {
    pub(super) async fn start(
        answers: impl Fn(usize, &[u8]) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self::with(answers, |_| {}).await
    }

    pub(super) async fn with(
        answers: impl Fn(usize, &[u8]) -> Reply + Send + Sync + 'static,
        setup: impl FnOnce(&mut Setup),
    ) -> Self {
        let leaf = self_signed(&[NAME]);
        let mut fake_setup = Setup::dot(leaf.certified());
        fake_setup.answers = Some(Arc::new(answers));
        setup(&mut fake_setup);
        let shows = fake_setup.clients != Clients::Off;
        let fake = Fake::start(fake_setup).await;
        let entry = by_name(NAME, &fake);
        let policy = zone_policy(&entry, &[leaf.pin()], shows);
        let clients = XotClients::new(Arc::new(RootCertStore::empty()));
        let zone = ZoneTls::new(&clients, policy.clone()).unwrap();
        Self {
            fake,
            clients,
            policy,
            zone,
            entry,
        }
    }

    pub(super) async fn link<'g>(&mut self, gate: &'g SharedGate) -> Link<'g> {
        self.linked(gate).await.expect("a link")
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
                Instant::now() + UNTIL,
                gate,
            )
            .await
    }
}

pub(super) fn until() -> Instant {
    Instant::now() + UNTIL
}

/// The SOA query goes on the link: padded to 128, with an OPT record of 65,535 octets and EDNS
/// EXPIRE, RD clear, and the question of the apex.
///
/// Break: the payload size of the client, or no padding of the query.
#[tokio::test]
async fn the_soa_query_goes_on_the_link_with_expire_65535_octets_and_padding_to_128() {
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let checked = link.check_soa(&apex(), None, until()).await.unwrap();
    assert_eq!(checked.serial(), Serial::new(7));
    assert!(link.is_open());
    link.close(until()).await;

    let seen = primary.fake.seen(1).await;
    let query = &seen[0].queries[0];
    assert_eq!(query.len() % 128, 0, "a query of {} octets", query.len());
    let message = parsed(query);
    let edns = message.edns.as_ref().unwrap();
    assert_eq!(edns.payload_size, 65_535);
    assert_eq!(edns.expire(), Some(Expire::Asked));
    assert!(edns.options().any(|(code, _)| code == PADDING));
    assert!(!message.flags.recursion_desired());
    assert_eq!(message.questions[0].name, apex());
    assert_eq!(message.questions[0].qtype, RecordType::SOA);
    assert_eq!(message.questions[0].qclass, Class::IN);
}

/// REFUSED to the SOA query, with an Extended DNS Error, leaves the link open: the IXFR goes on the
/// same connection.
///
/// Break: the SOA check over a new connection, or a refusal that breaks the link.
#[tokio::test]
async fn a_refused_soa_query_leaves_the_link_open_for_the_ixfr() {
    let mut primary = Primary::start(|index, query| match index {
        0 => Reply::of(vec![coded(
            query,
            Rcode::REFUSED,
            Some((18, "transfers alone")),
        )]),
        _ => Reply::of(vec![answer(query, vec![soa(7)])]),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    match link.check_soa(&apex(), None, until()).await {
        Err(XotCheckFailed::Refused {
            extended: Some(extended),
            ..
        }) => {
            assert_eq!(extended.code(), InfoCode::new(18));
            assert_eq!(extended.text(), "transfers alone");
        }
        other => panic!("{other:?}"),
    }
    assert!(link.is_open());
    let copy = soa_data(7);
    let received = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await
        .unwrap();
    assert!(matches!(
        received.transferred(),
        Transferred::Current { .. }
    ));
    link.close(until()).await;
    let seen = primary.fake.seen(1).await;
    assert_eq!(primary.fake.accepted(), 1);
    let kinds: Vec<_> = seen[0].queries.iter().map(|query| kind(query)).collect();
    assert_eq!(kinds, [RecordType::SOA, RecordType::IXFR]);
}

/// FORMERR, NOTIMP and REFUSED to the IXFR each let the AXFR go on the same connection, with its
/// OPT record, and the AXFR reads the zone whole.
///
/// Break: a new connection for the AXFR.
#[tokio::test]
async fn an_ixfr_that_calls_for_the_whole_zone_falls_back_to_axfr_on_one_connection() {
    for rcode in [Rcode::FORMERR, Rcode::NOTIMP, Rcode::REFUSED] {
        let mut primary = Primary::start(move |_, query| match kind(query) {
            RecordType::IXFR => Reply::of(vec![coded(query, rcode, None)]),
            _ => Reply::of(whole(query)),
        })
        .await;
        let gate = open();
        let mut link = primary.link(&gate).await;
        let copy = soa_data(5);
        match link
            .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
            .await
        {
            Err(XotTransferFailed::Refused { rcode: got, .. }) => assert_eq!(got, rcode),
            other => panic!("{rcode}: {other:?}"),
        }
        let received = link
            .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await
            .unwrap();
        assert_eq!(received.transferred(), &whole_zone(), "{rcode}");
        link.close(until()).await;
        let seen = primary.fake.seen(1).await;
        assert_eq!(primary.fake.accepted(), 1, "{rcode}");
        let kinds: Vec<_> = seen[0].queries.iter().map(|query| kind(query)).collect();
        assert_eq!(kinds, [RecordType::IXFR, RecordType::AXFR], "{rcode}");
        assert!(parsed(&seen[0].queries[1]).edns.is_some(), "{rcode}");
    }
}

/// The frames of an answer to a query.
type Frames = fn(&[u8]) -> Vec<Vec<u8>>;

/// The answer to an IXFR with the question of an AXFR.
fn of_another_question(query: &[u8]) -> Vec<u8> {
    let mut other = parsed(query);
    other.questions[0].qtype = RecordType::AXFR;
    other.authorities.clear();
    let mut wire = Vec::new();
    other.write(&mut wire).unwrap();
    coded(&wire, Rcode::REFUSED, None)
}

/// A refusal that is not the whole first frame of an answer to the query breaks the link, beside
/// the refusal that lets the AXFR go: a REFUSED in the second message, one of another question,
/// and one of another ID.
///
/// Break: a fall back after a late refusal, or with no check of the question.
#[tokio::test]
async fn a_refusal_that_allows_no_fall_back_breaks_the_link() {
    let late = |query: &[u8]| {
        vec![
            answer(query, vec![soa(7), zone()[0].clone()]),
            coded(query, Rcode::REFUSED, None),
        ]
    };
    let other_id = |query: &[u8]| {
        let mut wire = coded(query, Rcode::REFUSED, None);
        wire[0] ^= 0xff;
        vec![wire]
    };
    let cases: [(&str, Frames); 3] = [
        ("late", late),
        ("another question", |query| vec![of_another_question(query)]),
        ("another id", other_id),
    ];
    for (case, frames) in cases {
        let mut primary = Primary::start(move |_, query| Reply::of(frames(query))).await;
        let gate = open();
        let mut link = primary.link(&gate).await;
        let copy = soa_data(5);
        let failed = link
            .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
            .await;
        assert!(
            !matches!(failed, Err(XotTransferFailed::Refused { .. })) && failed.is_err(),
            "{case}: {failed:?}"
        );
        assert!(!link.is_open(), "{case}");
        let again = link
            .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
            .await;
        assert!(
            matches!(
                again,
                Err(XotTransferFailed::Link(LinkFailed::Broken { .. }))
            ),
            "{case}: {again:?}"
        );
        drop(link);
        assert_eq!(primary.fake.seen(1).await[0].queries.len(), 1, "{case}");
    }
}

/// A frame left after a refusal, with the ID of the IXFR, breaks the AXFR that follows. The AXFR
/// draws the ID of the IXFR first, and the link draws again, so the late frame never passes as its
/// first frame.
///
/// Break: a leftover frame skipped, or no check of the IDs used on the link.
#[tokio::test]
async fn a_frame_left_after_a_refusal_breaks_the_next_exchange() {
    let late = Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = Arc::clone(&late);
    let mut primary = Primary::start(move |_, query| match kind(query) {
        RecordType::IXFR => {
            let refused = coded(query, Rcode::REFUSED, None);
            *kept.lock().unwrap() = refused.clone();
            Reply::of(vec![refused])
        }
        _ => {
            let mut frames = vec![kept.lock().unwrap().clone()];
            frames.extend(whole(query));
            Reply::of(frames)
        }
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    link.draw_ids_for_tests(&[0x1234, 0x1234, 0x5678]);
    let copy = soa_data(5);
    let refused = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    assert!(
        matches!(refused, Err(XotTransferFailed::Refused { .. })),
        "{refused:?}"
    );
    match link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
    {
        Err(XotTransferFailed::Link(failed @ LinkFailed::Stray { .. })) => {
            assert_eq!(
                failed.to_string(),
                format!(
                    "{} sent a frame that answers no query of the link",
                    primary.fake.address
                )
            );
        }
        other => panic!("{other:?}"),
    }
    drop(link);
    let seen = primary.fake.seen(1).await;
    assert_eq!(parsed(&seen[0].queries[1]).id, 0x5678);
}

/// The control of [`a_frame_left_after_a_refusal_breaks_the_next_exchange`]: with no late frame,
/// the AXFR reads whole.
#[tokio::test]
async fn with_no_frame_left_the_axfr_after_a_refusal_reads_whole() {
    let mut primary = Primary::start(|_, query| match kind(query) {
        RecordType::IXFR => Reply::of(vec![coded(query, Rcode::REFUSED, None)]),
        _ => Reply::of(whole(query)),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    link.draw_ids_for_tests(&[0x1234, 0x1234, 0x5678]);
    let copy = soa_data(5);
    let _ = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert_eq!(received.unwrap().transferred(), &whole_zone());
}

/// A FORMERR to the SOA query fails the check and breaks the link: no query without an OPT record
/// goes out.
///
/// Break: a retry of the SOA query with no OPT record.
#[tokio::test]
async fn a_formerr_to_the_soa_query_fails_the_try_with_no_query_without_an_opt_record() {
    let mut primary =
        Primary::start(|_, query| Reply::of(vec![coded(query, Rcode::FORMERR, None)])).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotCheckFailed::check),
            Some(CheckFailed::Code {
                rcode: Rcode::FORMERR,
                ..
            })
        ),
        "{failed:?}"
    );
    assert!(!link.is_open());
    drop(link);
    let seen = primary.fake.seen(1).await;
    assert_eq!(seen[0].queries.len(), 1);
    assert!(parsed(&seen[0].queries[0]).edns.is_some());
}

/// The whole zone with empty messages between its records: one with an OPT record alone, and a
/// bare header.
fn with_empties(query: &[u8]) -> Vec<Vec<u8>> {
    let mut bare = answer(query, Vec::new());
    let length = bare.len();
    let mut header = parsed(&bare);
    header.edns = None;
    bare.clear();
    header.write(&mut bare).unwrap();
    assert!(bare.len() < length);
    let mut frames = whole(query);
    frames.insert(1, answer(query, Vec::new()));
    frames.insert(2, bare);
    frames
}

/// A stream with empty padded messages reads whole over TLS. The same frames over plain TCP fail
/// with `Empty`, because only an encrypted stream reads padded.
///
/// Break: a plain reader on the link.
#[tokio::test]
async fn a_stream_with_empty_padded_messages_reads_whole_over_tls() {
    let mut primary = Primary::start(|_, query| Reply::of(with_empties(query))).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
        .unwrap();
    assert_eq!(received.transferred(), &whole_zone());

    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = plain.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut stream, _) = plain.accept().await.unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await.unwrap();
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut query).await.unwrap();
        for frame in with_empties(&query) {
            let mut framed = u16::try_from(frame.len()).unwrap().to_be_bytes().to_vec();
            framed.extend(frame);
            stream.write_all(&framed).await.unwrap();
        }
        let _ = stream.read(&mut length).await;
    });
    let failed = UpstreamClient::new()
        .transfer(
            address,
            &apex(),
            crate::TransferAsk::axfr(),
            None,
            LIMITS,
            until(),
        )
        .await;
    assert!(
        matches!(
            failed,
            Err(TransferFailed::Stream {
                source: TransferError::Empty,
                ..
            })
        ),
        "{failed:?}"
    );
    serving.abort();
}

/// A stream of empty messages ends at the bound of the messages.
///
/// Break: an empty message that does not count against the bound.
#[tokio::test]
async fn a_stream_of_empty_messages_ends_at_the_bound_of_messages() {
    let mut primary = Primary::start(|_, query| {
        let mut frames = vec![answer(query, vec![soa(7)])];
        frames.extend((0..20).map(|_| answer(query, Vec::new())));
        Reply::of(frames)
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let limits = Limits {
        messages: 8,
        ..LIMITS
    };
    let failed = link
        .transfer(&apex(), XotAsk::Axfr, None, limits, until())
        .await;
    assert!(
        matches!(
            failed.as_ref().err().and_then(XotTransferFailed::transfer),
            Some(TransferFailed::Stream {
                source: TransferError::TooLarge(Bound::Messages),
                ..
            })
        ),
        "{failed:?}"
    );
}

/// Each query of a try, the SOA query, the IXFR and the AXFR, is padded to 128 and advertises
/// 65,535 octets.
///
/// Break: no padding of the query, or the payload size of the client.
#[tokio::test]
async fn each_query_of_a_try_is_padded_to_128_and_advertises_65535() {
    let mut primary = Primary::start(|_, query| match kind(query) {
        RecordType::SOA => Reply::of(vec![answer(query, vec![soa(7)])]),
        RecordType::IXFR => Reply::of(vec![coded(query, Rcode::NOTIMP, None)]),
        _ => Reply::of(whole(query)),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    let copy = soa_data(5);
    let _ = link
        .transfer(&apex(), XotAsk::Ixfr(&copy), None, LIMITS, until())
        .await;
    link.transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
        .unwrap();
    link.close(until()).await;
    let seen = primary.fake.seen(1).await;
    assert_eq!(seen[0].queries.len(), 3);
    for query in &seen[0].queries {
        assert_eq!(query.len() % 128, 0, "{:?}", kind(query));
        assert_eq!(parsed(query).edns.unwrap().payload_size, 65_535);
    }
}

/// A primary that needs a client certificate takes the one that the zone shows, and refuses a
/// zone that shows none at the first read, with the alert 116.
///
/// Break: a certificate alert read as a lost stream.
#[tokio::test]
async fn a_primary_that_asks_for_a_client_certificate_takes_one_and_refuses_none_with_tls_client_certificate()
 {
    let identity = self_signed(&["client.lab.test"]);
    let mut primary = Primary::with(
        |_, query| Reply::of(whole(query)),
        |setup| setup.clients = Clients::Required,
    )
    .await;
    primary.clients.show(Some(identity.certified()));
    let gate = open();
    let mut link = primary.link(&gate).await;
    let received = link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert_eq!(received.unwrap().transferred(), &whole_zone());
    link.close(until()).await;
    assert_eq!(
        primary.fake.seen(1).await[0].client_pin,
        Some(identity.pin())
    );

    let mut bare = Primary::with(
        |_, query| Reply::of(whole(query)),
        |setup| setup.clients = Clients::Required,
    )
    .await;
    bare.policy = PrimaryPolicy::new(bare.policy.entries.clone(), bare.policy.pins.clone(), false);
    let gate = open();
    let mut link = bare.link(&gate).await;
    match link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
    {
        Err(XotTransferFailed::Link(LinkFailed::ClientCertificate { alert, .. })) => {
            assert_eq!(alert, 116);
        }
        other => panic!("{other:?}"),
    }
}

/// A close inside a message breaks the link, and a later query sends nothing.
///
/// Break: a link that stays open after a failure inside a stream.
#[tokio::test]
async fn a_failure_inside_a_stream_breaks_the_link_and_a_later_query_sends_nothing() {
    let mut primary = Primary::start(|_, query| Reply {
        frames: vec![answer(query, vec![soa(7)])],
        raw: vec![0x00, 0x40, 0x12],
        close: true,
        ..Reply::default()
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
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
    let again = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
        "{again:?}"
    );
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].queries.len(), 1);
}

/// An exchange dropped while its write is held leaves the link busy: no octet of the query reached
/// the TCP stream, and the next call fails at once.
///
/// Break: the state set busy after the first await.
#[tokio::test]
async fn a_dropped_exchange_with_a_held_write_breaks_the_link() {
    let holds = Arc::new(Holds::default());
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let mut link = HOLDS.scope(Arc::clone(&holds), primary.link(&gate)).await;
    let before = holds.written();
    holds.hold_writes();
    let dropped = tokio::time::timeout(
        Duration::from_millis(100),
        link.check_soa(&apex(), None, until()),
    )
    .await;
    assert!(dropped.is_err(), "the held check ended: {dropped:?}");
    assert_eq!(holds.written(), before);
    holds.release();
    let again = link.check_soa(&apex(), None, until()).await;
    assert!(
        matches!(again, Err(XotCheckFailed::Link(LinkFailed::Broken { .. }))),
        "{again:?}"
    );
    assert_eq!(holds.written(), before);
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].queries.len(), 0);
}

/// Each query is flushed before its answer is read: a write that answers `Pending` once leaves the
/// ciphertext in rustls, and only the flush sends it.
///
/// Break: no flush after the query.
#[tokio::test]
async fn each_query_is_flushed_before_its_answer_is_read() {
    let holds = Arc::new(Holds::default());
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let mut link = HOLDS.scope(Arc::clone(&holds), primary.link(&gate)).await;
    holds.pend_once();
    let checked = link.check_soa(&apex(), None, until()).await;
    assert_eq!(checked.unwrap().serial(), Serial::new(7));
}

/// A close-notify that cannot go out ends at the bound of a close. An open link sends its
/// close-notify, and a broken one sends none.
///
/// Break: a close with no bound, or a close-notify on a broken link.
#[tokio::test(start_paused = true)]
async fn a_close_notify_that_cannot_go_out_ends_at_its_bound() {
    let holds = Arc::new(Holds::default());
    let mut primary = Primary::start(|_, query| Reply::of(vec![answer(query, vec![soa(7)])])).await;
    let gate = open();
    let link = HOLDS.scope(Arc::clone(&holds), primary.link(&gate)).await;
    holds.hold_writes();
    let start = Instant::now();
    let closed = tokio::time::timeout(Duration::from_secs(5), link.close(until())).await;
    assert!(closed.is_ok(), "the close did not end");
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

/// The control: an open link ends with a close-notify, a broken one with none.
///
/// Break: a close-notify on a broken link.
#[tokio::test]
async fn an_open_link_sends_its_close_notify_and_a_broken_link_sends_none() {
    let mut primary = Primary::start(|_, query| {
        let mut stray = answer(query, vec![soa(7)]);
        stray[0] ^= 0xff;
        Reply::of(vec![stray])
    })
    .await;
    let gate = open();
    let link = primary.link(&gate).await;
    link.close(until()).await;
    let mut broken = primary.link(&gate).await;
    let _ = broken
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await;
    assert!(!broken.is_open());
    broken.close(until()).await;
    let seen = primary.fake.seen(2).await;
    assert!(seen[0].clean_close);
    assert!(!seen[1].clean_close);
}

/// The Extended DNS Error of a refusal shows its code, its name and its text, escaped and cut, and
/// the whole detail stays under 512 octets. A refusal with none shows the code alone.
///
/// Break: the text not escaped, or not cut.
#[tokio::test]
async fn the_extended_error_of_a_refusal_shows_its_code_name_and_text_in_fixed_form() {
    let text = format!("line\nnext \u{1b}[2J {}", "a".repeat(300));
    let mut primary = Primary::start(move |index, query| match index {
        0 => Reply::of(vec![coded(query, Rcode::REFUSED, Some((18, &text)))]),
        _ => Reply::of(vec![coded(query, Rcode::REFUSED, None)]),
    })
    .await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    let failed = link.check_soa(&apex(), None, until()).await.unwrap_err();
    let words = failed.to_string();
    assert!(words.len() < 512, "{} octets", words.len());
    let expected = format!(
        "{} refused the SOA query over the link, with the Extended DNS Error 18 (Prohibited): \
         line\\x0anext \\x1b[2J {}...",
        primary.fake.address,
        "a".repeat(128 - "line\\x0anext \\x1b[2J ".len())
    );
    assert_eq!(words, expected);
    let failed = link.check_soa(&apex(), None, until()).await.unwrap_err();
    assert_eq!(
        failed.to_string(),
        format!(
            "{} refused the SOA query over the link",
            primary.fake.address
        )
    );
}

/// A gate that fails between the check and the transfer sends no query of the transfer, and the
/// exchange gives the withdrawal of the link, in its own words.
///
/// Break: the plain withdrawal passed through.
#[tokio::test]
async fn a_gate_that_fails_between_the_check_and_the_transfer_sends_no_transfer_query() {
    let mut primary = Primary::start(|_, query| match kind(query) {
        RecordType::SOA => Reply::of(vec![answer(query, vec![soa(7)])]),
        _ => Reply::of(whole(query)),
    })
    .await;
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let mut link = primary.link(&gate).await;
    link.check_soa(&apex(), None, until()).await.unwrap();
    holding.store(false, Ordering::SeqCst);
    match link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
    {
        Err(XotTransferFailed::Link(failed @ LinkFailed::Withdrawn { .. })) => assert_eq!(
            failed.to_string(),
            format!(
                "a revision changed how the zone asks its primaries, so nothing more went to {}",
                primary.fake.address
            )
        ),
        other => panic!("{other:?}"),
    }
    drop(link);
    assert_eq!(primary.fake.seen(1).await[0].queries.len(), 1);
}

/// A gate that fails after the first message of a transfer ends it as the withdrawal of the link.
///
/// Break: the plain withdrawal passed through.
#[tokio::test]
async fn a_gate_that_fails_after_the_first_message_ends_the_transfer_with_withdrawn() {
    let mut primary = Primary::start(|_, query| Reply::of(whole(query))).await;
    let holding = Arc::new(AtomicBool::new(true));
    let held = Arc::clone(&holding);
    let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
    let mut link = primary.link(&gate).await;
    let frames = Arc::new(AtomicUsize::new(0));
    let (counted, flipped) = (Arc::clone(&frames), Arc::clone(&holding));
    let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if counted.fetch_add(1, Ordering::SeqCst) == 1 {
            flipped.store(false, Ordering::SeqCst);
        }
    });
    let failed = BEFORE_FRAME
        .scope(
            hook,
            link.transfer(&apex(), XotAsk::Axfr, None, LIMITS, until()),
        )
        .await;
    assert!(
        matches!(
            failed,
            Err(XotTransferFailed::Link(LinkFailed::Withdrawn { .. }))
        ),
        "{failed:?}"
    );
}

/// A revision that lands between two frames of one record of TLS ends the exchange: the gate is
/// asked before each frame, because rustls hands over the second frame with no poll of the gated
/// stream. With the gate open, the same record reads whole.
///
/// Break: no gate before each frame, or before the result.
#[tokio::test]
async fn a_revision_between_two_frames_of_one_record_ends_the_exchange() {
    for moves in [true, false] {
        let mut primary = Primary::start(|_, query| Reply {
            frames: whole(query),
            together: true,
            ..Reply::default()
        })
        .await;
        let holding = Arc::new(AtomicBool::new(true));
        let held = Arc::clone(&holding);
        let gate: SharedGate = Arc::new(move || held.load(Ordering::SeqCst));
        let mut link = primary.link(&gate).await;
        let frames = Arc::new(AtomicUsize::new(0));
        let (counted, flipped) = (Arc::clone(&frames), Arc::clone(&holding));
        let hook: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if moves && counted.fetch_add(1, Ordering::SeqCst) == 1 {
                flipped.store(false, Ordering::SeqCst);
            }
        });
        let got = BEFORE_FRAME
            .scope(
                hook,
                link.transfer(&apex(), XotAsk::Axfr, None, LIMITS, until()),
            )
            .await;
        match moves {
            true => assert!(
                matches!(
                    got,
                    Err(XotTransferFailed::Link(LinkFailed::Withdrawn { .. }))
                ),
                "{got:?}"
            ),
            false => assert_eq!(got.unwrap().transferred(), &whole_zone()),
        }
    }
}

/// A primary that ends the TCP connection with no close-notify, after the handshake, loses the
/// connection: in the SOA check, and between two messages of a transfer. Neither reads as a
/// failure of the handshake.
///
/// Break: an end with no close-notify read as `tls-handshake` after the handshake.
#[tokio::test]
async fn a_close_with_no_close_notify_after_the_handshake_is_a_lost_connection() {
    let abrupt = |frames| Reply {
        frames,
        close: true,
        abrupt: true,
        ..Reply::default()
    };
    let lost = |failed: &LinkFailed| {
        matches!(
            failed,
            LinkFailed::Socket(crate::UpstreamError::ConnectionLost { .. })
        ) && failed.reason().is_none()
    };
    let mut primary = Primary::start(move |_, _| abrupt(Vec::new())).await;
    let gate = open();
    let mut link = primary.link(&gate).await;
    match link.check_soa(&apex(), None, until()).await {
        Err(XotCheckFailed::Link(failed)) => assert!(lost(&failed), "{failed:?}"),
        other => panic!("{other:?}"),
    }

    let mut primary = Primary::start(move |_, query| abrupt(whole(query)[..1].to_vec())).await;
    let mut link = primary.link(&gate).await;
    match link
        .transfer(&apex(), XotAsk::Axfr, None, LIMITS, until())
        .await
    {
        Err(XotTransferFailed::Link(failed)) => assert!(lost(&failed), "{failed:?}"),
        other => panic!("{other:?}"),
    }
}
