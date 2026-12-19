//! The branch of opcode 4 through [`DnsService::handle`] and [`DnsService::handle_stream`]: the
//! denials first, each beside the control that passes, then the profile, the transport, the body,
//! the signature and the answer. The slots and the wake are in `tests/slots.rs`, and the counts,
//! the rows and the lines in `tests/seen.rs`. Every test calls the service in place, so none needs
//! a clock or a sleep.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use dns_proto::{Edns, IpNet, Message, Name, Rcode};
use tadoru_core::Transport;
use zone::{Notifiers, Overrides, Zone, ZoneId, Zones};

use super::*;
use crate::{QueryContext, Relays, Response, Settings, Streamed};

// The key of the primaries of a secondary zone, by the table of each transport.
mod primary_key;
mod seen;
mod slots;
// The verdict of the TSIG step in the path of a NOTIFY, by transport.
mod tsig;

/// The primary of every secondary of the set, and a stranger to each.
pub(super) const PRIMARY: &str = "192.0.2.53";
pub(super) const STRANGER: &str = "198.51.100.7";
/// Inside the own `notify_from` of `own.test`.
pub(super) const INSIDE: &str = "203.0.113.9";
/// Inside the `notify_from` of `[zones]`.
pub(super) const ZONES_HOST: &str = "100.64.0.9";

pub(super) fn net(text: &str) -> IpNet {
    IpNet::parse(text).unwrap()
}

fn id_of(apex: &str) -> ZoneId {
    ZoneId::new(&apex.trim_end_matches('.').replace('.', "-")).unwrap()
}

pub(super) fn notifiers(primaries: &[&str], from: Option<&[&str]>) -> Notifiers {
    let primaries = primaries
        .iter()
        .map(|at| SocketAddr::new(at.parse().unwrap(), 53))
        .collect();
    Notifiers::new(
        primaries,
        from.map(|nets| nets.iter().map(|at| net(at)).collect()),
    )
    .unwrap()
}

/// The secondary at `apex` with no copy, which takes NOTIFY from `primaries` and `from`.
pub(super) fn secondary(apex: &str, primaries: &[&str], from: Option<&[&str]>) -> Zone {
    Zone::unloaded(id_of(apex), Name::from_text(apex).unwrap())
        .with_overrides(Overrides::default().with_notifiers(Some(notifiers(primaries, from))))
}

/// The zone at `apex` with an SOA of `serial`, as a primary, or as the copy of a secondary where
/// `primaries` names some.
pub(super) fn loaded(apex: &str, serial: u32, primaries: &[&str]) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( {serial} 3600 600 604800 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.7\n"
    );
    let zone = Zone::read(id_of(apex), Name::from_text(apex).unwrap(), &text).unwrap();
    match primaries.is_empty() {
        true => zone,
        false => zone
            .with_overrides(Overrides::default().with_notifiers(Some(notifiers(primaries, None)))),
    }
}

/// The set of these tests: `corp.test`, a secondary with no copy; `copy.test`, a secondary that
/// holds a copy at serial 7; `own.test`, with its own `notify_from`; `closed.test`, with
/// `notify_from = []`; `off.test`, turned off; and `home.test`, a primary.
pub(super) fn standard() -> Vec<Zone> {
    vec![
        secondary("corp.test", &[PRIMARY], None),
        loaded("copy.test", 7, &[PRIMARY]),
        secondary("own.test", &[PRIMARY], Some(&["203.0.113.0/24"])),
        secondary("closed.test", &[PRIMARY], Some(&[])),
        secondary("off.test", &[PRIMARY], None).with_enabled(false),
        loaded("home.test", 1, &[]),
    ]
}

/// The settings of `zones`, with `100.64.0.0/24` as the `notify_from` of `[zones]`, every address
/// in `query_from`, and no rate limit.
pub(super) fn settings_of(zones: Vec<Zone>) -> Settings {
    Settings {
        zones: Arc::new(Zones::new(zones, zone::Served::Upstream).unwrap()),
        zone_notify_from: vec![net("100.64.0.0/24")],
        zone_query_from: vec![net("0.0.0.0/0"), net("::/0")],
        rates: tadoru_core::RateLimits::off(),
        ..Settings::default()
    }
}

/// A service over `zones` that takes NOTIFY, and the end of its refresh.
pub(super) fn serving(zones: Vec<Zone>) -> (DnsService, NotifyWake) {
    let (notifies, wake) = Notifies::new();
    let service = DnsService::new()
        .built_with(settings_of(zones))
        .with_notifies(notifies);
    (service, wake)
}

/// A NOTIFY by hand, each field apart.
#[derive(Clone)]
pub(super) struct Ask {
    pub(super) id: u16,
    pub(super) flags: u16,
    pub(super) apex: String,
    pub(super) qtype: u16,
    /// The serial of the SOA of the answer section.
    pub(super) serial: Option<u32>,
    /// The OPT record, as the upper bits of the code and the version.
    pub(super) opt: Option<(u8, u8)>,
    pub(super) tsig: bool,
}

impl Ask {
    /// A NOTIFY of `apex` that conforms: AA alone, one question of SOA and IN, no hint, no OPT.
    pub(super) fn of(apex: &str) -> Self {
        Self {
            id: 0xbeef,
            flags: 0x2400,
            apex: String::from(apex),
            qtype: 6,
            serial: None,
            opt: None,
            tsig: false,
        }
    }

    pub(super) fn hint(self, serial: u32) -> Self {
        Self {
            serial: Some(serial),
            ..self
        }
    }

    pub(super) fn with_opt(self) -> Self {
        Self {
            opt: Some((0, 0)),
            ..self
        }
    }

    pub(super) fn bytes(&self) -> Vec<u8> {
        let mut out = self.id.to_be_bytes().to_vec();
        out.extend_from_slice(&self.flags.to_be_bytes());
        let additional = u16::from(self.opt.is_some()) + u16::from(self.tsig);
        for count in [1, u16::from(self.serial.is_some()), 0, additional] {
            out.extend_from_slice(&count.to_be_bytes());
        }
        let mut apex = Vec::new();
        Name::from_text(&self.apex).unwrap().write(&mut apex);
        out.extend_from_slice(&apex);
        out.extend_from_slice(&self.qtype.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        if let Some(serial) = self.serial {
            out.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0x0e, 0x10, 0, 22, 0, 0]);
            for number in [serial, 3600, 600, 604_800, 300] {
                out.extend_from_slice(&number.to_be_bytes());
            }
        }
        if let Some((high, version)) = self.opt {
            out.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, high, version, 0, 0, 0, 0]);
        }
        if self.tsig {
            out.extend_from_slice(b"\x03key\x00\x00\xfa\x00\xff\x00\x00\x00\x00\x00\x02\xaa\xbb");
        }
        out
    }
}

/// A query from `sender` port 40000 over `transport`.
pub(super) fn ctx(sender: &str, transport: Transport) -> QueryContext {
    QueryContext::new(
        crate::tests::peer(SocketAddr::new(sender.parse().unwrap(), 40000)),
        "192.0.2.10:53".parse().unwrap(),
        transport,
        Edns::DEFAULT_PAYLOAD_SIZE,
        Relays::PLAIN,
    )
}

/// What `service` does with `query` under `ctx`: its response and the octets it wrote.
pub(super) async fn sent(
    service: &DnsService,
    query: &[u8],
    ctx: QueryContext,
) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = match ctx.transport().is_datagram() {
        true => service.handle(query, ctx, &mut out).await,
        false => match service.handle_stream(query, ctx, &mut out).await {
            Streamed::Once(response) => response,
            Streamed::Transfer(_) => panic!("a NOTIFY is no transfer"),
        },
    };
    if response == Response::Drop {
        out.clear();
    }
    (response, out)
}

/// The answer that `service` gives `ask` from `sender` over `transport`, read back, or `None`
/// where it gives none.
pub(super) async fn answer(
    service: &DnsService,
    ask: &Ask,
    sender: &str,
    transport: Transport,
) -> Option<Message<'static>> {
    let (response, out) = sent(service, &ask.bytes(), ctx(sender, transport)).await;
    match response {
        Response::Answered => Some(Message::parse(&out).unwrap().into_owned()),
        Response::Drop => None,
        other => panic!("{other:?}"),
    }
}

/// The codes of the Extended DNS Errors of `message`.
pub(super) fn codes(message: &Message<'_>) -> Vec<u16> {
    message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.unwrap().code().value())
            .collect()
    })
}

/// No wake waits and no slot is held.
pub(super) fn untouched(wake: &NotifyWake) {
    assert_eq!(wake.pending(), 0, "a wake");
    assert_eq!(wake.take(), [], "a slot");
}

/// The denial of a stranger at `apex`: no answer over UDP; REFUSED over TCP, with code 18 where
/// the request carries an OPT record and none where it does not; no wake and no slot.
async fn denied(service: &DnsService, wake: &NotifyWake, apex: &str, sender: &str) {
    assert!(
        answer(service, &Ask::of(apex), sender, Transport::Udp)
            .await
            .is_none(),
        "{apex}"
    );
    let with_opt = answer(service, &Ask::of(apex).with_opt(), sender, Transport::Tcp)
        .await
        .expect("an answer over TCP");
    assert_eq!(with_opt.rcode(), Rcode::REFUSED, "{apex}");
    assert_eq!(codes(&with_opt), [18], "{apex}");
    assert!(!with_opt.flags.authoritative());
    let bare = answer(service, &Ask::of(apex), sender, Transport::Tcp)
        .await
        .expect("an answer over TCP");
    assert_eq!(bare.rcode(), Rcode::REFUSED);
    assert!(bare.edns.is_none());
    untouched(wake);
}

/// A stranger at a secondary gets no answer over UDP and REFUSED over TCP, and nothing wakes.
/// Break: take every sender, and the stranger gets NOERROR.
#[tokio::test]
async fn a_stranger_at_a_secondary_gets_no_answer_and_no_wake() {
    let (service, wake) = serving(standard());
    denied(&service, &wake, "corp.test", STRANGER).await;
}

/// A primary of a secondary is a stranger at a primary zone, which takes no NOTIFY.
#[tokio::test]
async fn a_stranger_at_a_primary_gets_no_answer_and_no_wake() {
    let (service, wake) = serving(standard());
    denied(&service, &wake, "home.test", PRIMARY).await;
}

/// A name of no zone, and a name below the apex of a secondary, meet the same denial.
#[tokio::test]
async fn a_stranger_at_no_zone_gets_no_answer_and_no_wake() {
    let (service, wake) = serving(standard());
    denied(&service, &wake, "nowhere.test", PRIMARY).await;
    denied(&service, &wake, "www.corp.test", PRIMARY).await;
}

/// A zone turned off, a primary and a zone that this build serves itself refuse alike.
#[tokio::test]
async fn a_zone_off_a_primary_and_a_built_in_zone_refuse() {
    let (service, wake) = serving(standard());
    for apex in ["off.test", "home.test", "localhost"] {
        denied(&service, &wake, apex, PRIMARY).await;
    }
}

/// The control of the denials: the primary, from a port that is not 53, gets NOERROR over UDP and
/// TCP, with one wake, and the slot holds the check with the primary at port 53 as its sender.
#[tokio::test]
async fn the_primary_gets_noerror_and_one_wake() {
    for transport in [Transport::Udp, Transport::Tcp] {
        let (service, wake) = serving(standard());
        let ok = answer(&service, &Ask::of("corp.test"), PRIMARY, transport)
            .await
            .expect("an answer");
        assert_eq!(ok.rcode(), Rcode::NOERROR);
        assert_eq!(wake.pending(), 1);
        let taken = wake.take();
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert_eq!(taken[0].zone().as_str(), "corp-test");
        assert!(taken[0].check());
        assert_eq!(taken[0].sender(), Some("192.0.2.53:53".parse().unwrap()));
    }
}

/// A sender inside the own `notify_from` of a zone, and one inside the list of `[zones]` at a zone
/// that names none, are taken. An own `[]` takes nobody of `[zones]`, and an own list takes
/// nobody of `[zones]` either.
#[tokio::test]
async fn a_sender_inside_notify_from_is_allowed() {
    let (service, wake) = serving(standard());
    for (apex, sender) in [("own.test", INSIDE), ("corp.test", ZONES_HOST)] {
        let ok = answer(&service, &Ask::of(apex), sender, Transport::Udp).await;
        assert_eq!(ok.map(|ok| ok.rcode()), Some(Rcode::NOERROR), "{apex}");
    }
    assert_eq!(wake.take().len(), 2);
    let _ = wake.pending();
    for (apex, sender) in [("closed.test", ZONES_HOST), ("own.test", ZONES_HOST)] {
        let refused = answer(&service, &Ask::of(apex), sender, Transport::Tcp).await;
        assert_eq!(refused.map(|no| no.rcode()), Some(Rcode::REFUSED), "{apex}");
    }
    assert_eq!(wake.take(), []);
}

/// A link-local primary takes a NOTIFY only from its own link. Over UDP and TCP, `fe80::53%3`
/// leaves no slot and no wake, and `fe80::53%2`, the link of the primary, takes the slot with one
/// wake. A client `fe80::53` that a PROXY header names has no link, and gets REFUSED over TCP.
/// Break: match a primary by its address alone, and the sender on link 3 takes the slot.
#[tokio::test]
async fn a_link_local_primary_takes_notify_only_from_its_link() {
    let link_local = |port: u16, scope: u32| {
        SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::53".parse().unwrap(),
            port,
            0,
            scope,
        ))
    };
    let primary = link_local(53, 2);
    let link = || {
        let notifiers = Notifiers::new(vec![primary], None).unwrap();
        let zone = Zone::unloaded(id_of("link.test"), Name::from_text("link.test").unwrap())
            .with_overrides(Overrides::default().with_notifiers(Some(notifiers)));
        let (notifies, wake) = Notifies::new();
        let settings = Settings {
            proxy_protocol_from: vec![net("203.0.113.1")],
            ..settings_of(vec![zone])
        };
        let service = DnsService::new()
            .built_with(settings)
            .with_notifies(notifies);
        (service, wake)
    };
    let query = Ask::of("link.test").bytes();
    let from = |scope: u32, transport: Transport| {
        ctx(PRIMARY, transport).with_client(crate::tests::peer(link_local(40000, scope)))
    };
    for transport in [Transport::Udp, Transport::Tcp] {
        let (service, wake) = link();
        let (response, out) = sent(&service, &query, from(3, transport)).await;
        match transport.is_datagram() {
            true => assert_eq!(response, Response::Drop),
            false => assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED),
        }
        untouched(&wake);
        let (response, out) = sent(&service, &query, from(2, transport)).await;
        assert_eq!(response, Response::Answered, "{transport:?}");
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        assert_eq!(wake.pending(), 1);
        let taken = wake.take();
        assert_eq!(taken.len(), 1, "{taken:?}");
        assert_eq!(taken[0].sender(), Some(primary));
    }
    let (service, wake) = link();
    let claimed = relayed(Transport::Tcp, Some("fe80::53"));
    let (response, out) = sent(&service, &query, claimed).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    untouched(&wake);
}

/// A response with opcode 4 gets no answer on any transport, and nothing wakes.
#[tokio::test]
async fn a_response_gets_no_answer() {
    let (service, wake) = serving(standard());
    let reply = Ask {
        flags: 0xa400,
        ..Ask::of("corp.test")
    };
    for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
        assert!(
            answer(&service, &reply, PRIMARY, transport).await.is_none(),
            "{transport:?}"
        );
    }
    untouched(&wake);
}

/// AA clear, a code, and TC, RD, RA and Z each set alone get no answer over UDP or TCP, and
/// nothing wakes, also where the body does not read. The control, the request that conforms, gets
/// NOERROR. Break: drop the check of the code in the header, and the request with code 2 and a body
/// cut short gets FORMERR.
#[tokio::test]
async fn outside_the_profile_gets_no_answer_and_no_wake() {
    let (service, wake) = serving(standard());
    for flags in [0x2000, 0x2402, 0x2600, 0x2500, 0x2480, 0x2440] {
        let ask = Ask {
            flags,
            ..Ask::of("corp.test")
        };
        for transport in [Transport::Udp, Transport::Tcp] {
            let got = answer(&service, &ask, PRIMARY, transport).await;
            assert!(got.is_none(), "{flags:#06x} over {transport:?}");
        }
        // The header alone decides where the body does not read: no FORMERR over TCP.
        let mut cut = ask.clone().hint(9).bytes();
        cut.truncate(cut.len() - 5);
        let (response, _) = sent(&service, &cut, ctx(PRIMARY, Transport::Tcp)).await;
        assert_eq!(response, Response::Drop, "{flags:#06x} with a cut body");
    }
    untouched(&wake);
    let ok = answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Tcp).await;
    assert_eq!(ok.map(|ok| ok.rcode()), Some(Rcode::NOERROR));
}

/// AD and CD are read as 0: a request with them set is taken.
#[tokio::test]
async fn ad_and_cd_are_read_as_zero() {
    let (service, wake) = serving(standard());
    for flags in [0x2420, 0x2410] {
        let ask = Ask {
            flags,
            ..Ask::of("corp.test")
        };
        let ok = answer(&service, &ask, PRIMARY, Transport::Udp).await;
        assert_eq!(
            ok.map(|ok| ok.rcode()),
            Some(Rcode::NOERROR),
            "{flags:#06x}"
        );
    }
    assert_eq!(wake.take().len(), 1);
}

/// A request whose OPT record carries the upper bits of a code is outside the profile: no answer
/// on any transport, from the primary too, and nothing wakes, though the header reads NOERROR.
/// Break: read the profile from the header alone, and the request over TCP is answered.
#[tokio::test]
async fn an_extended_code_gets_no_answer_on_any_transport() {
    let (service, wake) = serving(standard());
    let ask = Ask {
        opt: Some((1, 0)),
        ..Ask::of("corp.test")
    };
    for transport in [Transport::Udp, Transport::Tcp, Transport::Tls] {
        assert!(
            answer(&service, &ask, PRIMARY, transport).await.is_none(),
            "{transport:?}"
        );
    }
    untouched(&wake);
}

/// DNS over TLS, HTTPS and QUIC get REFUSED with code 18, from the primary and from a stranger,
/// and nothing wakes. Break: take a NOTIFY over every transport, and the primary gets NOERROR.
#[tokio::test]
async fn encrypted_transports_answer_refused_with_code_18() {
    let (service, wake) = serving(standard());
    for transport in [
        Transport::Tls,
        Transport::Https,
        Transport::Quic,
        Transport::Http3,
    ] {
        for sender in [PRIMARY, STRANGER] {
            let refused = answer(
                &service,
                &Ask::of("corp.test").with_opt(),
                sender,
                transport,
            )
            .await
            .expect("an answer");
            assert_eq!(refused.rcode(), Rcode::REFUSED, "{transport:?}");
            assert_eq!(codes(&refused), [18], "{transport:?}");
        }
    }
    untouched(&wake);
}

/// The settings of [`standard`] with the load balancer `203.0.113.1` in `proxy_protocol_from`.
fn balanced() -> (DnsService, NotifyWake) {
    let (notifies, wake) = Notifies::new();
    let settings = Settings {
        proxy_protocol_from: vec![net("203.0.113.1")],
        ..settings_of(standard())
    };
    let service = DnsService::new()
        .built_with(settings)
        .with_notifies(notifies);
    (service, wake)
}

/// A query from the load balancer with a PROXY header that named `claimed`, or no client.
fn relayed(transport: Transport, claimed: Option<&str>) -> QueryContext {
    let header = Relays::Ip {
        proxy_header: true,
        http: None,
    };
    let ctx = ctx("203.0.113.1", transport).with_relays(header);
    match claimed {
        Some(claimed) => ctx.with_client_address(claimed.parse().unwrap()).unwrap(),
        None => ctx,
    }
}

/// A datagram behind a PROXY header gets no answer, whether the header names the primary or no
/// client, and nothing wakes. The same NOTIFY from the primary itself gets NOERROR. Break: judge
/// the client that the header names, and the datagram is answered.
#[tokio::test]
async fn a_notify_behind_a_proxy_header_over_udp_gets_no_answer() {
    let (service, wake) = balanced();
    let query = Ask::of("corp.test").bytes();
    for claimed in [Some(PRIMARY), None] {
        let (response, _) = sent(&service, &query, relayed(Transport::Udp, claimed)).await;
        assert_eq!(response, Response::Drop, "{claimed:?}");
    }
    untouched(&wake);
    let (response, _) = sent(&service, &query, ctx(PRIMARY, Transport::Udp)).await;
    assert_eq!(response, Response::Answered);
}

/// A stream behind a PROXY header reads as without one: the primary that it names is taken.
#[tokio::test]
async fn a_stream_behind_a_proxy_header_reads_as_without_one() {
    let (service, wake) = balanced();
    let query = Ask::of("corp.test").bytes();
    let (response, out) = sent(&service, &query, relayed(Transport::Tcp, Some(PRIMARY))).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert_eq!(wake.take().len(), 1);
}

/// A message that does not read gets no answer over UDP, and FORMERR in a header alone over TCP,
/// with opcode 4 and AA clear. Nothing wakes.
#[tokio::test]
async fn a_body_that_does_not_read_is_dropped_over_udp_and_formerr_over_tcp() {
    let (service, wake) = serving(standard());
    let mut cut = Ask::of("corp.test").hint(9).bytes();
    cut.truncate(cut.len() - 5);
    let (response, _) = sent(&service, &cut, ctx(PRIMARY, Transport::Udp)).await;
    assert_eq!(response, Response::Drop);
    let (response, out) = sent(&service, &cut, ctx(PRIMARY, Transport::Tcp)).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(out.len(), 12);
    assert_eq!(&out[..4], &[0xbe, 0xef, 0x80 | (4 << 3), 1]);
    untouched(&wake);
}

/// A question of another type is dropped over UDP and gets FORMERR over TCP.
#[tokio::test]
async fn a_question_that_is_not_one_soa_in_is_dropped_over_udp_and_formerr_over_tcp() {
    let (service, wake) = serving(standard());
    let ask = Ask {
        qtype: 1,
        ..Ask::of("corp.test")
    };
    assert!(
        answer(&service, &ask, PRIMARY, Transport::Udp)
            .await
            .is_none()
    );
    let formerr = answer(&service, &ask, PRIMARY, Transport::Tcp)
        .await
        .unwrap();
    assert_eq!(formerr.rcode(), Rcode::FORMERR);
    untouched(&wake);
}

/// A NOTIFY from the primary whose TSIG record holds two octets of data, which do not read, meets
/// the FORMERR of the TSIG step: no answer over UDP, where the refusal is unsigned, and FORMERR
/// with no record over TCP. Nothing wakes. Break: commit it, and the slot holds a check.
#[tokio::test]
async fn a_notify_with_a_record_of_tsig_that_does_not_read() {
    let (service, wake) = serving(standard());
    let signed = Ask {
        tsig: true,
        ..Ask::of("corp.test")
    };
    assert!(
        answer(&service, &signed, PRIMARY, Transport::Udp)
            .await
            .is_none()
    );
    let formerr = answer(&service, &signed, PRIMARY, Transport::Tcp)
        .await
        .unwrap();
    assert_eq!(formerr.rcode(), Rcode::FORMERR);
    assert!(formerr.additionals.is_empty(), "no TSIG record");
    untouched(&wake);
}

/// A signed NOTIFY from a stranger meets the denial of a stranger first.
#[tokio::test]
async fn a_signed_notify_from_a_stranger_gets_no_answer() {
    let (service, wake) = serving(standard());
    let signed = Ask {
        tsig: true,
        ..Ask::of("corp.test")
    };
    assert!(
        answer(&service, &signed, STRANGER, Transport::Udp)
            .await
            .is_none()
    );
    let refused = answer(&service, &signed, STRANGER, Transport::Tcp)
        .await
        .unwrap();
    assert_eq!(refused.rcode(), Rcode::REFUSED);
    untouched(&wake);
}

/// A service with no `with_notifies` answers a NOTIFY NOTIMP, as any opcode it does not serve. The
/// control: the same service with it answers NOERROR.
#[tokio::test]
async fn a_service_without_notifies_answers_notimp() {
    let service = DnsService::new().built_with(settings_of(standard()));
    let query = Ask::of("corp.test").bytes();
    let (_, out) = sent(&service, &query, ctx(PRIMARY, Transport::Udp)).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOTIMP);
    let (notifies, _wake) = Notifies::new();
    let service = service.with_notifies(notifies);
    let (_, out) = sent(&service, &query, ctx(PRIMARY, Transport::Udp)).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
}

/// The answer is the request with QR and AA: its ID, opcode 4, its question, no answer section
/// though the request held a hint, and an OPT record where the request had one, and none where it
/// had none.
#[tokio::test]
async fn the_answer_is_the_request_with_qr_and_aa_and_no_answer_section() {
    let (service, _wake) = serving(standard());
    for ask in [
        Ask::of("corp.test").hint(5),
        Ask::of("corp.test").hint(5).with_opt(),
    ] {
        let ok = answer(&service, &ask, PRIMARY, Transport::Udp)
            .await
            .unwrap();
        assert_eq!(ok.id, 0xbeef);
        assert_eq!(ok.flags.kind(), MessageKind::Response);
        assert_eq!(ok.flags.opcode(), Opcode::NOTIFY);
        assert!(ok.flags.authoritative());
        assert!(!ok.flags.recursion_available());
        assert_eq!(ok.questions.len(), 1);
        assert_eq!(ok.questions[0].name.to_string(), "corp.test.");
        assert_eq!(ok.questions[0].qtype, RecordType::SOA);
        assert!(ok.answers.is_empty());
        assert_eq!(ok.edns.is_some(), ask.opt.is_some());
    }
}

/// A question whose name points into the header reads one octet longer than it was written. The
/// NOTIFY commits, and its answer, which writes the name whole, does not fit in the size of the
/// request over UDP, so it goes out over TCP alone. Break: the budget of the payload alone over
/// UDP, and the longer answer goes out.
#[tokio::test]
async fn an_answer_over_udp_is_never_longer_than_its_request() {
    // The pointer at offset 5 reads the low octet of QDCOUNT, 1, as the length of a label, and
    // the high octet of ANCOUNT, 0, as its octet: the name `\000.`.
    let query = [
        0xbe, 0xef, 0x24, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 5, 0, 6, 0, 1,
    ];
    let odd = Zone::unloaded(
        ZoneId::new("odd").unwrap(),
        Name::from_text("\\000.").unwrap(),
    )
    .with_overrides(Overrides::default().with_notifiers(Some(notifiers(&[PRIMARY], None))));
    let (service, wake) = serving(vec![odd]);
    let (response, _) = sent(&service, &query, ctx(PRIMARY, Transport::Udp)).await;
    assert_eq!(response, Response::Drop);
    assert_eq!(wake.pending(), 1, "the commit came first");
    assert_eq!(wake.take().len(), 1);
    let (response, out) = sent(&service, &query, ctx(PRIMARY, Transport::Tcp)).await;
    assert_eq!(response, Response::Answered);
    assert_eq!(out.len(), query.len() + 1);
}

/// A version of EDNS that this server does not speak commits, and then gets BADVERS, with AA clear.
#[tokio::test]
async fn an_unspoken_edns_version_gets_badvers_after_the_commit() {
    let (service, wake) = serving(standard());
    let ask = Ask {
        opt: Some((0, 1)),
        ..Ask::of("corp.test")
    };
    let badvers = answer(&service, &ask, PRIMARY, Transport::Udp)
        .await
        .unwrap();
    assert_eq!(badvers.rcode(), Rcode::BADVERS);
    assert!(!badvers.flags.authoritative());
    assert_eq!(wake.pending(), 1);
    assert_eq!(wake.take().len(), 1);
}
