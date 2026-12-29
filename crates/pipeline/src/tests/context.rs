//! The address getters of `QueryContext` give one form of each address, the form that
//! `with_client_address` made once.

use super::*;
use std::net::IpAddr;

/// The peer of every context here: a proxy that names its client.
const PROXY: &str = "198.51.100.50:40000";

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

fn proxy() -> PeerAddress {
    crate::tests::peer(PROXY.parse().expect("an address"))
}

/// A context from the proxy over `transport`, with no claim.
fn from(peer: PeerAddress, transport: Transport) -> QueryContext {
    let arrived_on = "192.0.2.53:53".parse().expect("an address");
    QueryContext::new(peer, arrived_on, transport, 1232, Relays::PLAIN)
}

/// Each form of a claim reaches every address getter in one form: the mapped form as IPv4, and
/// `::`, `::1` and a native IPv6 address as themselves. The compatible form is refused, so no
/// getter can meet it. The peer stays the peer whatever the claim. The control is the context
/// with no claim, whose client is the peer.
#[test]
fn each_form_of_a_claim_reaches_every_getter_clean() {
    let cases = [
        ("192.0.2.1", Some("192.0.2.1")),
        ("::ffff:192.0.2.1", Some("192.0.2.1")),
        ("::192.0.2.1", None),
        ("::", Some("::")),
        ("::1", Some("::1")),
        ("2001:db8::7", Some("2001:db8::7")),
    ];
    for (claim, want) in cases {
        let built = from(proxy(), Transport::Tcp).with_client_address(ip(claim));
        let Some(want) = want else {
            assert!(built.is_none(), "{claim} was taken");
            continue;
        };
        let ctx = built.unwrap_or_else(|| panic!("{claim} was refused"));
        assert_eq!(ctx.client_address(), Some(ip(want)), "{claim}");
        assert_eq!(ctx.client_ip(), ip(want), "{claim}");
        assert_eq!(ctx.client(), proxy(), "{claim}");
        assert_eq!(ctx.observed().client, proxy(), "{claim}");
    }
    let plain = from(proxy(), Transport::Tcp);
    assert_eq!(plain.client_address(), None);
    assert_eq!(plain.client_ip(), ip("198.51.100.50"));
    assert_eq!(plain.observed().client, proxy());
}

/// A service whose zone answers `192.0.2.1` alone, which logs to `telemetry`. The client table
/// names `192.0.2.1` `laptop` and `203.0.113.0/24` `branch`, and a client subnet option from
/// `192.0.2.1` is trusted.
fn answering_one(telemetry: &query_log::testing::ShownSoon) -> DnsService {
    let mut clients = named("laptop", "192.0.2.1");
    let branch = clients
        .add(
            ClientName::new("branch").expect("a name"),
            tadoru_core::GroupId::DEFAULT,
        )
        .expect("a second name");
    clients
        .claim_subnet(
            dns_proto::IpNet::parse("203.0.113.0/24").expect("a net"),
            branch,
        )
        .expect("a free subnet");
    let one = vec![dns_proto::IpNet::parse("192.0.2.1").expect("a net")];
    DnsService::new()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            zone_query_from: one.clone(),
            clients: Arc::new(clients),
            subnets: tadoru_core::SubnetPolicy::new(None, true, one),
            ..zoned_settings()
        })
}

/// The query of `nas.example.test A`, with a client subnet option for `203.0.113.0/24` where
/// `subnet` holds.
fn nas(subnet: bool) -> Vec<u8> {
    let mut bytes = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    if subnet {
        bytes[11] = 1;
        bytes.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11]);
        bytes.extend_from_slice(&[0, 8, 0, 7, 0, 1, 24, 0, 203, 0, 113]);
    }
    bytes
}

async fn rcode_of(service: &DnsService, query: &[u8], ctx: QueryContext) -> Rcode {
    let mut out = Vec::new();
    service.handle(query, ctx, &mut out).await;
    Message::parse(&out).expect("an answer").rcode()
}

/// A peer in the compatible form is an IPv6 address, which `PeerAddress::new` keeps as it is.
/// No rule names it, so the zone that answers `192.0.2.1` refuses it. The control is a peer at
/// `192.0.2.1`, which is answered.
#[tokio::test]
async fn a_peer_in_the_compatible_form_is_itself() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = crate::tests::query_log(dir.path());
    let service = answering_one(&telemetry);
    let compatible = crate::tests::peer("[::192.0.2.1]:53535".parse().expect("an address"));
    let ctx = from(compatible, Transport::Udp);
    assert_eq!(ctx.client_ip(), ip("::192.0.2.1"));
    assert_eq!(rcode_of(&service, &nas(false), ctx).await, Rcode::REFUSED);
    let plain = crate::tests::peer("192.0.2.1:53535".parse().expect("an address"));
    let answered = rcode_of(&service, &nas(false), from(plain, Transport::Udp)).await;
    assert_eq!(answered, Rcode::NOERROR);
}

/// A claim of `192.0.2.1` and one of `::ffff:192.0.2.1` are one client through `handle`: the
/// zone answers both, both rows name `192.0.2.1` with the proxy as the relay, and a client subnet
/// option from it is honoured, so the row names the client of the subnet. The control is a claim
/// of `192.0.2.2`: the zone refuses it, and its option is not trusted, so its row names the
/// `default` client, which takes every address that no other client holds.
#[tokio::test]
async fn a_mapped_claim_is_one_client_through_handle() {
    let dir = tempfile::tempdir().expect("a directory");
    let telemetry = crate::tests::query_log(dir.path());
    let service = answering_one(&telemetry);
    let claiming = |claim: &str| {
        from(proxy(), Transport::Tcp)
            .with_client_address(ip(claim))
            .expect("a claim a rule can name")
    };
    for claim in ["192.0.2.1", "::ffff:192.0.2.1"] {
        for subnet in [false, true] {
            let rcode = rcode_of(&service, &nas(subnet), claiming(claim)).await;
            assert_eq!(rcode, Rcode::NOERROR, "{claim} {subnet}");
        }
    }
    let other = rcode_of(&service, &nas(true), claiming("192.0.2.2")).await;
    assert_eq!(other, Rcode::REFUSED);
    let rows = crate::tests::wait_for_rows(&telemetry.store, 5);
    assert_eq!(rows.len(), 5);
    let (control, claimed): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|row| row.client == Some(ip("192.0.2.2")));
    assert_eq!(control.len(), 1);
    assert_eq!(control[0].client_name.as_deref(), Some("default"));
    for row in &claimed {
        assert_eq!(row.client, Some(ip("192.0.2.1")), "{row:?}");
        assert_eq!(row.via, Some(ip("198.51.100.50")), "{row:?}");
    }
    let named_as = |name: &str| {
        claimed
            .iter()
            .filter(|row| row.client_name.as_deref() == Some(name))
            .count()
    };
    assert_eq!(named_as("branch"), 2, "{claimed:?}");
    assert_eq!(named_as("laptop"), 2, "{claimed:?}");
}

/// The lines of the fields of `QueryContext` in `source` that are public, in any form.
fn public_fields(source: &str) -> Vec<String> {
    let start = source
        .find("pub struct QueryContext {")
        .expect("the struct is in its file");
    let body = &source[start..];
    let end = body.find("\n}\n").expect("the struct ends");
    body[..end]
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| line.starts_with("pub ") || line.starts_with("pub("))
        .map(str::to_owned)
        .collect()
}

/// No field of `QueryContext` is public, not even to this crate, so a module of this crate cannot
/// set the claimed address without its clean either. The doc tests of the struct hold the same
/// rule for other crates. The control is the same text with one field made `pub(crate)`, which
/// the check finds.
#[test]
fn no_field_of_the_context_is_public() {
    let source = include_str!("../context.rs");
    assert_eq!(public_fields(source), Vec::<String>::new());
    let opened = source.replacen(
        "    client_address: Option<IpAddr>,",
        "    pub(crate) client_address: Option<IpAddr>,",
        1,
    );
    assert_ne!(opened, source, "the control found no field to open");
    assert_eq!(
        public_fields(&opened),
        ["pub(crate) client_address: Option<IpAddr>,"]
    );
}
