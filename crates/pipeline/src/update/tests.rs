#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use dns_proto::{Edns, Name, RData, Record, RecordType, Ttl};
use zone::{NamePattern, UpdatePolicy, UpdateRule, UpdateTypes, Zone, ZoneId};

use super::*;
use crate::{DnsService, QueryContext, Relays, Response};

/// The updates of a zone in doubt, which the query path answers with nothing.
mod doubt;
/// The update of a secondary zone, which every sender gets refused.
mod secondary;

/// `example.test` and `two.test`, whose policies let `192.0.2.1` change the A records below
/// their apex over UDP, and `quiet.test`, which has no policy.
fn zones() -> Arc<Zones> {
    let zone = |apex: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.168.1.1\n"
        );
        let id = ZoneId::new(&apex.replace('.', "-")).unwrap();
        Zone::read(id, Name::from_text(apex).unwrap(), &text).unwrap()
    };
    let rule = UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
        vec![NamePattern::parse("*.example.test").unwrap()],
        UpdateTypes::Only(vec![RecordType::A]),
        true,
    )
    .unwrap();
    let policy = UpdatePolicy::new(vec![rule]);
    let held = zone("example.test").with_policy(policy.clone());
    let two = zone("two.test").with_policy(policy.and_then(|policy| {
        let rule = policy.rules()[0].clone();
        let names = vec![NamePattern::parse("*.two.test").unwrap()];
        let rule = UpdateRule::new(rule.networks().to_vec(), names, rule.types().clone(), true);
        UpdatePolicy::new(vec![rule.unwrap()])
    }));
    let zones = vec![held, two, zone("quiet.test")];
    Arc::new(Zones::new(zones, zone::Served::Upstream).unwrap())
}

/// An update of `zone`, with the type of its zone section and these records in its update
/// section, and an OPT record where `edns` says so.
fn update(zone: &str, qtype: RecordType, records: &[Record<'_>], edns: bool) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00];
    out.extend_from_slice(&u16::try_from(records.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&u16::from(edns).to_be_bytes());
    Name::from_text(zone).unwrap().write(&mut out);
    out.extend_from_slice(&qtype.value().to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]);
    for record in records {
        record.write(&mut out).unwrap();
    }
    if edns {
        out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

fn add(owner: &str, rdata: RData<'static>) -> Record<'static> {
    let ttl = Ttl::new(300).unwrap();
    Record::new(Name::from_text(owner).unwrap(), Class::IN, ttl, rdata)
}

fn address() -> RData<'static> {
    RData::A("192.0.2.77".parse().unwrap())
}

fn context(client: &str, transport: Transport) -> QueryContext {
    QueryContext::new(
        crate::tests::peer(format!("{client}:53535").parse().unwrap()),
        "192.0.2.53:53".parse().unwrap(),
        transport,
        Edns::DEFAULT_PAYLOAD_SIZE,
        Relays::PLAIN,
    )
}

/// The bytes of the response to `query` under `ctx`.
async fn bytes(query: &[u8], ctx: QueryContext) -> Vec<u8> {
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let mut out = Vec::new();
    let response = service.handle(query, ctx, &mut out).await;
    assert_eq!(response, Response::Answered);
    out
}

/// The response to `query` under `ctx`, read back, with the codes of its Extended DNS Errors.
async fn ask_with(query: &[u8], ctx: QueryContext) -> (Message<'static>, Vec<u16>) {
    let out = bytes(query, ctx).await;
    let message = Message::parse(&out).unwrap().into_owned();
    let codes = message.edns.as_ref().map_or_else(Vec::new, |edns| {
        edns.extended_errors()
            .map(|error| error.unwrap().code().value())
            .collect()
    });
    (message, codes)
}

/// The response to `query` from `client` over `transport`.
async fn ask(query: &[u8], client: &str, transport: Transport) -> (Message<'static>, Vec<u16>) {
    ask_with(query, context(client, transport)).await
}

/// An update with one prerequisite that breaks its format: a lifetime that is not zero.
fn broken(zone: &str) -> Vec<u8> {
    let mut query = update(zone, RecordType::SOA, &[], false);
    query[7] = 1;
    Name::from_text(&format!("x.{zone}"))
        .unwrap()
        .write(&mut query);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 1, 0, 4, 192, 0, 2, 1]);
    query
}

/// An update that the policy covers passes every check. A service with no channel of updates
/// answers it NOTIMP. The response is the header and the zone section, with QR and
/// opcode 5 and no other flag, though the update set the reserved bits of RD and CD.
#[tokio::test]
async fn an_update_inside_the_policy_passes_the_branch() {
    let mut query = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        false,
    );
    query[2] |= 0x01;
    query[3] |= 0x10;
    for transport in [Transport::Udp, Transport::Tcp] {
        let out = bytes(&query, context("192.0.2.1", transport)).await;
        assert_eq!(&out[2..4], &[0xa8, 0x04], "{transport:?}");
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::NOTIMP, "{transport:?}");
        assert_eq!(message.id, 0x1234);
        assert_eq!(message.questions.len(), 1);
        assert_eq!(
            message.questions[0].name,
            Name::from_text("example.test").unwrap()
        );
        assert!(message.answers.is_empty() && message.authorities.is_empty());
        assert!(
            message.edns.is_none(),
            "no OPT record where the update had none"
        );
    }
}

/// The sender is the client that a trusted proxy named, where one did.
#[tokio::test]
async fn the_sender_is_the_client_of_the_query() {
    let query = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let ctx = context("198.51.100.7", Transport::Tcp)
        .with_client_address("192.0.2.1".parse().unwrap())
        .unwrap();
    let (message, _) = ask_with(&query, ctx).await;
    assert_eq!(message.rcode(), Rcode::NOTIMP);
    assert!(
        message.edns.is_some(),
        "an OPT record where the update had one"
    );
}

/// A deletion of class ANY carries no data, which `Message::parse` refuses. The branch reads
/// it before that parse, so it is answered.
#[tokio::test]
async fn a_deletion_of_class_any_is_answered() {
    let mut query = update("example.test", RecordType::SOA, &[], false);
    query[9] = 1;
    Name::from_text("laptop.example.test")
        .unwrap()
        .write(&mut query);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0xff, 0, 0, 0, 0, 0, 0]);
    let (message, _) = ask(&query, "192.0.2.1", Transport::Udp).await;
    assert_eq!(message.rcode(), Rcode::NOTIMP);
}

/// An update from a sender that a rule names, outside the policy, is REFUSED with code 18
/// over a connection, and without it over UDP. An update over DNS over HTTPS is refused the
/// same way.
#[tokio::test]
async fn a_refusal_by_the_policy_names_itself_over_a_connection() {
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let outside = update("example.test", RecordType::SOA, &[text], true);
    let (message, codes) = ask(&outside, "192.0.2.1", Transport::Tcp).await;
    assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![18]));
    let (message, codes) = ask(&outside, "192.0.2.1", Transport::Udp).await;
    assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
    assert!(message.edns.is_some(), "the OPT record without the code");

    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let (message, codes) = ask(&inside, "192.0.2.1", Transport::Https).await;
    assert_eq!(
        (message.rcode(), codes),
        (Rcode::REFUSED, vec![18]),
        "DNS over HTTPS"
    );
}

/// A sender that no rule of the zone names learns nothing: a held apex, a zone without a
/// policy, a name below a held apex and a name of no zone all get REFUSED without a code.
/// NOTAUTH goes to a sender that a rule of the covering zone names.
#[tokio::test]
async fn a_stranger_learns_no_zone() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    let quiet = update("quiet.test", RecordType::SOA, &[], true);
    let elsewhere = update("other.test", RecordType::SOA, &[], true);
    for query in [&inside, &below, &quiet, &elsewhere] {
        let (message, codes) = ask(query, "198.51.100.7", Transport::Tcp).await;
        assert_eq!((message.rcode(), codes), (Rcode::REFUSED, vec![]));
        let (message, codes) = ask(query, "192.0.2.1", Transport::Tcp).await;
        let expected = match query {
            query if query == &inside => (Rcode::NOTIMP, vec![]),
            query if query == &below => (Rcode::NOTAUTH, vec![]),
            _ => (Rcode::REFUSED, vec![]),
        };
        assert_eq!((message.rcode(), codes), expected);
    }
}

/// A sender outside `query_from` is a stranger, whatever the rules of the zone say: REFUSED
/// with no code at the apex and below it, for an update that the policy lets in, one that it
/// refuses, and one that does not read. So it learns no NOTAUTH, no code 18 and no result of a
/// prerequisite. The same sender inside the list gets each of the answers of a named sender.
#[tokio::test]
async fn a_sender_outside_query_from_is_a_stranger() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let outside_policy = update("example.test", RecordType::SOA, &[text], true);
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    let unread = broken("example.test");
    for (list, named) in [("198.51.100.0/24", false), ("192.0.2.0/24", true)] {
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address();
        let settings = crate::Settings {
            zone_query_from: vec![dns_proto::IpNet::parse(list).unwrap()],
            ..service.inner.policy.load().settings.clone()
        };
        let service = service.built_with(settings);
        let mut answers = Vec::new();
        for query in [&inside, &outside_policy, &below, &unread] {
            let mut out = Vec::new();
            service
                .handle(query, context("192.0.2.1", Transport::Tcp), &mut out)
                .await;
            let message = Message::parse(&out).unwrap();
            let codes: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
                edns.extended_errors()
                    .map(|error| error.unwrap().code().value())
                    .collect()
            });
            answers.push((message.rcode(), codes));
        }
        let expected = match named {
            false => vec![(Rcode::REFUSED, vec![]); 4],
            true => vec![
                (Rcode::NOTIMP, vec![]),
                (Rcode::REFUSED, vec![18]),
                (Rcode::NOTAUTH, vec![]),
                (Rcode::FORMERR, vec![]),
            ],
        };
        assert_eq!(answers, expected, "{list}");
    }
}

/// The default of `query_from` holds the private ranges alone, so the sender 192.0.2.1, which
/// the rule of the zone names, is a stranger to a zone that writes no list: REFUSED. The same
/// zone with its own list of every address takes the update, and so does a reload that writes
/// every address in `[zones]`. Break: the world as the default.
#[tokio::test]
async fn the_default_of_query_from_refuses_a_public_sender_and_a_list_lets_it_in() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let world = vec![
        dns_proto::IpNet::parse("0.0.0.0/0").unwrap(),
        dns_proto::IpNet::parse("::/0").unwrap(),
    ];
    let ask = |service: &DnsService| {
        let service = service.clone();
        let inside = inside.clone();
        async move {
            let mut out = Vec::new();
            service
                .handle(&inside, context("192.0.2.1", Transport::Tcp), &mut out)
                .await;
            Message::parse(&out).unwrap().rcode()
        }
    };
    let service = DnsService::new().with_zones(zones());
    assert_eq!(ask(&service).await, Rcode::REFUSED, "the default");
    let own: Vec<Zone> = zones()
        .iter()
        .filter(|zone| zone.origin() == zone::Origin::Operator)
        .map(|zone| {
            zone.clone()
                .with_overrides(zone::Overrides::new(None, None, Some(world.clone())))
        })
        .collect();
    let listed =
        DnsService::new().with_zones(Arc::new(Zones::new(own, zone::Served::Upstream).unwrap()));
    assert_eq!(ask(&listed).await, Rcode::NOTIMP, "the list of the zone");
    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(2),
        crate::Settings {
            zone_query_from: world,
            ..running
        },
    );
    assert_eq!(ask(&service).await, Rcode::NOTIMP, "the list of [zones]");
}

/// A frozen zone answers a stranger as every other zone does: a sender outside `query_from`,
/// and a sender inside it that no rule names, get REFUSED with no code for an update that the
/// policy lets in, one that it refuses, a name below the apex and an update that does not
/// read, so neither learns that the zone is frozen, or that it is there. The bytes are those
/// that the same zone answers unfrozen, and at the apex those of a name of no zone. The named
/// sender gets code 18 with the text `zone frozen` for the freeze, code 18 with no text for the
/// policy, NOTAUTH and FORMERR. None of them reaches the applier: this service has no channel,
/// which answers NOTIMP.
#[tokio::test]
async fn a_stranger_to_a_frozen_zone_gets_the_refused_of_a_stranger() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let outside_policy = update("example.test", RecordType::SOA, &[text], true);
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    let unread = broken("example.test");
    // A name of no zone, of the same length as the apex, so the answers are byte for byte.
    let nowhere = update(
        "exampl.tests",
        RecordType::SOA,
        &[add("laptop.exampl.tests", address())],
        true,
    );
    let answer = |zones: Arc<Zones>, list: &'static str, sender: &'static str, query: Vec<u8>| async move {
        let service = DnsService::new().with_zones(zones).open_to_every_address();
        let settings = crate::Settings {
            zone_query_from: vec![dns_proto::IpNet::parse(list).unwrap()],
            ..service.inner.policy.load().settings.clone()
        };
        let service = service.built_with(settings);
        let mut out = Vec::new();
        service
            .handle(&query, context(sender, Transport::Tcp), &mut out)
            .await;
        out
    };
    let read = |out: &[u8]| {
        let message = Message::parse(out).unwrap();
        let errors: Vec<(u16, String)> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| {
                    let error = error.unwrap();
                    (error.code().value(), error.text().to_owned())
                })
                .collect()
        });
        (message.rcode(), errors)
    };
    let queries = [&inside, &outside_policy, &below, &unread];
    let mut named = Vec::new();
    for query in queries {
        named.push(read(
            &answer(frozen(), "192.0.2.0/24", "192.0.2.1", query.clone()).await,
        ));
    }
    assert_eq!(
        named,
        [
            (Rcode::REFUSED, vec![(18, String::from("zone frozen"))]),
            (Rcode::REFUSED, vec![(18, String::new())]),
            (Rcode::NOTAUTH, vec![]),
            (Rcode::FORMERR, vec![]),
        ]
    );
    for (list, sender) in [
        ("192.0.2.0/24", "192.0.2.2"),
        ("198.51.100.0/24", "192.0.2.1"),
    ] {
        for query in queries {
            let held = answer(frozen(), list, sender, query.clone()).await;
            assert_eq!(read(&held), (Rcode::REFUSED, vec![]), "{list} {sender}");
            let thawed = answer(zones(), list, sender, query.clone()).await;
            assert_eq!(held, thawed, "{list} {sender}: the freeze shows");
        }
        let at_apex = answer(frozen(), list, sender, inside.clone()).await;
        let mut no_zone = answer(frozen(), list, sender, nowhere.clone()).await;
        // The same message for a name outside every zone, with the zone section of its own.
        let section = Header::LEN..Header::LEN + "example.test".len() + 2;
        no_zone[section.clone()].copy_from_slice(&at_apex[section]);
        assert_eq!(at_apex, no_zone, "{list} {sender}: the zone shows");
    }
}

/// A claimed client in the IPv4-mapped form is that IPv4 address to `query_from`, for a
/// question and for an update alike: inside the list, it gets the answer and the answers of a
/// named sender, and outside it the REFUSED of a stranger for both. Review found the question
/// read with the address as it came, and the update with it canonical. The claim is written
/// straight into the field, as a caller without the builder can, from a relay outside the list.
/// A peer can no longer be in that form (`PeerAddress`).
#[tokio::test]
async fn a_mapped_address_is_read_as_its_ipv4_address_by_query_from() {
    let question = {
        let mut asked = Message::query(
            7,
            Opcode::QUERY,
            Question {
                name: Name::from_text("ns.example.test").unwrap(),
                qtype: RecordType::A,
                qclass: Class::IN,
            },
        );
        asked.flags = asked.flags.with_recursion_desired(false);
        let mut out = Vec::new();
        asked.write(&mut out).unwrap();
        out
    };
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let settings = crate::Settings {
        zone_query_from: vec![dns_proto::IpNet::parse("192.0.2.0/24").unwrap()],
        ..service.inner.policy.load().settings.clone()
    };
    let service = service.built_with(settings);
    let context = |client: &str, transport| {
        context("203.0.113.9", transport)
            .with_client_address(client.parse().unwrap())
            .expect("a claim a rule can name")
    };
    for (client, asked, updated) in [
        ("::ffff:192.0.2.1", Rcode::NOERROR, Rcode::NOTAUTH),
        ("::ffff:198.51.100.7", Rcode::REFUSED, Rcode::REFUSED),
    ] {
        let mut out = Vec::new();
        service
            .handle(&question, context(client, Transport::Tcp), &mut out)
            .await;
        let answered = Message::parse(&out).unwrap();
        assert_eq!(answered.rcode(), asked, "{client}: the question");
        assert_eq!(
            answered.answers.is_empty(),
            asked == Rcode::REFUSED,
            "{client}"
        );
        let mut out = Vec::new();
        service
            .handle(&below, context(client, Transport::Tcp), &mut out)
            .await;
        assert_eq!(
            Message::parse(&out).unwrap().rcode(),
            updated,
            "{client}: the update"
        );
    }
}

/// The list of the zone's `zone.toml` decides an update ahead of `[zones]`: a sender that the
/// open table and a rule both name is a stranger to a zone whose own list leaves it out, and
/// gets the answers of a named sender from a zone whose own list holds it.
#[tokio::test]
async fn the_list_of_a_zone_decides_an_update() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    for (list, expected) in [
        ("198.51.100.0/24", [Rcode::REFUSED, Rcode::REFUSED]),
        ("192.0.2.0/24", [Rcode::NOTIMP, Rcode::NOTAUTH]),
    ] {
        let listed: Vec<Zone> = zones()
            .iter()
            .map(|zone| {
                let zone = zone.clone();
                match zone.apex() == &Name::from_text("example.test").unwrap() {
                    true => zone.with_overrides(zone::Overrides::new(
                        None,
                        None,
                        Some(vec![dns_proto::IpNet::parse(list).unwrap()]),
                    )),
                    false => zone,
                }
            })
            .filter(|zone| zone.origin() == Origin::Operator)
            .collect();
        let service = DnsService::new().with_zones(Arc::new(
            Zones::new(listed, zone::Served::Upstream).unwrap(),
        ));
        for (query, rcode) in [&inside, &below].into_iter().zip(expected) {
            let mut out = Vec::new();
            service
                .handle(query, context("192.0.2.1", Transport::Tcp), &mut out)
                .await;
            let message = Message::parse(&out).unwrap();
            assert_eq!(message.rcode(), rcode, "{list}");
            assert!(
                message
                    .edns
                    .as_ref()
                    .is_none_or(|edns| edns.extended_errors().next().is_none()),
                "{list}: a code went with the answer"
            );
        }
    }
}

/// The zone decides before the format of a later record: a stranger gets the REFUSED of a
/// name outside every zone, a sender named below a held apex NOTAUTH, and a sender named at
/// it FORMERR (RFC 2136 section 3.1.1).
#[tokio::test]
async fn the_zone_decides_before_the_records() {
    let cases = [
        ("example.test", "192.0.2.1", Rcode::FORMERR),
        ("example.test", "198.51.100.7", Rcode::REFUSED),
        ("sub.example.test", "192.0.2.1", Rcode::NOTAUTH),
        ("other.test", "192.0.2.1", Rcode::REFUSED),
    ];
    for (zone, client, rcode) in cases {
        let out = bytes(&broken(zone), context(client, Transport::Udp)).await;
        assert_eq!(out.len(), 12, "the header alone, {zone} from {client}");
        assert_eq!(
            &out[..4],
            &[0x12, 0x34, 0xa8, u8::try_from(rcode.value()).unwrap()]
        );
    }
}

/// An OPT record of version 1 gets BADVERS, before the policy has a say, and without code 18.
#[tokio::test]
async fn an_unknown_edns_version_is_badvers() {
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let mut query = update("example.test", RecordType::SOA, &[text], true);
    let version = query.len() - 5;
    query[version] = 1;
    for transport in [Transport::Udp, Transport::Tcp] {
        let (message, codes) = ask(&query, "192.0.2.1", transport).await;
        assert_eq!((message.rcode(), codes), (Rcode::BADVERS, vec![]));
    }
}

/// A zone section of another type is FORMERR, and one of class ANY or NONE names no zone and
/// is REFUSED. Both answer with the header alone and the identifier of the update. A zone
/// section of class CH reads and names no zone of this server.
#[tokio::test]
async fn a_zone_section_that_does_not_read_gets_the_header_alone() {
    let typed = update("example.test", RecordType::A, &[], false);
    let out = bytes(&typed, context("192.0.2.1", Transport::Udp)).await;
    assert_eq!(out, [0x12, 0x34, 0xa8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);

    for (class, rcode) in [
        ([0x00, 0xff], 0x05),
        ([0x00, 0xfe], 0x05),
        ([0x00, 0x03], 0x05),
    ] {
        let mut query = update("example.test", RecordType::SOA, &[], false);
        let at = query.len() - 2;
        query[at..].copy_from_slice(&class);
        let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
        assert_eq!(&out[..4], &[0x12, 0x34, 0xa8, rcode], "{class:?}");
    }
}

/// A zone name that points into the header reads longer than it was written. Over UDP the
/// answer is never longer than the update, so it goes without the zone section, and keeps the
/// OPT record that carries BADVERS. Review found an update of 18 bytes answered with 27, and
/// then BADVERS sent as NOERROR.
#[tokio::test]
async fn an_answer_over_udp_never_outgrows_the_update() {
    let mut query = vec![
        0x09, 0x41, 0x28, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00,
        0x06, 0x00, 0x01,
    ];
    assert!(
        Update::parse(&query).is_ok(),
        "a name that points into the header"
    );
    let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
    assert!(
        out.len() <= query.len(),
        "{} bytes to {}",
        out.len(),
        query.len()
    );
    assert_eq!(&out[..4], &[0x09, 0x41, 0xa8, 0x05]);

    query[11] = 1;
    query.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x01, 0, 0, 0, 0]);
    let out = bytes(&query, context("192.0.2.1", Transport::Udp)).await;
    assert!(
        out.len() <= query.len(),
        "{} bytes to {}",
        out.len(),
        query.len()
    );
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.rcode(), Rcode::BADVERS);
    assert!(message.questions.is_empty());
}

/// The answer of an UPDATE over UDP offers `edns_answer_payload` in its OPT record, under the
/// cap of the listener, as every answer does.
#[tokio::test]
async fn the_answer_of_an_update_offers_the_setting() {
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let running = service.settings();
    service.reload(
        tadoru_core::Revision::new(1),
        crate::Settings {
            edns_answer_payload: 1400,
            ..running
        },
    );
    let query = update("example.test", RecordType::SOA, &[], true);
    let ctx = context("192.0.2.1", Transport::Udp).with_max_udp_payload(4096);
    let mut out = Vec::new();
    assert_eq!(
        service.handle(&query, ctx, &mut out).await,
        Response::Answered
    );
    let message = Message::parse(&out).unwrap();
    assert_eq!(message.edns.map(|edns| edns.payload_size), Some(1400));
}

/// A response with opcode 5 is no request, and the query path drops it.
#[tokio::test]
async fn a_response_with_opcode_five_is_dropped() {
    let mut query = update("example.test", RecordType::SOA, &[], false);
    query[2] |= 0x80;
    assert!(!is_update(&query));
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address();
    let mut out = Vec::new();
    let ctx = context("192.0.2.1", Transport::Udp);
    assert_eq!(service.handle(&query, ctx, &mut out).await, Response::Drop);
}

/// The answer of an applier that applied the update, with `rcode`.
fn reply_of(rcode: Rcode) -> UpdateAnswer {
    UpdateAnswer {
        rcode,
        result: UpdateResult::Applied,
        extended: None,
    }
}

/// A service of [`zones`] whose updates go to the returned receiver.
fn served() -> (DnsService, mpsc::UnboundedReceiver<UpdateRequest>) {
    let (channel, requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .with_zones(zones())
        .open_to_every_address()
        .with_updates(channel);
    (service, requests)
}

/// An add of an address below the apex of `zone`, which the policy lets `192.0.2.1` make.
fn inside(zone: &str) -> Vec<u8> {
    let owner = format!("laptop.{zone}");
    update(zone, RecordType::SOA, &[add(&owner, address())], false)
}

/// The code of the answer to `query` from `192.0.2.1` over TCP, in a task of its own.
fn spawn(service: &DnsService, query: Vec<u8>) -> tokio::task::JoinHandle<Rcode> {
    let service = service.clone();
    tokio::spawn(async move {
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Tcp);
        service.handle(&query, ctx, &mut out).await;
        Message::parse(&out).unwrap().rcode()
    })
}

/// An update of a zone turned off below a zone that answers, whose rule names the sender, is
/// REFUSED, whether it reads or not, as the update of a name outside every zone. The zone above
/// does not read it as a name below its own apex.
#[tokio::test]
async fn an_update_of_a_zone_turned_off_below_a_zone_that_answers_is_refused() {
    let rule = |names: &str| {
        UpdatePolicy::new(vec![
            UpdateRule::new(
                vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
                vec![NamePattern::parse(names).unwrap()],
                UpdateTypes::Only(vec![RecordType::A]),
                true,
            )
            .unwrap(),
        ])
    };
    let zone = |id: &str, apex: &str| {
        let text = format!(
            "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 1 3600 600 604800 300 )\n\
                 @ IN NS ns.{apex}.\nns IN A 192.168.1.1\n"
        );
        Zone::read(
            ZoneId::new(id).unwrap(),
            Name::from_text(apex).unwrap(),
            &text,
        )
        .unwrap()
    };
    let parent = zone("example-test", "example.test").with_policy(rule("*.example.test"));
    let child = zone("lab-example-test", "lab.example.test")
        .with_policy(rule("*.lab.example.test"))
        .with_enabled(false);
    let zones = Arc::new(Zones::new(vec![parent, child], zone::Served::Upstream).unwrap());
    let (channel, mut requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .with_zones(zones)
        .open_to_every_address()
        .with_updates(channel);
    for query in [inside("lab.example.test"), broken("lab.example.test")] {
        let mut out = Vec::new();
        let ctx = context("192.0.2.1", Transport::Tcp);
        service.handle(&query, ctx, &mut out).await;
        assert_eq!(out[3] & 0x0f, Rcode::REFUSED.value() as u8, "{out:?}");
    }
    assert!(requests.try_recv().is_err(), "nothing reached the channel");
}

/// An update of a zone turned off is the update of a name outside every zone: REFUSED, and it
/// never reaches the channel, from a sender that the rule of the zone names.
#[tokio::test]
async fn an_update_of_a_zone_turned_off_is_refused() {
    let held: Vec<Zone> = zones()
        .iter()
        .filter(|zone| zone.origin() == Origin::Operator)
        .map(|zone| {
            let off = zone.id().as_str() == "example-test";
            zone.clone().with_enabled(!off)
        })
        .collect();
    let zones = Arc::new(Zones::new(held, zone::Served::Upstream).unwrap());
    let (channel, mut requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .with_zones(zones)
        .open_to_every_address()
        .with_updates(channel);
    let mut out = Vec::new();
    let ctx = context("192.0.2.1", Transport::Tcp);
    service.handle(&inside("example.test"), ctx, &mut out).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    assert!(requests.try_recv().is_err(), "nothing reached the channel");
}

/// An update that the policy lets in goes over the channel, and its answer carries the code
/// that comes back. The request names the zone, the sender and the transport, and owns the
/// update. A refusal and a BADVERS never reach the channel.
#[tokio::test]
async fn an_update_goes_over_the_channel_and_its_code_comes_back() {
    let (service, mut requests) = served();
    let task = spawn(&service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    assert_eq!(request.zone, ZoneId::new("example-test").unwrap());
    assert_eq!(
        request.sender.address(),
        "192.0.2.1".parse::<IpAddr>().unwrap()
    );
    assert_eq!(request.transport, Transport::Tcp);
    assert_eq!(request.update.updates().len(), 1);
    assert!(!request.is_abandoned());
    request.reply.send(reply_of(Rcode::YXRRSET));
    assert_eq!(task.await.unwrap(), Rcode::YXRRSET);

    let mut out = Vec::new();
    let ctx = context("198.51.100.7", Transport::Tcp);
    service.handle(&inside("example.test"), ctx, &mut out).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::REFUSED);
    let mut badvers = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let version = badvers.len() - 5;
    badvers[version] = 1;
    let mut out = Vec::new();
    let ctx = context("192.0.2.1", Transport::Tcp);
    service.handle(&badvers, ctx, &mut out).await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
    assert!(requests.try_recv().is_err(), "nothing reached the channel");
}

/// An update that nobody answers before the deadline of the query gets SERVFAIL, and its
/// request then reads as abandoned. So does one whose channel has no receiver.
#[tokio::test(start_paused = true)]
async fn the_deadline_answers_servfail() {
    let (service, mut requests) = served();
    assert_eq!(
        spawn(&service, inside("example.test")).await.unwrap(),
        Rcode::SERVFAIL
    );
    let late = requests.recv().await.unwrap();
    assert!(late.is_abandoned());
    drop(requests);
    let started = tokio::time::Instant::now();
    assert_eq!(
        spawn(&service, inside("example.test")).await.unwrap(),
        Rcode::SERVFAIL
    );
    assert_eq!(
        started.elapsed(),
        std::time::Duration::ZERO,
        "no receiver, at once"
    );
}

/// The queue of a zone holds 64 updates, counted while their requests live: a query that is
/// cancelled leaves its request in the queue. The next update of that zone gets SERVFAIL at
/// once, an update of another zone still goes, and a place comes back when a request is
/// dropped.
#[tokio::test(start_paused = true)]
async fn the_queue_of_a_zone_holds_sixty_four() {
    let (service, mut requests) = served();
    let waiting: Vec<_> = (0..UPDATES_PER_ZONE)
        .map(|_| spawn(&service, inside("example.test")))
        .collect();
    let mut held = Vec::new();
    for _ in 0..UPDATES_PER_ZONE {
        held.push(requests.recv().await.unwrap());
    }
    for task in &waiting {
        task.abort();
    }
    for task in waiting {
        let _ = task.await;
    }

    // The clock of tokio, which stands still here until every task waits.
    let started = tokio::time::Instant::now();
    let full = spawn(&service, inside("example.test")).await.unwrap();
    assert_eq!(full, Rcode::SERVFAIL);
    assert_eq!(started.elapsed(), std::time::Duration::ZERO, "at once");

    let other = spawn(&service, inside("two.test"));
    let request = requests.recv().await.unwrap();
    assert_eq!(request.zone, ZoneId::new("two-test").unwrap());
    request.reply.send(reply_of(Rcode::NOERROR));
    assert_eq!(
        other.await.unwrap(),
        Rcode::NOERROR,
        "another zone still goes"
    );

    drop(held.pop());
    let next = spawn(&service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    request.reply.send(reply_of(Rcode::NOERROR));
    assert_eq!(next.await.unwrap(), Rcode::NOERROR, "the place came back");
}

/// `example.test`, where `192.0.2.1` may change the A records below the apex alone, over UDP
/// where `udp` says so, and `laptop` holds an A record and a TXT record. Stopped where
/// `stopped` says so, and checked to be.
fn deleting(udp: bool, stopped: bool) -> Zones {
    let text = "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( 1 3600 600 604800 300 )\n\
                    @ IN NS ns.example.test.\nns IN A 192.168.1.1\n\
                    laptop IN A 192.0.2.7\nlaptop IN TXT \"x\"\n";
    let id = ZoneId::new("example-test").unwrap();
    let rule = UpdateRule::new(
        vec![dns_proto::IpNet::parse("192.0.2.1").unwrap()],
        vec![NamePattern::parse("*.example.test").unwrap()],
        UpdateTypes::Only(vec![RecordType::A]),
        udp,
    )
    .unwrap();
    let zone = Zone::read(id.clone(), Name::from_text("example.test").unwrap(), text)
        .unwrap()
        .with_policy(UpdatePolicy::new(vec![rule]));
    let held = Zones::new(vec![zone], zone::Served::Upstream).unwrap();
    if !stopped {
        return held;
    }
    let held = held.with_stopped(&[(id, Arc::from("damaged"))]);
    let apex = Name::from_text("example.test").unwrap();
    assert!(
        held.covering_in(&apex, Origin::Operator)
            .is_some_and(|zone| zone.stopped().is_some()),
        "the stop took"
    );
    held
}

/// A deletion of `laptop.example.test`, with an OPT record where `edns` says so.
fn deletion(edns: bool) -> Vec<u8> {
    let mut query = update("example.test", RecordType::SOA, &[], false);
    query[9] = 1;
    Name::from_text("laptop.example.test")
        .unwrap()
        .write(&mut query);
    query.extend_from_slice(&[0x00, 0xff, 0x00, 0xff, 0, 0, 0, 0, 0, 0]);
    if edns {
        query[11] = 1;
        query.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    query
}

/// A deletion of a name by a sender that may change its A records alone. The zone served
/// refuses it, because the deletion takes the TXT record there. The stopped zone holds no
/// record, so the policy lets it in, and it gets SERVFAIL rather than reaching the channel. So
/// the command applier writes no row for it. A refusal that reads no record stays a refusal on
/// the stopped zone: a stranger, DNS over HTTPS with code 18, and a rule closed to UDP. None of
/// them reaches the channel.
#[tokio::test(start_paused = true)]
async fn a_stopped_zone_answers_after_the_policy() {
    use Transport::{Http3, Https, Tcp, Udp};
    let named = "192.0.2.1";
    let cases = [
        (deleting(true, false), named, Udp, Rcode::REFUSED, vec![]),
        (deleting(true, false), named, Tcp, Rcode::REFUSED, vec![18]),
        (deleting(true, true), named, Udp, Rcode::SERVFAIL, vec![]),
        (deleting(true, true), named, Tcp, Rcode::SERVFAIL, vec![]),
        (
            deleting(true, true),
            "198.51.100.7",
            Tcp,
            Rcode::REFUSED,
            vec![],
        ),
        (deleting(true, true), named, Https, Rcode::REFUSED, vec![18]),
        (deleting(true, true), named, Http3, Rcode::REFUSED, vec![18]),
        (deleting(false, true), named, Udp, Rcode::REFUSED, vec![]),
        (deleting(false, true), named, Tcp, Rcode::SERVFAIL, vec![]),
    ];
    for (zones, client, transport, rcode, codes) in cases {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .open_to_every_address()
            .with_zones(Arc::new(zones))
            .with_updates(channel);
        let mut out = Vec::new();
        service
            .handle(&deletion(true), context(client, transport), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        let found: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.unwrap().code().value())
                .collect()
        });
        assert_eq!(
            (message.rcode(), found),
            (rcode, codes),
            "{client} over {transport:?}"
        );
        assert!(
            requests.try_recv().is_err(),
            "nothing reached the channel, {client} over {transport:?}"
        );
    }
}

/// The zone of [`deleting`] as a copy past its deadline, with no stop published. The copy keeps the
/// values of the zone, its policy among them, and names no primary. A real copy never reaches the
/// read of the stop of an update: a secondary refuses each update first, with code 18. So this zone
/// is made for the test.
fn past_its_deadline(udp: bool) -> Zones {
    let stops = [(ZoneId::new("example-test").unwrap(), Arc::from("expired"))];
    let (set, _cells) = crate::tests::expired::stopped_as(
        &deleting(udp, false),
        &stops,
        crate::tests::expired::Stop::Expired,
    );
    set
}

/// The expired form of [`a_stopped_zone_answers_after_the_policy`]: an update that the policy lets
/// in gets SERVFAIL from a copy past its deadline, after the refusals, as from the published stop.
/// The update adds an A record, which the policy lets in on the records that the copy still holds.
/// Nothing reaches the channel. Break: the read of `zone.stopped()` alone in `judge` sends the
/// update of the copy to the channel.
#[tokio::test(start_paused = true)]
async fn a_copy_past_its_deadline_answers_after_the_policy() {
    use Transport::{Http3, Https, Tcp, Udp};
    let named = "192.0.2.1";
    let cases = [
        (past_its_deadline(true), named, Udp, Rcode::SERVFAIL, vec![]),
        (past_its_deadline(true), named, Tcp, Rcode::SERVFAIL, vec![]),
        (
            past_its_deadline(true),
            "198.51.100.7",
            Tcp,
            Rcode::REFUSED,
            vec![],
        ),
        (
            past_its_deadline(true),
            named,
            Https,
            Rcode::REFUSED,
            vec![18],
        ),
        (
            past_its_deadline(true),
            named,
            Http3,
            Rcode::REFUSED,
            vec![18],
        ),
        (past_its_deadline(false), named, Udp, Rcode::REFUSED, vec![]),
        (
            past_its_deadline(false),
            named,
            Tcp,
            Rcode::SERVFAIL,
            vec![],
        ),
    ];
    let addition = || {
        let record = add("laptop.example.test", address());
        update("example.test", RecordType::SOA, &[record], true)
    };
    for (zones, client, transport, rcode, codes) in cases {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .open_to_every_address()
            .with_zones(Arc::new(zones))
            .with_updates(channel);
        let mut out = Vec::new();
        service
            .handle(&addition(), context(client, transport), &mut out)
            .await;
        let message = Message::parse(&out).unwrap();
        let found: Vec<u16> = message.edns.as_ref().map_or_else(Vec::new, |edns| {
            edns.extended_errors()
                .map(|error| error.unwrap().code().value())
                .collect()
        });
        assert_eq!(
            (message.rcode(), found),
            (rcode, codes),
            "{client} over {transport:?}"
        );
        assert!(
            requests.try_recv().is_err(),
            "nothing reached the channel, {client} over {transport:?}"
        );
    }
    // The control: the same copy with its cell ahead sends the update to the channel.
    let (channel, mut requests) = mpsc::unbounded_channel();
    let stops = [(ZoneId::new("example-test").unwrap(), Arc::from("expired"))];
    let (zones, cells) = crate::tests::expired::stopped_as(
        &deleting(true, false),
        &stops,
        crate::tests::expired::Stop::Expired,
    );
    cells[0].set(std::time::SystemTime::now() + std::time::Duration::from_secs(1_000));
    let service = DnsService::new()
        .open_to_every_address()
        .with_zones(Arc::new(zones))
        .with_updates(channel);
    let asked = {
        let service = service.clone();
        tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&addition(), context(named, Tcp), &mut out)
                .await;
            Message::parse(&out).unwrap().rcode()
        })
    };
    // Bounded, so a regression that refuses the update fails here rather than waiting forever: the
    // service keeps the sender alive. The clock of the test is paused, so the bound passes at once
    // where nothing else can run.
    let bound = std::time::Duration::from_secs(5);
    let request = tokio::time::timeout(bound, requests.recv())
        .await
        .expect("the update reaches the channel within the bound")
        .expect("the channel is open");
    request.reply.send(reply_of(Rcode::NOERROR));
    let rcode = tokio::time::timeout(bound, asked)
        .await
        .expect("the answer comes within the bound");
    assert_eq!(rcode.unwrap(), Rcode::NOERROR);
}

/// [`zones`] with `example.test` frozen at serial 1, and checked to be.
fn frozen() -> Arc<Zones> {
    let freeze = zone::journal::Frozen {
        sequence: 1,
        serial: dns_proto::Serial::new(1),
        since: 0,
    };
    let held = zones().with_frozen(&[(ZoneId::new("example-test").unwrap(), freeze)]);
    let apex = Name::from_text("example.test").unwrap();
    assert!(
        held.covering_in(&apex, Origin::Operator)
            .is_some_and(|zone| zone.frozen() == Some(freeze)),
        "the freeze took"
    );
    Arc::new(held)
}

/// The answer to `query` from `client` over `transport`, by a service of `zones` with a
/// channel: its bytes, its code, the code and the text of each Extended DNS Error, or `None`
/// with no OPT record, and whether a request reached the channel. Under a paused clock, a
/// request that reaches it waits for its deadline and gets SERVFAIL.
async fn answered_by(
    zones: Arc<Zones>,
    query: &[u8],
    client: &str,
    transport: Transport,
) -> (Vec<u8>, Rcode, Option<Vec<(u16, String)>>, bool) {
    let (channel, mut requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .with_zones(zones)
        .open_to_every_address()
        .with_updates(channel);
    let mut out = Vec::new();
    service
        .handle(query, context(client, transport), &mut out)
        .await;
    let message = Message::parse(&out).unwrap();
    let errors = message.edns.as_ref().map(|edns| {
        edns.extended_errors()
            .map(|error| {
                let error = error.unwrap();
                (error.code().value(), error.text().to_owned())
            })
            .collect()
    });
    let rcode = message.rcode();
    (out, rcode, errors, requests.try_recv().is_ok())
}

/// An update of a frozen zone that the policy lets in is REFUSED with code 18 and the text
/// `zone frozen` over a connection, and with no code over UDP or without an OPT record. It
/// never reaches the channel, its row of the query log holds the code, and it counts as
/// refused. After the thaw the same update reaches the channel.
#[tokio::test(start_paused = true)]
async fn a_frozen_zone_refuses_an_update_with_code_18() {
    let with_edns = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let plain = inside("example.test");
    let text = || Some(vec![(18, String::from(FROZEN))]);
    let cases = [
        (&with_edns, Transport::Tcp, text()),
        (&with_edns, Transport::Tls, text()),
        (&with_edns, Transport::Quic, text()),
        (&with_edns, Transport::Udp, Some(vec![])),
        (&plain, Transport::Tcp, None),
        (&plain, Transport::Udp, None),
    ];
    for (query, transport, errors) in cases {
        let (out, rcode, found, reached) =
            answered_by(frozen(), query, "192.0.2.1", transport).await;
        assert_eq!((rcode, found), (Rcode::REFUSED, errors), "{transport:?}");
        assert!(!reached, "nothing reached the channel, {transport:?}");
        let read = Update::parse(query).unwrap();
        let ctx = context("192.0.2.1", transport);
        let logged = query_log::testing::stored_of(|log| {
            row(log, Some(&read), &out, &ctx, &crate::Settings::default())
        });
        let codes = match transport {
            Transport::Udp => vec![],
            _ if query == &plain => vec![],
            _ => vec![18],
        };
        assert_eq!(
            (logged.rcode, logged.extended_errors),
            (Rcode::REFUSED.value(), Some(codes)),
            "{transport:?}"
        );
    }
    assert_eq!(
        result_of(Verdict::Frozen, Rcode::REFUSED),
        UpdateResult::Refused
    );

    // The thaw publishes the set without the freeze.
    let (_, rcode, _, reached) =
        answered_by(zones(), &with_edns, "192.0.2.1", Transport::Tcp).await;
    assert!(reached, "the thawed zone takes the update again");
    assert_eq!(rcode, Rcode::SERVFAIL, "the deadline, with no applier");
}

/// An update that the query path lets in, and that the command applier then refuses because
/// a freeze came first, carries code 18 and the text `zone frozen` over a connection, as the
/// refusal before the queue does, and no code over UDP. Its row of the query log holds the
/// code it was sent with.
#[tokio::test]
async fn an_update_that_the_applier_finds_frozen_gets_code_18() {
    let query = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    for (transport, errors, codes) in [
        (Transport::Tcp, vec![(18, String::from(FROZEN))], vec![18]),
        (Transport::Tls, vec![(18, String::from(FROZEN))], vec![18]),
        (Transport::Udp, vec![], vec![]),
    ] {
        let (channel, mut requests) = mpsc::unbounded_channel();
        let service = DnsService::new()
            .with_zones(zones())
            .open_to_every_address()
            .with_updates(channel);
        let asked = query.clone();
        let task = tokio::spawn(async move {
            let mut out = Vec::new();
            service
                .handle(&asked, context("192.0.2.1", transport), &mut out)
                .await;
            out
        });
        let request: UpdateRequest = requests.recv().await.expect("a request");
        request.reply.send(UpdateAnswer {
            rcode: Rcode::REFUSED,
            result: UpdateResult::Refused,
            extended: Some(UpdateExtended::Frozen),
        });
        let out = task.await.unwrap();
        let message = Message::parse(&out).unwrap();
        assert_eq!(message.rcode(), Rcode::REFUSED, "{transport:?}");
        let found: Vec<(u16, String)> = message
            .edns
            .as_ref()
            .expect("an OPT record")
            .extended_errors()
            .map(|error| {
                let error = error.unwrap();
                (error.code().value(), error.text().to_owned())
            })
            .collect();
        assert_eq!(found, errors, "{transport:?}");
        let read = Update::parse(&query).unwrap();
        let ctx = context("192.0.2.1", transport);
        let logged = query_log::testing::stored_of(|log| {
            row(log, Some(&read), &out, &ctx, &crate::Settings::default())
        });
        assert_eq!(logged.extended_errors, Some(codes), "{transport:?}");
    }
}

/// The queue of a zone that a freeze has closed takes no update: the query path refuses it as
/// an update of a frozen zone, REFUSED and refused, with the code 18 of a frozen zone, and the
/// count of the zone stays where it was. An update of another zone takes its place. Once the
/// freeze opens the queue again, the zone takes a place too.
#[tokio::test]
async fn a_closed_queue_refuses_an_update_as_frozen() {
    let (channel, mut requests) = mpsc::unbounded_channel();
    let updates = Updates::new(channel);
    let queue = updates.queue();
    let zone = ZoneId::new("example-test").unwrap();
    let other = ZoneId::new("other-test").unwrap();
    let update = Update::parse(&inside("example.test")).unwrap().into_owned();
    let sender: IpAddr = "192.0.2.1".parse().unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    queue.close(&zone);
    let asked = updates
        .ask(
            zone.clone(),
            update.clone(),
            zone::Sender::new(sender, zone::Transport::Stream),
            Transport::Tcp,
            deadline,
            None,
        )
        .await;
    assert_eq!(asked, Asked::now(UpdateAnswer::frozen()));
    assert_eq!(queue.waiting(&zone), 0);
    assert!(requests.try_recv().is_err(), "nothing reached the channel");
    // Another zone takes its place while the first is closed.
    let asking = tokio::spawn({
        let updates = updates.clone();
        let update = update.clone();
        async move {
            updates
                .ask(
                    other,
                    update,
                    stream(sender),
                    Transport::Tcp,
                    deadline,
                    None,
                )
                .await
        }
    });
    let request = requests.recv().await.expect("a request of the other zone");
    request.reply.send(reply_of(Rcode::NOERROR));
    assert_eq!(asking.await.unwrap().answer.rcode, Rcode::NOERROR);
    queue.open(&zone);
    let asking = tokio::spawn(async move {
        updates
            .ask(zone, update, stream(sender), Transport::Tcp, deadline, None)
            .await
    });
    let request = requests
        .recv()
        .await
        .expect("a request once the queue is open");
    assert_eq!(queue.waiting(&request.zone), 1);
    request.reply.send(reply_of(Rcode::NOERROR));
    assert_eq!(asking.await.unwrap().answer.rcode, Rcode::NOERROR);
}

/// The latest deadline of a zone is that of the update in its queue that came with the latest,
/// whichever came first, and the zone has none once its queue is empty. Another zone keeps its
/// own. Review found the freeze waiting by another deadline.
#[test]
fn the_queue_keeps_the_latest_deadline_of_a_zone() {
    let queue = UpdateQueue::default();
    let zone = ZoneId::new("example-test").unwrap();
    let other = ZoneId::new("other-test").unwrap();
    let update = Update::parse(&inside("example.test")).unwrap().into_owned();
    let sender: IpAddr = "192.0.2.1".parse().unwrap();
    let now = tokio::time::Instant::now();
    let later = now + std::time::Duration::from_secs(10);
    let sooner = now + std::time::Duration::from_secs(1);
    let ask = |zone: &ZoneId, deadline| {
        queue
            .request(
                zone.clone(),
                update.clone(),
                zone::Sender::new(sender, zone::Transport::Stream),
                Transport::Tcp,
                deadline,
            )
            .unwrap()
    };
    let short = ask(&zone, sooner);
    let long = ask(&zone, later);
    let elsewhere = ask(&other, sooner);
    assert_eq!(queue.latest_deadline(&zone), Some(later));
    assert_eq!(queue.latest_deadline(&other), Some(sooner));
    drop(long);
    drop(short);
    assert_eq!(queue.latest_deadline(&zone), None);
    assert_eq!(queue.latest_deadline(&other), Some(sooner));
    drop(elsewhere);
    assert_eq!(queue.latest_deadline(&other), None);
}

/// The codes that the answer to an update carries are the ones counted: code 18 once over a
/// connection, and none over UDP, where the answer has no Extended DNS Error.
#[tokio::test]
async fn the_codes_of_an_answer_to_an_update_are_the_ones_sent() {
    let query = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    for (transport, codes) in [(Transport::Tcp, vec![18]), (Transport::Udp, vec![])] {
        let (out, _, _, _) = answered_by(frozen(), &query, "192.0.2.1", transport).await;
        assert_eq!(sent_codes(&out), codes, "{transport:?}");
    }
}

/// The freeze answers after the zone section, the transport and the policy, in the order of
/// the command applier, so each of their refusals stays as it is: a stranger gets REFUSED with
/// no code, a name below the apex NOTAUTH, and an update outside the policy and DNS over HTTPS
/// code 18 with no text. None of them reaches the channel.
#[tokio::test(start_paused = true)]
async fn a_frozen_zone_answers_after_the_policy() {
    let inside = update(
        "example.test",
        RecordType::SOA,
        &[add("laptop.example.test", address())],
        true,
    );
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let outside = update("example.test", RecordType::SOA, &[text], true);
    let below = update("sub.example.test", RecordType::SOA, &[], true);
    let bare = || Some(vec![(18, String::new())]);
    let cases = [
        (
            &inside,
            "198.51.100.7",
            Transport::Tcp,
            Rcode::REFUSED,
            Some(vec![]),
        ),
        (
            &below,
            "192.0.2.1",
            Transport::Tcp,
            Rcode::NOTAUTH,
            Some(vec![]),
        ),
        (
            &outside,
            "192.0.2.1",
            Transport::Tcp,
            Rcode::REFUSED,
            bare(),
        ),
        (
            &inside,
            "192.0.2.1",
            Transport::Https,
            Rcode::REFUSED,
            bare(),
        ),
    ];
    for (query, client, transport, rcode, errors) in cases {
        let (_, found_rcode, found, reached) =
            answered_by(frozen(), query, client, transport).await;
        assert_eq!(
            (found_rcode, found),
            (rcode, errors),
            "{client} over {transport:?}"
        );
        assert!(
            !reached,
            "nothing reached the channel, {client} over {transport:?}"
        );
    }
}

/// A freeze of `example.test` turns the verdict of an update that the served zone lets in into
/// the refusal of a frozen zone, and leaves every other verdict, and each verdict of another
/// zone, as it is. Every sender, transport, list of `query_from` and update of the table, at
/// the apex, below it and in other zones.
#[test]
fn a_freeze_changes_only_an_allowed_update() {
    use Transport::{Http3, Https, Quic, Tcp, Tls, Udp};
    let served = zones();
    let frozen = frozen();
    let text = add(
        "laptop.example.test",
        RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
    );
    let queries = [
        inside("example.test"),
        inside("two.test"),
        update("example.test", RecordType::SOA, &[text], true),
        update("sub.example.test", RecordType::SOA, &[], true),
        update("quiet.test", RecordType::SOA, &[], true),
        update("other.test", RecordType::SOA, &[], true),
    ];
    let lists = [
        vec![dns_proto::IpNet::parse("0.0.0.0/0").unwrap()],
        vec![dns_proto::IpNet::parse("198.51.100.0/24").unwrap()],
    ];
    let mut seen = std::collections::HashSet::new();
    let apex = Name::from_text("example.test").unwrap();
    let clock = crate::stop::Clock::new();
    for query in &queries {
        let read = Update::parse(query).unwrap();
        // The zone that the freeze holds, for an update of its apex or below it.
        let held = read.zone().name.is_subdomain_of(&apex);
        for list in &lists {
            for sender in ["192.0.2.1", "198.51.100.7"] {
                let sender: IpAddr = sender.parse().unwrap();
                for transport in [Udp, Tcp, Tls, Https, Quic, Http3] {
                    let before = judge(
                        &served,
                        list,
                        &read,
                        &over(sender, transport),
                        transport,
                        &clock,
                    );
                    let after = judge(
                        &frozen,
                        list,
                        &read,
                        &over(sender, transport),
                        transport,
                        &clock,
                    );
                    let expected = match before {
                        Verdict::Allowed if held => Verdict::Frozen,
                        other => other,
                    };
                    assert_ne!(before, Verdict::Frozen, "a served zone is not frozen");
                    assert_eq!(
                        after,
                        expected,
                        "{:?} from {sender} over {transport:?}",
                        read.zone().name
                    );
                    seen.insert(format!("{before:?}"));
                }
            }
        }
    }
    for verdict in ["Allowed", "Refused", "NotAuth", "Prohibited"] {
        assert!(
            seen.contains(verdict),
            "the table reaches {verdict}: {seen:?}"
        );
    }
}

/// An update that the policy lets in over TCP, TLS and DoQ is refused over DoH on HTTP/2 and on
/// HTTP/3 alike, because a proxy in front names its sender. Break: the
/// refusal of `judge` that reads `== Transport::Https`, and HTTP/3 is let in.
#[test]
fn an_update_over_either_version_of_doh_is_prohibited() {
    let served = zones();
    let list = [dns_proto::IpNet::parse("0.0.0.0/0").unwrap()];
    let query = inside("example.test");
    let read = Update::parse(&query).unwrap();
    let sender: IpAddr = "192.0.2.1".parse().unwrap();
    let clock = crate::stop::Clock::new();
    for (transport, verdict) in [
        (Transport::Tcp, Verdict::Allowed),
        (Transport::Tls, Verdict::Allowed),
        (Transport::Quic, Verdict::Allowed),
        (Transport::Https, Verdict::Prohibited),
        (Transport::Http3, Verdict::Prohibited),
    ] {
        assert_eq!(
            judge(
                &served,
                &list,
                &read,
                &over(sender, transport),
                transport,
                &clock
            ),
            verdict,
            "{transport:?}"
        );
    }
}

/// The rows of the query log that `service` wrote, newest first, once there are `want`.
fn rows_of(store: &query_log::LogStore, want: usize) -> Vec<query_log::StoredRow> {
    query_log::testing::rows(store, want)
}

/// Each update is a row of the query log, of the kind `update`: the client, the zone, type
/// SOA, the code and the Extended DNS Errors of the answer. An update that did not read has a
/// row too, with no name. With `store_names` off the zone goes, and the rest stays. Each keeps
/// the transport it came over, and AA 0.
#[tokio::test]
async fn each_update_is_a_row_of_the_query_log() {
    use query_log::{Kind, Source};
    for names in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let telemetry = crate::tests::query_log(dir.path());
        let service = DnsService::new()
            .built_with(crate::Settings {
                zones: zones(),
                privacy: query_log::Privacy {
                    store_names: names,
                    ..query_log::Privacy::STORE_ALL
                },
                ..crate::Settings::default()
            })
            .open_to_every_address()
            .with_query_log(telemetry.log.clone());
        let text = add(
            "laptop.example.test",
            RData::Txt(dns_proto::TxtData::new(b"\x01x").unwrap()),
        );
        let outside = update("example.test", RecordType::SOA, &[text], true);
        for (query, transport) in [
            (inside("example.test"), Transport::Udp),
            (outside, Transport::Tcp),
            (broken("example.test"), Transport::Udp),
        ] {
            let mut out = Vec::new();
            service
                .handle(&query, context("192.0.2.1", transport), &mut out)
                .await;
        }
        let rows = rows_of(&telemetry.store, 3);
        let zone = names.then(|| String::from("example.test."));
        let seen: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.kind,
                    row.qtype,
                    row.rcode,
                    row.name.clone(),
                    row.extended_errors.clone(),
                    row.source,
                )
            })
            .collect();
        let update = |rcode: Rcode, name: Option<String>, codes: Vec<u16>| {
            (
                Kind::Update,
                6,
                rcode.value(),
                name,
                Some(codes),
                Source::Local,
            )
        };
        assert_eq!(
            seen,
            [
                update(Rcode::FORMERR, None, vec![]),
                update(Rcode::REFUSED, zone.clone(), vec![18]),
                update(Rcode::NOTIMP, zone, vec![]),
            ],
            "names {names}"
        );
        assert!(
            rows.iter()
                .all(|row| row.client == Some("192.0.2.1".parse().unwrap())),
            "{rows:?}"
        );
        // The transport each came over, newest first, and no AA bit, which no answer to an
        // update carries.
        let facts: Vec<_> = rows
            .iter()
            .map(|row| (row.transport, row.authoritative))
            .collect();
        assert_eq!(
            facts,
            [
                (Some(Transport::Udp), Some(false)),
                (Some(Transport::Tcp), Some(false)),
                (Some(Transport::Udp), Some(false)),
            ],
            "names {names}"
        );
    }
}

/// A query log in `dir`, with both privacy switches on, and a service of `settings` that writes
/// to it and sends its updates to the returned receiver.
fn logged(
    dir: &std::path::Path,
    settings: crate::Settings,
) -> (
    query_log::testing::ShownSoon,
    DnsService,
    mpsc::UnboundedReceiver<UpdateRequest>,
) {
    let telemetry = crate::tests::query_log(dir);
    let (channel, requests) = mpsc::unbounded_channel();
    let service = DnsService::new()
        .built_with(settings)
        .open_to_every_address()
        .with_query_log(telemetry.log.clone())
        .with_updates(channel);
    (telemetry, service, requests)
}

/// The row of an update names its client the way the row of a question does: the address
/// that a trusted proxy claimed, the name that the client table gives it, and the proxy in
/// `via`, and the group that client runs under. With `store_clients` off, the row holds none of the four. A BADVERS answer, whose
/// upper bits are in the OPT record, is code 16 in the row.
#[tokio::test]
async fn an_update_names_the_group_of_its_client() {
    let mut clients = tadoru_core::Clients::default();
    let id = clients
        .add(
            tadoru_core::ClientName::new("laptop").unwrap(),
            tadoru_core::GroupId::at(1).unwrap(),
        )
        .unwrap();
    clients
        .claim_address("192.0.2.1".parse().unwrap(), id)
        .unwrap();
    // The proxy is a client of another group, so a lookup by its address names that group
    // and not the one of the client it relays.
    let relay = clients
        .add(
            tadoru_core::ClientName::new("relay").unwrap(),
            tadoru_core::GroupId::at(2).unwrap(),
        )
        .unwrap();
    clients
        .claim_address("192.0.2.200".parse().unwrap(), relay)
        .unwrap();
    let clients = Arc::new(clients);
    let named = |name: &str| crate::Group {
        name: tadoru_core::GroupName::new(name).unwrap(),
        ..crate::Group::default()
    };
    let groups = Arc::new(crate::Groups::new(
        crate::Group::default(),
        vec![named("kids"), named("other")],
    ));
    let proxy: IpAddr = "192.0.2.200".parse().unwrap();
    let claimed = || {
        context("192.0.2.1", Transport::Tcp)
            .with_client(crate::tests::peer(std::net::SocketAddr::new(proxy, 40000)))
            .with_client_address("192.0.2.1".parse().unwrap())
            .unwrap()
    };
    let owner = "laptop.example.test";
    let mut badvers = update(
        "example.test",
        RecordType::SOA,
        &[add(owner, address())],
        true,
    );
    let version = badvers.len() - 5;
    badvers[version] = 1;
    for stored in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (telemetry, service, mut requests) = logged(
            dir.path(),
            crate::Settings {
                zones: zones(),
                clients: Arc::clone(&clients),
                groups: Arc::clone(&groups),
                privacy: query_log::Privacy {
                    store_clients: stored,
                    ..query_log::Privacy::STORE_ALL
                },
                ..crate::Settings::default()
            },
        );
        let mut out = Vec::new();
        service.handle(&badvers, claimed(), &mut out).await;
        assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::BADVERS);
        assert!(requests.try_recv().is_err(), "a BADVERS is never sent");
        let rows = rows_of(&telemetry.store, 1);
        let seen = (
            rows[0].rcode,
            rows[0].client,
            rows[0].client_name.as_deref(),
            rows[0].via,
        );
        let want = match stored {
            true => (
                16,
                Some("192.0.2.1".parse().unwrap()),
                Some("laptop"),
                Some(proxy),
            ),
            false => (16, None, None, None),
        };
        assert_eq!(seen, want, "store_clients {stored}");
        assert_eq!(
            rows[0].client_group.as_deref(),
            stored.then_some("kids"),
            "the group follows store_clients"
        );
    }
}

/// The code of the last update of a test, which no other update there gets.
const SENTINEL: Rcode = Rcode::NOTZONE;

/// The rows of `store` once the row of the [`SENTINEL`] is there, and their codes in order.
/// The writer keeps the order of the rows it is given, so every row given before that one is
/// there too.
fn rows_to_sentinel(store: &query_log::LogStore) -> (Vec<query_log::StoredRow>, Vec<u16>) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let rows = query_log::testing::rows(store, 0);
        if rows.iter().any(|row| row.rcode == SENTINEL.value()) {
            let mut codes: Vec<u16> = rows.iter().map(|row| row.rcode).collect();
            codes.sort_unstable();
            return (rows, codes);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the query log never held the row of the sentinel"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// An update that the applier answers with `rcode`, from start to end, for a row that comes
/// after every row before it.
async fn applied(
    service: &DnsService,
    requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
    rcode: Rcode,
) {
    let task = spawn(service, inside("example.test"));
    requests.recv().await.unwrap().reply.send(reply_of(rcode));
    assert_eq!(task.await.unwrap(), rcode);
}

/// An update whose query goes while it waits, as the futures of a TCP connection go when it
/// closes. Where `sent` holds a code, the applier sends it first, and the query goes before
/// it reads it. The request, for the applier to answer or to drop.
async fn gone(
    service: &DnsService,
    requests: &mut mpsc::UnboundedReceiver<UpdateRequest>,
    sent: Option<Rcode>,
) -> Option<UpdateRequest> {
    let task = spawn(service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    let request = match sent {
        Some(rcode) => {
            request.reply.send(reply_of(rcode));
            None
        }
        None => Some(request),
    };
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    if let Some(request) = &request {
        assert!(request.is_abandoned(), "the query is gone");
    }
    request
}

/// With a channel, an update that the applier answers is one row with its code, and one that
/// times out is one row with SERVFAIL, the applier's later code read by nobody. The query path
/// writes each, once.
#[tokio::test(start_paused = true)]
async fn an_applied_update_and_a_late_one_are_one_row_each() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged(
        dir.path(),
        crate::Settings {
            zones: zones(),
            ..crate::Settings::default()
        },
    );
    applied(&service, &mut requests, Rcode::YXRRSET).await;
    let late = spawn(&service, inside("example.test"));
    let held = requests.recv().await.unwrap();
    assert_eq!(late.await.unwrap(), Rcode::SERVFAIL);
    // A code that no other update here gets, so a row that it wrote would show.
    held.reply.send(reply_of(Rcode::NXRRSET));
    // The last row, behind any that the late answer could write.
    applied(&service, &mut requests, SENTINEL).await;
    let (_, codes) = rows_to_sentinel(&telemetry.store);
    let want = [Rcode::SERVFAIL, Rcode::YXRRSET, SENTINEL].map(Rcode::value);
    assert_eq!(codes, want);
}

/// A query that goes while its update waits still leaves one row, written by the end that ends
/// last: with the code that the applier sends after the query went, with SERVFAIL where the
/// applier drops the request unanswered, and with the code that the applier sent before the
/// query read it.
#[tokio::test]
async fn an_update_whose_query_goes_is_still_a_row() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged(
        dir.path(),
        crate::Settings {
            zones: zones(),
            ..crate::Settings::default()
        },
    );
    let answered_after = gone(&service, &mut requests, None).await.unwrap();
    answered_after.reply.send(reply_of(Rcode::NXRRSET));
    drop(gone(&service, &mut requests, None).await);
    assert!(
        gone(&service, &mut requests, Some(Rcode::YXRRSET))
            .await
            .is_none()
    );
    // The last row, behind any that the three could write twice.
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, codes) = rows_to_sentinel(&telemetry.store);
    let want = [Rcode::SERVFAIL, Rcode::YXRRSET, Rcode::NXRRSET, SENTINEL].map(Rcode::value);
    assert_eq!(codes, want);
    assert!(
        rows.iter().all(|row| row.kind == query_log::Kind::Update
            && row.name.as_deref() == Some("example.test.")
            && row.client == Some("192.0.2.1".parse().unwrap())
            && row.extended_errors == Some(Vec::new())),
        "{rows:?}"
    );
}

/// A request whose query is gone reads as abandoned before its deadline, and one whose
/// deadline passed reads so while its query waits.
#[tokio::test(start_paused = true)]
async fn a_request_is_abandoned_by_its_query_or_its_deadline() {
    let update = Update::parse(&inside("example.test")).unwrap().into_owned();
    let zone = ZoneId::new("example-test").unwrap();
    let sender: IpAddr = "192.0.2.1".parse().unwrap();
    let later = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let (request, answer) = UpdateRequest::new(
        zone.clone(),
        update.clone(),
        stream(sender),
        Transport::Tcp,
        later,
    );
    assert!(!request.is_abandoned());
    drop(answer);
    assert!(request.is_abandoned(), "the query is gone");
    let (request, _answer) = UpdateRequest::new(
        zone,
        update,
        zone::Sender::new(sender, zone::Transport::Stream),
        Transport::Tcp,
        tokio::time::Instant::now(),
    );
    assert!(request.is_abandoned(), "the deadline passed");
}

/// An update whose deadline passed before it is sent gets SERVFAIL, takes no place, and never
/// reaches the channel.
#[tokio::test(start_paused = true)]
async fn an_expired_update_is_never_sent() {
    let (channel, mut requests) = mpsc::unbounded_channel();
    let updates = Updates::new(channel);
    let update = Update::parse(&inside("example.test")).unwrap().into_owned();
    let zone = ZoneId::new("example-test").unwrap();
    let sender: IpAddr = "192.0.2.1".parse().unwrap();
    let rcode = updates
        .ask(
            zone,
            update,
            zone::Sender::new(sender, zone::Transport::Stream),
            Transport::Tcp,
            tokio::time::Instant::now(),
            None,
        )
        .await;
    assert_eq!(rcode, Asked::now(UpdateAnswer::failed()));
    assert!(requests.try_recv().is_err());
    assert!(updates.queue().is_empty(), "no place taken");
}

/// The unsigned sender at `address` over a stream.
fn stream(address: IpAddr) -> zone::Sender {
    zone::Sender::new(address, zone::Transport::Stream)
}

/// The unsigned sender at `address` that came over `transport`, as the query path reads it.
fn over(address: IpAddr, transport: Transport) -> zone::Sender {
    let way = match transport {
        Transport::Udp => zone::Transport::Udp,
        _ => zone::Transport::Stream,
    };
    zone::Sender::new(address, way)
}

/// `store_clients` off, with the names on.
const CLIENTS_OFF: query_log::Privacy = query_log::Privacy {
    store_names: true,
    store_clients: false,
};

/// `store_clients` off and on again on `store`, with no step between.
fn off_and_on(store: &query_log::LogStore) {
    store.set_privacy(CLIENTS_OFF);
    store.set_privacy(query_log::Privacy::STORE_ALL);
}

/// Whether `row` holds no fact that `store_clients` covers.
fn holds_no_client(row: &query_log::StoredRow) -> bool {
    row.client.is_none()
        && row.client_name.is_none()
        && row.client_group.is_none()
        && row.via.is_none()
        && row.block_group.is_none()
        && row.transport.is_none()
}

/// The one row of `rows` with the code `rcode`.
fn the_row_of(rows: &[query_log::StoredRow], rcode: Rcode) -> &query_log::StoredRow {
    let found: Vec<_> = rows
        .iter()
        .filter(|row| row.rcode == rcode.value())
        .collect();
    assert_eq!(found.len(), 1, "one row of {rcode:?}: {rows:?}");
    found[0]
}

/// A service of [`zones`] with a query log in `dir`, for the tests of the client of a row.
fn logged_zones(
    dir: &std::path::Path,
) -> (
    query_log::testing::ShownSoon,
    DnsService,
    mpsc::UnboundedReceiver<UpdateRequest>,
) {
    logged(
        dir,
        crate::Settings {
            zones: zones(),
            ..crate::Settings::default()
        },
    )
}

/// An update that arrives with `store_clients` on, waits at the applier through an off and an
/// on, and is answered: its row is the row of its arrival, and holds no fact of its client. The
/// update of the sentinel arrives after the on and keeps its client. Breaks: `update_written`
/// builds a new row for an update that entered the ask; the row of the arrival is built with
/// `QueryRow::new`, and the sentinel keeps no client.
#[tokio::test]
async fn an_answered_update_that_waited_through_an_off_keeps_no_client() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let task = spawn(&service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    off_and_on(&telemetry.store);
    request.reply.send(reply_of(Rcode::YXRRSET));
    assert_eq!(task.await.unwrap(), Rcode::YXRRSET);
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, _) = rows_to_sentinel(&telemetry.store);
    assert!(
        holds_no_client(the_row_of(&rows, Rcode::YXRRSET)),
        "{rows:?}"
    );
    let sentinel = the_row_of(&rows, SENTINEL);
    assert_eq!(sentinel.client, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(sentinel.transport, Some(Transport::Tcp));
}

/// An update whose query goes while it waits, and an off and an on before the applier answers:
/// the applier writes the row of the arrival, with no fact of its client. Break: `Reply::send`
/// builds the row again with `row_of`.
#[tokio::test]
async fn an_update_whose_query_went_keeps_no_client_after_an_off() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let held = gone(&service, &mut requests, None).await.unwrap();
    off_and_on(&telemetry.store);
    held.reply.send(reply_of(Rcode::NXRRSET));
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, _) = rows_to_sentinel(&telemetry.store);
    assert!(
        holds_no_client(the_row_of(&rows, Rcode::NXRRSET)),
        "{rows:?}"
    );
}

/// An update whose deadline passes while the applier holds it, after an off and an on: the query
/// path writes the row of the arrival, SERVFAIL, once, with no fact of its client. Break:
/// `finish` gives back no row at the deadline, and the update has none.
#[tokio::test(start_paused = true)]
async fn an_update_past_its_deadline_keeps_no_client_after_an_off() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let late = spawn(&service, inside("example.test"));
    let held = requests.recv().await.unwrap();
    off_and_on(&telemetry.store);
    assert_eq!(late.await.unwrap(), Rcode::SERVFAIL);
    held.reply.send(reply_of(Rcode::NXRRSET));
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, codes) = rows_to_sentinel(&telemetry.store);
    assert_eq!(codes, [Rcode::SERVFAIL, SENTINEL].map(Rcode::value));
    assert!(
        holds_no_client(the_row_of(&rows, Rcode::SERVFAIL)),
        "{rows:?}"
    );
}

/// An update that the applier drops unanswered while its query waits, after an off and an on:
/// `finish` reads the closed channel, and the query path writes the row of the arrival, SERVFAIL,
/// once, with no fact of its client. Break: the closed arm of `finish` gives back no row.
#[tokio::test]
async fn an_update_dropped_unanswered_keeps_no_client_after_an_off() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let task = spawn(&service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    off_and_on(&telemetry.store);
    drop(request);
    assert_eq!(task.await.unwrap(), Rcode::SERVFAIL);
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, codes) = rows_to_sentinel(&telemetry.store);
    assert_eq!(codes, [Rcode::SERVFAIL, SENTINEL].map(Rcode::value));
    assert!(
        holds_no_client(the_row_of(&rows, Rcode::SERVFAIL)),
        "{rows:?}"
    );
}

/// How an ask of [`Updates::ask`] ends early.
#[derive(Debug, Clone, Copy)]
enum Early {
    /// The deadline passed before the ask.
    Expired,
    /// A freeze closed the queue of the zone.
    Frozen,
    /// The queue of the zone holds [`UPDATES_PER_ZONE`].
    Full,
    /// The channel to the applier is closed, and gives the request back.
    Closed,
}

/// An ask that ends as `early`, of an update whose `Pending` row was made with the switch on,
/// with an off and an on after it where `off` says so. The row that the ask gives back, written
/// as the query path writes it, and read back from the store.
async fn early_row(early: Early, off: bool) -> query_log::StoredRow {
    let dir = tempfile::tempdir().unwrap();
    // The service writes the answer and the row as the query path does, and its own channel takes
    // the update of the sentinel. The early ask goes through a channel of its own.
    let (telemetry, service, mut applier) = logged_zones(dir.path());
    let (channel, mut requests) = mpsc::unbounded_channel();
    let updates = Updates::new(channel);
    let zone = ZoneId::new("example-test").unwrap();
    let query = inside("example.test");
    let update = Update::parse(&query).unwrap().into_owned();
    let ctx = context("192.0.2.1", Transport::Tcp);
    let settings = crate::Settings {
        zones: zones(),
        ..crate::Settings::default()
    };
    let sender = || zone::Sender::new("192.0.2.1".parse().unwrap(), zone::Transport::Stream);
    let later = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let (mut waiting, mut held) = (Vec::new(), Vec::new());
    let deadline = match early {
        Early::Expired => tokio::time::Instant::now(),
        Early::Frozen => {
            updates.queue().close(&zone);
            later
        }
        Early::Full => {
            for _ in 0..UPDATES_PER_ZONE {
                let (updates, zone, update) = (updates.clone(), zone.clone(), update.clone());
                waiting.push(tokio::spawn(async move {
                    updates
                        .ask(zone, update, sender(), Transport::Tcp, later, None)
                        .await
                }));
            }
            // The applier holds each request, so each keeps its place.
            for _ in 0..UPDATES_PER_ZONE {
                held.push(requests.recv().await.unwrap());
            }
            later
        }
        Early::Closed => {
            requests.close();
            later
        }
    };
    let pending = Pending::new(Some(telemetry.log.clone()), &update, &ctx, &settings);
    if off {
        off_and_on(&telemetry.store);
    }
    let read = Some(update.clone());
    let asked = updates
        .ask(
            zone,
            update,
            sender(),
            Transport::Tcp,
            deadline,
            Some(pending),
        )
        .await;
    let rcode = match early {
        Early::Frozen => Rcode::REFUSED,
        Early::Expired | Early::Full | Early::Closed => Rcode::SERVFAIL,
    };
    assert_eq!(asked.answer.rcode, rcode, "{early:?}");
    assert!(
        asked.row.is_some(),
        "the ask gives back the row of the arrival"
    );
    let policy = service.inner.policy.load_full();
    let mut out = Vec::new();
    let _ = service.update_written(
        &query,
        &read,
        (
            Verdict::Applied(asked.answer),
            asked.counted_later,
            Logged::Asked(asked.row),
            false,
        ),
        &ctx,
        &policy,
        &mut out,
    );
    assert_eq!(Message::parse(&out).unwrap().rcode(), rcode, "{early:?}");
    for task in waiting {
        task.abort();
    }
    drop(held);
    // The row of the sentinel comes after it, so a second row of the early ask would show.
    applied(&service, &mut applier, SENTINEL).await;
    let (rows, codes) = rows_to_sentinel(&telemetry.store);
    let mut want = [rcode.value(), SENTINEL.value()];
    want.sort_unstable();
    assert_eq!(codes, want, "{early:?}");
    the_row_of(&rows, rcode).clone()
}

/// Each early end of an ask gives back the row of the arrival: a deadline that passed, a frozen
/// zone, a full queue and a closed channel. The query path writes it with the code of its answer,
/// once. After an off and an on, the row holds no fact of its client. With no off, the row of the
/// deadline keeps it, the control. Break: an early return of `Updates::ask`, or the closed arm of
/// `finish`, gives back no row.
#[tokio::test(start_paused = true)]
async fn each_early_end_of_an_ask_gives_back_the_row_of_the_arrival() {
    for early in [Early::Expired, Early::Frozen, Early::Full, Early::Closed] {
        let row = early_row(early, true).await;
        assert!(holds_no_client(&row), "{early:?}: {row:?}");
        assert_eq!(row.name.as_deref(), Some("example.test."), "{early:?}");
    }
    let row = early_row(Early::Expired, false).await;
    assert_eq!(
        row.client,
        Some("192.0.2.1".parse().unwrap()),
        "the control"
    );
}

/// The switch of the names off, and the clients on.
const NAMES_OFF: query_log::Privacy = query_log::Privacy {
    store_names: false,
    store_clients: true,
};

/// `store_names` off and on again on `store`, with no step between.
fn names_off_and_on(store: &query_log::LogStore) {
    store.set_privacy(NAMES_OFF);
    store.set_privacy(query_log::Privacy::STORE_ALL);
}

/// An update that arrives with `store_names` on, waits at the applier through an off and an on of
/// the names, and is answered: its row is the row of its arrival, holds no zone, and keeps its
/// client. The update of the sentinel arrives after the on and holds its zone. Breaks: the query
/// path builds a new row for an update that entered the ask; the intake keeps the names under the
/// switch of its moment.
#[tokio::test]
async fn an_answered_update_that_waited_through_an_off_of_the_names_keeps_no_zone() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let task = spawn(&service, inside("example.test"));
    let request = requests.recv().await.unwrap();
    names_off_and_on(&telemetry.store);
    request.reply.send(reply_of(Rcode::YXRRSET));
    assert_eq!(task.await.unwrap(), Rcode::YXRRSET);
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, _) = rows_to_sentinel(&telemetry.store);
    let row = the_row_of(&rows, Rcode::YXRRSET);
    assert_eq!(row.name, None, "{rows:?}");
    assert_eq!(row.client, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(
        the_row_of(&rows, SENTINEL).name.as_deref(),
        Some("example.test.")
    );
}

/// An update whose query goes while it waits, and an off and an on of the names before the
/// applier answers: the applier writes the row of the arrival, with no zone. Break: `Reply::send`
/// builds the row again with `row_of`.
#[tokio::test]
async fn an_update_whose_query_went_keeps_no_zone_after_an_off_of_the_names() {
    let dir = tempfile::tempdir().unwrap();
    let (telemetry, service, mut requests) = logged_zones(dir.path());
    let held = gone(&service, &mut requests, None).await.unwrap();
    names_off_and_on(&telemetry.store);
    held.reply.send(reply_of(Rcode::NXRRSET));
    applied(&service, &mut requests, SENTINEL).await;
    let (rows, _) = rows_to_sentinel(&telemetry.store);
    let row = the_row_of(&rows, Rcode::NXRRSET);
    assert_eq!(row.name, None, "{rows:?}");
    assert_eq!(row.client, Some("192.0.2.1".parse().unwrap()));
}
