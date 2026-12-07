//! The answers of a secondary zone: the SERVFAIL of one with no copy and of one whose copy
//! expired, and EDNS EXPIRE (RFC 7314) in the answers of every zone of the operator. A primary
//! gives the EXPIRE field of its SOA, and the copy of a secondary gives what is left of its
//! deadline, read from the cell of that copy.

use std::time::{Duration, SystemTime};

use dns_proto::{Expire, Opcode, Question};
use zone::copy::{Copy, CopyDeadline};
use zone::{Notifiers, Overrides, Zone, ZoneId, Zones};

use super::*;
use crate::tests::expired::Stop;

/// The primary of every secondary of these tests.
const PRIMARY: &str = "192.0.2.53";

/// The EXPIRE field of the SOA of each zone of these tests: a week for a copy, as its primary
/// wrote it, and two weeks for a primary of this server, so the two never read alike.
const COPY_FIELD: u32 = 604_800;
const PRIMARY_FIELD: u32 = 1_209_600;

/// The seconds that the deadline of `copy.test` holds at the start of each test.
const LEFT: u64 = 1_000;

fn id_of(apex: &str) -> ZoneId {
    ZoneId::new(&apex.trim_end_matches('.').replace('.', "-")).unwrap()
}

/// The overrides of a secondary of [`PRIMARY`].
fn of_a_secondary() -> Overrides {
    let primaries = vec![SocketAddr::new(PRIMARY.parse().unwrap(), 53)];
    Overrides::default().with_notifiers(Notifiers::new(primaries, None))
}

/// The text of a zone at `apex` with the EXPIRE field `expire`, its NS and `ns`, and `tail`.
fn text_of(apex: &str, expire: u32, tail: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns.{apex}. admin.{apex}. ( 7 3600 600 {expire} 300 )\n\
         @ IN NS ns.{apex}.\nns IN A 192.0.2.7\n{tail}"
    )
}

/// The copy of the secondary `apex` that a transfer of `tail` gives, as `config` puts it in a
/// set: with the values of the secondary, and answering by `deadline` where it names one.
fn copy_of(apex: &str, tail: &str, deadline: Option<&CopyDeadline>) -> Zone {
    let name = Name::from_text(apex).unwrap();
    let sent = Zone::read(id_of(apex), name.clone(), &text_of(apex, COPY_FIELD, tail)).unwrap();
    let mut records: Vec<_> = sent.transfer_order().cloned().collect();
    // The closing SOA is the opening one again.
    records.pop();
    let served = Zone::unloaded(id_of(apex), name.clone()).with_overrides(of_a_secondary());
    let copy = Copy::whole(id_of(apex), name, records)
        .unwrap()
        .with_values_of(&served);
    match deadline {
        Some(deadline) => copy.with_deadline(deadline).into_zone(),
        None => copy.into_zone(),
    }
}

/// The zones of these tests, and the deadline cell of `copy.test`:
///
/// - `copy.test`, the copy of a secondary, `LEFT` seconds from its deadline, with an alias into
///   `home.test` and a delegation of `lab.copy.test`.
/// - `bare.test`, a copy that carries no cell.
/// - `corp.test`, a secondary with no copy, and `gone.test`, whose copy expired.
/// - `home.test`, a primary of this server, with an alias into `copy.test`.
/// - `shut.test`, a primary that only `10.0.0.0/8` may ask.
fn standard(now: SystemTime) -> (Arc<Zones>, CopyDeadline) {
    standard_as(now, Stop::Published)
}

/// [`standard`], with the copy of `gone.test` expired as `how` says: its stop published, or its
/// cell 60 seconds in the past with no stop.
fn standard_as(now: SystemTime, how: Stop) -> (Arc<Zones>, CopyDeadline) {
    let cell = CopyDeadline::new(now + Duration::from_secs(LEFT));
    let gone = CopyDeadline::new(now - Duration::from_secs(60));
    let zones = vec![
        copy_of(
            "copy.test",
            "www IN A 192.0.2.80\nalias IN CNAME www.home.test.\n\
             lab IN NS ns.lab.copy.test.\nns.lab IN A 192.0.2.54\n",
            Some(&cell),
        ),
        copy_of("bare.test", "www IN A 192.0.2.81\n", None),
        Zone::unloaded(id_of("corp.test"), Name::from_text("corp.test").unwrap())
            .with_overrides(of_a_secondary()),
        copy_of("gone.test", "www IN A 192.0.2.82\n", Some(&gone)),
        Zone::read(
            id_of("home.test"),
            Name::from_text("home.test").unwrap(),
            &text_of(
                "home.test",
                PRIMARY_FIELD,
                "www IN A 192.0.2.90\ninto IN CNAME www.copy.test.\n",
            ),
        )
        .unwrap(),
        Zone::read(
            id_of("shut.test"),
            Name::from_text("shut.test").unwrap(),
            &text_of("shut.test", PRIMARY_FIELD, "www IN A 192.0.2.91\n"),
        )
        .unwrap()
        .with_overrides(Overrides::new(
            None,
            None,
            Some(vec![dns_proto::IpNet::parse("10.0.0.0/8").unwrap()]),
        )),
    ];
    let set = Zones::new(zones, zone::Served::Upstream).unwrap();
    if how == Stop::Expired {
        return (Arc::new(set), cell);
    }
    let expired = [(id_of("gone.test"), Arc::from("expired"))];
    (Arc::new(set.with_stopped(&expired)), cell)
}

/// A service of `zones` that every address may ask.
fn service_of(zones: Arc<Zones>) -> DnsService {
    DnsService::new().with_zones(zones).open_to_every_address()
}

/// A query for `name` of `qtype`, with RD clear, and an OPT record that carries `expire` where
/// it is `Some`. `None` in the inner place sends an OPT record with no EXPIRE.
fn asking(name: &str, qtype: RecordType, expire: Option<Option<Expire>>) -> Vec<u8> {
    let mut message = Message::query(
        0x5150,
        Opcode::QUERY,
        Question {
            name: Name::from_text(name).unwrap(),
            qtype,
            qclass: Class::IN,
        },
    );
    message.flags = message.flags.with_recursion_desired(false);
    message.edns = expire.map(|expire| Edns::new(1232).with_expire(expire));
    let mut out = Vec::new();
    message.write(&mut out).unwrap();
    out
}

/// The answer of `service` to `query` over `transport`.
async fn answered(service: &DnsService, query: &[u8], transport: Transport) -> Message<'static> {
    let mut out = Vec::new();
    let outcome = service.handle(query, context(transport), &mut out).await;
    assert_eq!(outcome, Response::Answered, "it answered nothing");
    Message::parse(&out).unwrap().into_owned()
}

/// The EDNS EXPIRE of `message`, where its OPT record carries one.
fn expire_in(message: &Message<'_>) -> Option<Expire> {
    message.edns.as_ref().and_then(Edns::expire)
}

/// Whether `seconds` is what the deadline of `copy.test` holds left of `LEFT`, a few seconds
/// for a slow run taken off.
fn left_of_the_cell(seconds: u32) -> bool {
    (u64::from(seconds) <= LEFT) && (u64::from(seconds) + 30 >= LEFT)
}

/// A secondary with no copy and one whose copy expired answer SERVFAIL for every name, the apex
/// included, with AA clear and no EXPIRE where the query asked: the expired one with its stop
/// published, and with its cell passed before the stop is published. The control: the copy of a
/// secondary that serves answers its names. Breaks: an answer of a stopped zone as served gives
/// the expired copy its address; the read of `zone.stopped()` alone gives the copy past its cell
/// its address.
#[tokio::test]
async fn an_unloaded_and_an_expired_secondary_answer_servfail() {
    for how in Stop::BOTH {
        unloaded_and_expired_answer_servfail(how).await;
    }
}

async fn unloaded_and_expired_answer_servfail(how: Stop) {
    let (zones, _) = standard_as(SystemTime::now(), how);
    let service = service_of(zones);
    for zone in ["corp.test", "gone.test"] {
        for (name, qtype) in [
            (format!("{zone}."), RecordType::SOA),
            (format!("www.{zone}."), RecordType::A),
            (format!("none.{zone}."), RecordType::A),
        ] {
            for transport in [Transport::Udp, Transport::Tcp] {
                let query = asking(&name, qtype, Some(Some(Expire::Asked)));
                let message = answered(&service, &query, transport).await;
                assert_eq!(
                    message.rcode(),
                    Rcode::SERVFAIL,
                    "{name} {transport:?} {how:?}"
                );
                assert!(!message.flags.authoritative(), "{name} {how:?}");
                assert!(message.answers.is_empty(), "{name}");
                assert_eq!(expire_in(&message), None, "{name}");
            }
        }
    }
    let served = answered(
        &service,
        &asking("www.copy.test.", RecordType::A, None),
        Transport::Udp,
    )
    .await;
    assert_eq!(served.rcode(), Rcode::NOERROR);
    assert_eq!(served.answers.len(), 1);
}

/// The copy of a secondary gives, in each answer with AA set where the query asked, the seconds
/// left until the deadline of its copy: its data, NODATA and NXDOMAIN, over UDP and TCP. A check
/// that moves the cell moves the answers of the same set. The control: the same queries with no
/// ask, and with an OPT record but no EXPIRE, carry none. Break: the EXPIRE field of the SOA of a
/// copy in place of its deadline.
#[tokio::test]
async fn a_copy_gives_what_is_left_of_its_deadline_where_asked() {
    let now = SystemTime::now();
    let (zones, cell) = standard(now);
    let service = service_of(zones);
    let cases = [
        ("www.copy.test.", RecordType::A, Rcode::NOERROR),
        ("copy.test.", RecordType::SOA, Rcode::NOERROR),
        ("www.copy.test.", RecordType::MX, Rcode::NOERROR),
        ("none.copy.test.", RecordType::A, Rcode::NXDOMAIN),
    ];
    for (name, qtype, rcode) in cases {
        for transport in [Transport::Udp, Transport::Tcp] {
            let query = asking(name, qtype, Some(Some(Expire::Asked)));
            let message = answered(&service, &query, transport).await;
            assert_eq!(message.rcode(), rcode, "{name} {qtype:?}");
            assert!(message.flags.authoritative(), "{name}");
            let Some(Expire::Seconds(seconds)) = expire_in(&message) else {
                panic!("no EXPIRE in the answer of {name} {qtype:?} {transport:?}");
            };
            assert!(left_of_the_cell(seconds), "{name}: {seconds}");
            for unasked in [None, Some(None)] {
                let query = asking(name, qtype, unasked);
                let message = answered(&service, &query, transport).await;
                assert_eq!(expire_in(&message), None, "{name} {unasked:?}");
            }
        }
    }
    cell.set(now + Duration::from_secs(10 * LEFT));
    let query = asking("www.copy.test.", RecordType::A, Some(Some(Expire::Asked)));
    let message = answered(&service, &query, Transport::Udp).await;
    let Some(Expire::Seconds(seconds)) = expire_in(&message) else {
        panic!("no EXPIRE after the check");
    };
    assert!(
        seconds > 9 * 1_000 && u64::from(seconds) <= 10 * LEFT,
        "{seconds}"
    );
}

/// A primary of this server gives the EXPIRE field of its SOA where asked. A copy that carries no
/// cell gives none, never the field of the SOA of its primary. Break: a copy with no cell read as
/// a primary gives it the field.
#[tokio::test]
async fn a_primary_gives_the_field_of_its_soa_and_a_copy_with_no_cell_none() {
    let (zones, _) = standard(SystemTime::now());
    let service = service_of(zones);
    for (name, qtype) in [
        ("www.home.test.", RecordType::A),
        ("home.test.", RecordType::SOA),
        ("none.home.test.", RecordType::A),
    ] {
        let query = asking(name, qtype, Some(Some(Expire::Asked)));
        let message = answered(&service, &query, Transport::Udp).await;
        assert!(message.flags.authoritative(), "{name}");
        assert_eq!(
            expire_in(&message),
            Some(Expire::Seconds(PRIMARY_FIELD)),
            "{name}"
        );
    }
    let query = asking("www.bare.test.", RecordType::A, Some(Some(Expire::Asked)));
    let message = answered(&service, &query, Transport::Udp).await;
    assert_eq!(message.rcode(), Rcode::NOERROR);
    assert!(message.flags.authoritative());
    assert_eq!(expire_in(&message), None);
}

/// No EXPIRE goes where AA is clear or where no zone of the operator answers: a referral to the
/// servers of a delegation, the REFUSED of a zone that the client may not ask, a name outside
/// every zone, and a zone of this build. Nor where the query sent an option of four octets, which
/// is the answer of a server and no ask. The control: the same client gets the option from the
/// zone above the delegation. Breaks: the option on every answer gives the referral one; an
/// option of any length read as an ask gives the four octets one.
#[tokio::test]
async fn no_expire_goes_on_a_referral_or_on_an_answer_with_aa_clear() {
    let (zones, _) = standard(SystemTime::now());
    let service = service_of(zones);
    let asked = Some(Some(Expire::Asked));
    let referral = answered(
        &service,
        &asking("www.lab.copy.test.", RecordType::A, asked),
        Transport::Udp,
    )
    .await;
    assert!(!referral.flags.authoritative(), "a referral");
    assert!(!referral.authorities.is_empty(), "it names the servers");
    assert_eq!(expire_in(&referral), None);
    for name in ["www.shut.test.", "www.example.com.", "localhost."] {
        let message = answered(
            &service,
            &asking(name, RecordType::A, asked),
            Transport::Udp,
        )
        .await;
        assert_eq!(expire_in(&message), None, "{name}: {:?}", message.rcode());
    }
    let four = asking(
        "www.copy.test.",
        RecordType::A,
        Some(Some(Expire::Seconds(5))),
    );
    let message = answered(&service, &four, Transport::Udp).await;
    assert!(message.flags.authoritative());
    assert_eq!(expire_in(&message), None);
    let above = answered(
        &service,
        &asking("ns.copy.test.", RecordType::A, asked),
        Transport::Udp,
    )
    .await;
    assert!(matches!(expire_in(&above), Some(Expire::Seconds(_))));
}

/// An alias that crosses from one zone into another gives the value of the zone that answers the
/// name of the question: an alias of the copy into the primary gives the deadline of the copy, and
/// an alias of the primary into the copy gives the field of the primary. Break: the value read at
/// the zone at the end of the chain swaps the two.
#[tokio::test]
async fn a_chain_gives_the_value_of_the_zone_of_the_question() {
    let (zones, _) = standard(SystemTime::now());
    let service = service_of(zones);
    let asked = Some(Some(Expire::Asked));
    let from_copy = answered(
        &service,
        &asking("alias.copy.test.", RecordType::A, asked),
        Transport::Udp,
    )
    .await;
    assert_eq!(from_copy.answers.len(), 2, "the alias and its target");
    let Some(Expire::Seconds(seconds)) = expire_in(&from_copy) else {
        panic!("no EXPIRE on the chain from the copy");
    };
    assert!(left_of_the_cell(seconds), "{seconds}");
    let from_primary = answered(
        &service,
        &asking("into.home.test.", RecordType::A, asked),
        Transport::Udp,
    )
    .await;
    assert_eq!(from_primary.answers.len(), 2, "the alias and its target");
    assert_eq!(
        expire_in(&from_primary),
        Some(Expire::Seconds(PRIMARY_FIELD))
    );
}
