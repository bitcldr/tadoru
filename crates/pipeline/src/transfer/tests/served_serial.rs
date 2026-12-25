//! A transfer of a signed zone reads the served serial. The source serial lies far from it, so a
//! read of the wrong one gives another form of answer.

use dns_proto::{Algorithm, Dnskey, DnskeyFlags, Rrsig, Serial};

use super::*;
use crate::transfer::Ended;
use zone::{Fresh, Publish, Published};

/// The serial of the source of each version.
const SOURCE: u32 = 7;
/// The served serial of the first version. The second serves the next one.
const SERVED: u32 = 1_000_000;

/// The zone at the source serial `source`, padded so its list holds a difference, with `www` at
/// `192.0.2.<www>`.
fn unsigned(source: u32, www: u8) -> zone::Zone {
    let mut text = format!(
        "$TTL 300\n@ IN SOA ns.example.test. admin.example.test. ( {source} 3600 600 604800 300 )\n\
         @ IN NS ns.example.test.\nns IN A 192.0.2.53\nwww IN A 192.0.2.{www}\n"
    );
    for host in 0..24u8 {
        text.push_str(&format!("h{host:02} IN A 192.0.2.{}\n", 100 + host));
    }
    zone_of("example.test.", &text, None, None)
}

/// `zone` signed at the served serial `served`, with one signature that the served serial marks.
fn signed(zone: zone::Zone, served: u32) -> zone::Zone {
    let mut soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .expect("a SOA")
        .clone();
    let RData::Soa(fields) = &mut soa.rdata else {
        panic!("no SOA");
    };
    fields.serial = Serial::new(served);
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let key = Record::new(
        zone.apex().clone(),
        Class::IN,
        Ttl::new(3_600).expect("a ttl"),
        RData::Dnskey(key),
    );
    let signature = Rrsig::new(
        RecordType::A,
        Algorithm::ECDSAP256SHA256,
        3,
        300,
        2_000_000_000,
        1_900_000_000,
        1,
        zone.apex().clone(),
        served.to_be_bytes().to_vec(),
    );
    let owner = Name::from_text("ns.example.test.").expect("a name");
    let record = Record::new(
        owner,
        Class::IN,
        Ttl::new(300).expect("a ttl"),
        RData::Rrsig(signature),
    );
    let mut overlay = vec![key, record];
    overlay.extend(zone::fixtures::signed_chain(&zone, 1, 2));
    zone.with_signed(soa, overlay).expect("a signed zone")
}

fn version(served: u32) -> zone::Zone {
    signed(unsigned(SOURCE, 80), served)
}

/// The set that serves the second version, with the difference from the first.
fn published(older: &zone::Zone, newer: &zone::Zone) -> Arc<zone::Zones> {
    let id = older.id().clone();
    let publish = |after: Arc<zone::Zones>, before: &zone::Zones, how| {
        let published = [Published { id: &id, how }];
        after
            .with_published(before, &published)
            .expect("a publish of the zone of the set")
            .zones
    };
    let first = set(vec![older.clone()]);
    let first = publish(first.clone(), &first, Publish::Fresh(Fresh::Start));
    let second = set(vec![newer.clone()]);
    Arc::new(publish(second, &first, Publish::Generation))
}

fn ixfr_of(serial: u32) -> Message<'static> {
    let mut message = query("example.test.", RecordType::IXFR, true);
    let held = zone_of(
        "example.test.",
        &format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n"
        ),
        None,
        None,
    );
    message.authorities = held.transfer_order().next().into_iter().cloned().collect();
    message
}

fn serial_of(record: &Record<'_>) -> u32 {
    match &record.rdata {
        RData::Soa(soa) => soa.serial.value(),
        other => panic!("{other:?} is no SOA"),
    }
}

/// A client at the served serial gets the SOA alone. One a version behind gets the differences,
/// which give the served zone. One at the serial of the source holds no served version, and gets
/// the whole zone. The lines of each answer name the served serial, and the line of an answer of one
/// SOA says whether the client is current or behind.
#[tokio::test]
async fn an_ixfr_of_a_signed_zone_is_judged_by_the_served_serial() {
    let (older, newer) = (version(SERVED), version(SERVED + 1));
    let set_of_two = published(&older, &newer);
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(set_of_two)
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&["192.0.2.1"]]),
        ixfr: crate::Ixfr::Incremental,
        ..service.settings()
    };
    let service = service.built_with(settings);
    let tcp = async |serial: u32| {
        let ctx = context("192.0.2.1", Transport::Tcp);
        ask(&service, &ixfr_of(serial), ctx).await
    };
    let udp = async |serial: u32| {
        let ctx = context("192.0.2.1", Transport::Udp);
        let mut out = Vec::new();
        service.handle(&wire(&ixfr_of(serial)), ctx, &mut out).await;
        Message::parse(&out).expect("an answer").into_owned()
    };
    let soas = |message: &Message<'_>| message.answers.iter().map(serial_of).collect::<Vec<_>>();
    let (kept, guard) = crate::capture::logging(tracing::Level::DEBUG);

    let (message, _) = single(&tcp(SERVED + 1).await);
    assert_eq!(soas(&message), [SERVED + 1], "current over TCP");
    assert_eq!(
        soas(&udp(SERVED + 1).await),
        [SERVED + 1],
        "current over UDP"
    );
    assert_eq!(soas(&udp(SERVED).await), [SERVED + 1], "behind over UDP");

    let behind = transfer(tcp(SERVED).await);
    let mode = Mode::Ixfr {
        serial: Serial::new(SERVED),
        datagram: false,
    };
    let Transferred::Incremental { differences, .. } = read_back(&behind, mode) else {
        panic!("not an incremental answer");
    };
    assert_eq!(differences.len(), 1);
    assert_eq!(differences[0].older_serial(), Serial::new(SERVED));
    assert_eq!(differences[0].newer_serial(), Serial::new(SERVED + 1));
    assert_eq!(differences[0].deleted().len(), 1, "the old signature");
    assert_eq!(differences[0].added().len(), 1, "the new signature");
    behind.end(Ended::Sent);

    let of_the_source = transfer(tcp(SOURCE).await);
    let mode = Mode::Ixfr {
        serial: Serial::new(SOURCE),
        datagram: false,
    };
    let Transferred::Whole { soa, .. } = read_back(&of_the_source, mode) else {
        panic!("not a whole zone");
    };
    assert_eq!(serial_of(&soa), SERVED + 1);
    of_the_source.end(Ended::Sent);

    drop(guard);
    let logs = kept.text();
    let lines = |message: &str| {
        logs.lines()
            .filter(|line| line.contains(message))
            .collect::<Vec<_>>()
    };
    let served = format!(" serial={} ", SERVED + 1);
    let of_one_soa = lines("answered an IXFR with the SOA");
    let kinds = ["ixfr-current", "ixfr-current", "ixfr-over-tcp"];
    assert_eq!(of_one_soa.len(), kinds.len(), "{logs}");
    for (line, kind) in of_one_soa.iter().zip(kinds) {
        assert!(line.contains(&served), "{logs}");
        assert!(line.contains(&format!("kind=\"{kind}\"")), "{logs}");
    }
    let sent = lines("sent a zone transfer");
    assert_eq!(sent.len(), 2, "{logs}");
    for line in sent {
        assert!(line.contains(&served), "{logs}");
    }
}

/// The set after `versions` served one after the other, each but the first by a journal command
/// that named `www`.
fn run_of(versions: &[zone::Zone]) -> Arc<zone::Zones> {
    let id = versions[0].id().clone();
    let www = [Name::from_text("www.example.test.").expect("a name")];
    let mut live: Option<Arc<zone::Zones>> = None;
    for version in versions {
        let after = set(vec![version.clone()]);
        let (before, how) = match &live {
            None => (&after, Publish::Fresh(Fresh::Start)),
            Some(live) => (live, Publish::Journal { owners: &www }),
        };
        let published = [Published { id: &id, how }];
        live = Some(Arc::new(
            (*after)
                .clone()
                .with_published(before, &published)
                .expect("a publish of the zone of the set")
                .zones,
        ));
    }
    live.expect("a version")
}

fn form(record: &Record<'_>) -> Vec<u8> {
    let mut form = Vec::new();
    record.write(&mut form).expect("a record that writes");
    form
}

/// A zone that is not signed, its first signed version, and the signed version of an update of its
/// source. The two serials move on their own, and the served one wraps to 0. A client of the first
/// version applies the two differences and holds the records of the last. A client half the serial
/// space away cannot be judged, and gets the whole zone.
#[tokio::test]
async fn a_run_from_unsigned_through_an_update_crosses_the_wrap_of_the_served_serial() {
    const FIRST: u32 = u32::MAX - 2;
    let versions = [
        unsigned(FIRST, 80),
        signed(unsigned(FIRST, 80), u32::MAX),
        signed(unsigned(FIRST + 1, 81), 0),
    ];
    let service = DnsService::new()
        .with_transfer_limits(roomy())
        .with_zones(run_of(&versions))
        .open_to_every_address();
    let settings = crate::Settings {
        zone_transfer: rules(&[&["192.0.2.1"]]),
        ixfr: crate::Ixfr::Incremental,
        ..service.settings()
    };
    let service = service.built_with(settings);
    let tcp = async |serial: u32| {
        let ctx = context("192.0.2.1", Transport::Tcp);
        ask(&service, &ixfr_of(serial), ctx).await
    };
    let mode = |serial| Mode::Ixfr {
        serial: Serial::new(serial),
        datagram: false,
    };

    let answer = transfer(tcp(FIRST).await);
    let Transferred::Incremental { differences, .. } = read_back(&answer, mode(FIRST)) else {
        panic!("not an incremental answer");
    };
    assert_eq!(
        differences
            .iter()
            .map(|difference| difference.newer_serial().value())
            .collect::<Vec<_>>(),
        [u32::MAX, 0]
    );
    let mut held = versions[0].transferable();
    for difference in &differences {
        for gone in difference.deleted().iter().chain([difference.older()]) {
            let at = held.iter().position(|one| *one == form(gone));
            held.remove(at.expect("a deleted record that the client held"));
        }
        held.extend(difference.added().iter().map(form));
        held.push(form(difference.newer()));
    }
    held.sort();
    assert_eq!(held, versions[2].transferable());
    drop(answer);

    let (message, _) = single(&tcp(0).await);
    assert_eq!(
        message.answers.iter().map(serial_of).collect::<Vec<_>>(),
        [0]
    );

    let half_away = 1 << 31;
    let whole = transfer(tcp(half_away).await);
    let Transferred::Whole { soa, .. } = read_back(&whole, mode(half_away)) else {
        panic!("not a whole zone");
    };
    assert_eq!(serial_of(&soa), 0);
}

/// The longest record that a signed form takes goes into a transfer: at the longest apex, beside
/// the question of the transfer, an OPT record and the room of the longest TSIG record.
#[test]
fn a_dnskey_of_the_size_limit_at_the_longest_apex_goes_into_a_transfer_message() {
    let label = "a".repeat(63);
    let text = format!("{label}.{label}.{label}.{}.", "b".repeat(61));
    let zone = zone::Zone::read(
        zone::ZoneId::new("longest").expect("an id"),
        Name::from_text(&text).expect("a name"),
        "$TTL 3600\n@ IN SOA ns.example.net. admin.example.net. 7 3600 600 604800 300\n\
         @ IN NS ns.example.net.\n",
    )
    .expect("a zone");
    let apex = zone.apex().clone();
    assert_eq!(apex.wire_len(), 255);
    let key = |octets: usize| {
        let key = Dnskey::new(
            DnskeyFlags::new(257),
            Dnskey::PROTOCOL,
            Algorithm::ECDSAP256SHA256,
            vec![7; octets],
        );
        let ttl = Ttl::new(3_600).expect("a ttl");
        Record::new(apex.clone(), Class::IN, ttl, RData::Dnskey(key))
    };
    // A signed form takes a record of a message less 1,024 octets.
    let limit = dns_proto::MAX_MESSAGE_LEN - 1_024;
    let longest = key(limit - key(0).wire_len());
    assert_eq!(longest.wire_len(), limit);
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA);
    let soa = soa.expect("a SOA").clone();
    let chain = zone::fixtures::signed_chain(&zone, 1, 2);
    let with = |record| {
        let overlay = [vec![record], chain.clone()].concat();
        zone.clone().with_signed(soa.clone(), overlay)
    };
    assert!(with(key(limit - key(0).wire_len() + 1)).is_err());
    let signed = with(longest.clone()).expect("a signed zone");
    let dnskey = signed
        .transfer_order()
        .filter(|record| record.record_type() == RecordType::DNSKEY);
    let question = dns_proto::Question {
        name: apex.clone(),
        qtype: RecordType::AXFR,
        qclass: Class::IN,
    };
    let room = tadoru_core::TsigKey::TRAILER_MAX;
    let edns = dns_proto::Edns::new(1_232);
    let messages: Vec<Vec<u8>> =
        dns_proto::transfer::Pack::new(7, question, false, Some(&edns), 1_232, room, dnskey)
            .collect::<Result<_, _>>()
            .expect("a message");
    let [message] = messages.as_slice() else {
        panic!("{} messages", messages.len());
    };
    assert!(message.len() + room <= dns_proto::MAX_MESSAGE_LEN);
    assert_eq!(
        Message::parse(message).expect("a message").answers,
        [longest]
    );
}
