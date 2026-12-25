//! The NOTIFY of a signed zone, whose two serials lie far apart.

use dns_proto::{Algorithm, Class, Dnskey, DnskeyFlags, RData, Record, Serial, Ttl};

use super::*;

/// The served serial, far from the serial 5 of the source.
const SERVED: u32 = 1_000_000;

/// The serial of a round and the SOA that it carries are the served ones.
#[test]
fn a_signed_zone_notifies_its_served_serial() {
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 5300));
    let zone = notifying(read("signed", 5, ""), &[target], Some("127.0.0.0/8"));
    let mut soa = zone.soa().clone();
    soa.serial = Serial::new(SERVED);
    let record = Record::new(
        zone.apex().clone(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(soa),
    );
    let key = Dnskey::new(
        DnskeyFlags::new(257),
        Dnskey::PROTOCOL,
        Algorithm::ECDSAP256SHA256,
        vec![1; 64],
    );
    let key = Record::new(
        zone.apex().clone(),
        Class::IN,
        Ttl::new(3_600).unwrap(),
        RData::Dnskey(key),
    );
    let mut overlay = vec![key];
    overlay.extend(zone::fixtures::signed_chain(&zone, 1, 2));
    let zone = zone.with_signed(record.clone(), overlay).unwrap();
    assert_eq!(zone.soa().serial, Serial::new(5));
    let snapshot = snapshot(1, settings::Server::default(), vec![zone]);

    let sent = senders(&snapshot);
    assert_eq!(
        sent.iter().map(|one| one.serial).collect::<Vec<_>>(),
        [Serial::new(SERVED)]
    );
    let aim = Aim {
        zone: sent[0].zone.clone(),
        apex: sent[0].apex.clone(),
        target: sent[0].targets[0],
    };
    assert_eq!(soa_for(&snapshot, &aim), Some(record));
}
