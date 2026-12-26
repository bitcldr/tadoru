//! The secondary zones that the health report names `zonemd_off`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use dns_proto::RecordType;
use zone::copy::{Copy, CopyOver, CopyStamp, StoredOver};

/// The zone of a copy of `apex`, signed by its primary or not, which loaded under `off` where
/// `unverified` holds.
fn copied(apex: &str, signed: bool, unverified: bool) -> zone::Zone {
    let id = zone::ZoneId::new(&apex.replace('.', "-")).unwrap();
    let name = dns_proto::Name::from_text(apex).unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let source = zone::Zone::read(id.clone(), name.clone(), text).unwrap();
    let chain = zone::fixtures::CopyChain::Nsec;
    let mut records = zone::fixtures::signed_copy(&source, &[chain], 1);
    let signer = [RecordType::DNSKEY, RecordType::RRSIG, RecordType::NSEC];
    records.retain(|record| signed || !signer.contains(&record.record_type()));
    let copy = Copy::whole_signed(id, name, records).unwrap();
    let from = "192.0.2.53:53".parse().unwrap();
    let over = StoredOver::Known(CopyOver::Tcp);
    let stamp = CopyStamp::new(from, over, UNIX_EPOCH, UNIX_EPOCH);
    stamp.set_unverified(unverified);
    copy.with_stamp(&stamp).into_zone()
}

/// A secondary zone that serves a signed copy of `off` is named, and no other: not one that was
/// checked, not one with no signature, not one that is stopped or off, and not a zone that is no
/// secondary. Break: the state read from anything but the copy that serves.
#[test]
fn a_signed_copy_that_nothing_checked_is_named() {
    let zones = vec![
        copied("a.test", true, true),
        copied("b.test", true, false),
        copied("c.test", false, true),
        copied("d.test", true, true).with_stopped(Arc::from(config::STOP_EXPIRED)),
        copied("e.test", true, true).with_enabled(false),
        copied("f.test", true, true),
    ];
    let ids: HashSet<zone::ZoneId> = zones.iter().take(5).map(|zone| zone.id().clone()).collect();
    let zones = zone::Zones::new(zones, zone::Served::Upstream).unwrap();
    let listed = super::super::with_unchecked(&zones, &ids, Vec::new());
    let listed = serde_json::to_value(listed).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
    assert_eq!(listed[0]["zone"], "a-test");
    assert_eq!(listed[0]["state"], "zonemd_off");
}
