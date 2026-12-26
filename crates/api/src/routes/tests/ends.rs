//! The secondary zones that the health report names for the end of a signature of their copy.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use zone::copy::Copy;

const END: u64 = 1_790_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The zone of a copy of `apex`. Each signature of it lives `lifetime` seconds and ends a day after `end`,
/// but the ones over the NS set, which end at `end`.
fn copied(apex: &str, end: u64, lifetime: u64) -> zone::Zone {
    let id = zone::ZoneId::new(&apex.replace('.', "-")).unwrap();
    let name = dns_proto::Name::from_text(apex).unwrap();
    let text = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let source = zone::Zone::read(id.clone(), name.clone(), text).unwrap();
    let mut records = zone::fixtures::signed_copy(&source, &[zone::fixtures::CopyChain::Nsec], 1);
    zone::fixtures::set_times(&mut records, |record| {
        let dns_proto::RData::Rrsig(rrsig) = &record.rdata else {
            return None;
        };
        let first = rrsig.type_covered() == dns_proto::RecordType::NS;
        let end = if first { end } else { end + DAY };
        Some(((end - lifetime) as u32, end as u32))
    });
    Copy::whole_signed(id, name, records).unwrap().into_zone()
}

/// The entries at `now` of `zones`, of which `secondaries` are secondary zones: the zone and its state.
fn listed(zones: Vec<zone::Zone>, secondaries: usize, now: u64) -> Vec<(String, String)> {
    let ids: HashSet<_> = zones
        .iter()
        .take(secondaries)
        .map(|zone| zone.id().clone())
        .collect();
    let zones = zone::Zones::new(zones, zone::Served::Upstream).unwrap();
    let listed = super::super::with_ends(&zones, &ids, Vec::new(), at(now));
    let listed = serde_json::to_value(listed).unwrap();
    let word = |entry: &serde_json::Value, key: &str| entry[key].as_str().unwrap().to_owned();
    let entries = listed.as_array().unwrap().iter();
    entries
        .map(|entry| (word(entry, "zone"), word(entry, "state")))
        .collect()
}

/// The state of one secondary zone whose first signature ends at [`END`], at `now`.
fn state(lifetime: u64, now: u64) -> Option<String> {
    let mut listed = listed(vec![copied("a.test", END, lifetime)], 1, now);
    assert!(listed.len() <= 1, "{listed:?}");
    listed.pop().map(|(_, state)| state)
}

/// The warning comes 3 days before the first end, or with a tenth of the lifetime left where that is
/// shorter, and the end itself is over. Breaks: the last end in place of the first one, no part of the
/// lifetime, and an end that is still good at its own second.
#[test]
fn the_warning_comes_at_its_time() {
    let soon = Some(String::from("signatures_end_soon"));
    let ended = Some(String::from("signatures_ended"));
    for (lifetime, before) in [
        (60 * DAY, 3 * DAY),
        (30 * DAY, 3 * DAY),
        (10 * DAY, DAY),
        (10 * HOUR, HOUR),
    ] {
        assert_eq!(state(lifetime, END - before - 1), None, "{lifetime}");
        assert_eq!(state(lifetime, END - before), soon, "{lifetime}");
        assert_eq!(state(lifetime, END - 1), soon, "{lifetime}");
        assert_eq!(state(lifetime, END), ended, "{lifetime}");
        assert_eq!(state(lifetime, END + 90 * DAY), ended, "{lifetime}");
    }
}

/// A new copy with later signatures ends the state, because the entry comes from the zone that serves.
#[test]
fn the_warning_goes_with_a_new_copy() {
    let at = |end| listed(vec![copied("a.test", end, 30 * DAY)], 1, END);
    assert_eq!(at(END).len(), 1);
    assert_eq!(at(END + 20 * DAY), []);
}

/// Only a secondary zone that answers from its copy is named: not one that is stopped or off, not a
/// signed zone that is no secondary, and not a copy with no signature. Break: any of the filters gone.
#[test]
fn only_a_secondary_zone_that_answers_is_named() {
    let plain = {
        let id = zone::ZoneId::new("d-test").unwrap();
        let name = dns_proto::Name::from_text("d.test").unwrap();
        let text =
            "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 60\n@ IN NS ns\nns IN A 192.0.2.1\n";
        zone::Zone::read(id, name, text).unwrap()
    };
    let zones = vec![
        copied("a.test", END, DAY),
        copied("b.test", END, DAY).with_stopped(Arc::from(config::STOP_EXPIRED)),
        copied("c.test", END, DAY).with_enabled(false),
        plain,
        copied("e.test", END, DAY),
    ];
    let named = [(String::from("a-test"), String::from("signatures_ended"))];
    assert_eq!(listed(zones, 4, END), named);
}

/// The words name no moment, because the route needs no credential.
#[test]
fn the_reason_names_no_time() {
    let zones = vec![copied("a.test", END, 30 * DAY)];
    let ids = HashSet::from([zones[0].id().clone()]);
    let zones = zone::Zones::new(zones, zone::Served::Upstream).unwrap();
    for now in [END - DAY, END] {
        let listed = super::super::with_ends(&zones, &ids, Vec::new(), at(now));
        assert_eq!(listed.len(), 1);
        assert!(
            !listed[0]
                .reason
                .contains(|octet: char| octet.is_ascii_digit())
        );
        assert_eq!(listed[0].note, None);
    }
}
