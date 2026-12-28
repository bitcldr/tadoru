use std::sync::Arc;

use dns_proto::Name;

use super::*;
use crate::{Budget, ZoneId};

fn read(body: &str) -> Zone {
    let text = format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{body}");
    let id = ZoneId::new("home-arpa").unwrap();
    Zone::read(id, Name::from_text("home.arpa").unwrap(), &text).unwrap()
}

/// The counts of a zone with a cut, glue, an ANAME set and a record turned off, by hand. Each other
/// way to build a zone is held by the check in [`Budget::add`], which every set of a test runs.
/// Breaks: leave out the count at the compile; keep the counts of a zone that stopped.
#[test]
fn a_zone_keeps_the_counts_of_its_records() {
    let body = "ns IN A 192.0.2.1\nsub IN NS ns.sub\nns.sub IN A 192.0.2.2\n\
                www IN ANAME one.example.\nwww IN ANAME two.example.\n;off x IN A 192.0.2.3\n";
    let zone = read(body);
    assert_eq!((zone.records(), zone.counts.targets), (5, 2));
    assert_eq!(zone.served_count(), 5);
    assert_eq!(zone.holding().parts, 0);
    assert!(zone.is_counted());
    let with_a_list = self::read("ns IN A 192.0.2.1\nx IN APL 1:10.0.0.0/8 1:192.0.2.0/24\n");
    let parts = with_a_list.holds().map(|record| record.rdata.parts_bound());
    assert_eq!(with_a_list.holding().parts, parts.sum::<usize>());
    assert!(with_a_list.holding().parts > 0 && with_a_list.is_counted());
    let stopped = zone.stopped_from(Arc::from("a test"));
    assert_eq!((stopped.records(), stopped.served_count()), (0, 0));
    for zone in [zone, stopped] {
        Budget::default().add(&zone).unwrap();
        assert!(zone.is_counted());
    }
}

/// The records that a test states count toward the bound of a set beside those that the zone holds,
/// and the zone still holds its own alone.
/// Breaks: the stated records stay out of the count; the check of the count passes over a count
/// that is wrong by more than what the test stated.
#[test]
fn stated_records_count_toward_the_bound_of_a_set() {
    let zone = read("ns IN A 192.0.2.1\n");
    let held = zone.records();
    let full = crate::testing::with_stated_records(zone.clone(), crate::MAX_SET_RECORDS - held);
    assert_eq!(full.records(), crate::MAX_SET_RECORDS);
    assert_eq!(full.holds().count(), held);
    assert!(full.is_counted());
    let mut budget = Budget::default();
    budget.add(&full).unwrap();
    assert!(budget.add(&zone).is_err());
    let mut wrong = full;
    wrong.counts.records += 1;
    assert!(!wrong.is_counted());
}
