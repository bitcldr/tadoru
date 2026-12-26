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
    assert!(zone.is_counted());
    let stopped = zone.stopped_from(Arc::from("a test"));
    assert_eq!((stopped.records(), stopped.served_count()), (0, 0));
    for zone in [zone, stopped] {
        Budget::default().add(&zone).unwrap();
        assert!(zone.is_counted());
    }
}
