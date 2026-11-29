//! The tests of [`Zone::unloaded`] and [`Zone::held_soa`].

use std::sync::Arc;

use dns_proto::Name;

use crate::{Served, Zone, ZoneId, Zones};

fn id() -> ZoneId {
    ZoneId::new("corp-example").unwrap()
}

fn apex() -> Name<'static> {
    Name::from_text("corp.example").unwrap()
}

fn primary() -> Zone {
    Zone::read(
        id(),
        apex(),
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap()
}

/// A zone with no copy is stopped with the reason `unloaded`, holds no record, and gives no SOA to
/// a reader outside the answer path. A zone read from a file gives its SOA.
#[test]
fn a_zone_with_no_copy_holds_no_soa_that_a_reader_takes() {
    let unloaded = Zone::unloaded(id(), apex());
    assert_eq!(unloaded.stopped(), Some("unloaded"));
    assert_eq!(unloaded.held_soa(), None);
    assert_eq!(unloaded.records(), 0);
    assert_eq!(unloaded.holds().count(), 0);
    assert_eq!(unloaded.apex(), &apex());
    assert_eq!(unloaded.id(), &id());
    let primary = primary();
    assert_eq!(primary.held_soa().map(|soa| soa.serial.value()), Some(7));
}

/// The reason alone does not make a zone unloaded: a zone stopped with the word `unloaded` keeps
/// its own SOA. A stop of an unloaded zone, as the witness gives it, keeps it unloaded, and so do
/// the setters of a revision.
#[test]
fn only_a_zone_with_no_copy_is_unloaded() {
    let stopped = primary().with_stopped(Arc::from(Zone::UNLOADED));
    assert_eq!(stopped.stopped(), Some("unloaded"));
    assert_eq!(stopped.held_soa().map(|soa| soa.serial.value()), Some(7));
    assert_ne!(stopped, Zone::unloaded(id(), apex()));

    let witnessed = Zone::unloaded(id(), apex()).with_stopped(Arc::from("witness-behind"));
    assert_eq!(witnessed.stopped(), Some("witness-behind"));
    assert_eq!(witnessed.held_soa(), None);
    let turned = Zone::unloaded(id(), apex())
        .with_enabled(false)
        .with_overrides(crate::Overrides::default());
    assert_eq!(turned.held_soa(), None);
}

/// A set takes a zone with no copy, and a stop of the set keeps it unloaded.
#[test]
fn a_set_holds_a_zone_with_no_copy() {
    let set = Zones::new(vec![Zone::unloaded(id(), apex())], Served::Upstream).unwrap();
    let held = set.iter().find(|zone| zone.id() == &id()).unwrap();
    assert_eq!(held.held_soa(), None);
    let stopped = set.with_stopped(&[(id(), Arc::from("journal-behind"))]);
    let held = stopped.iter().find(|zone| zone.id() == &id()).unwrap();
    assert_eq!(held.stopped(), Some("journal-behind"));
    assert_eq!(held.held_soa(), None);
}
