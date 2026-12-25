//! The names that a set withholds: each lookup below one, and each set that derives from it.

use std::sync::Arc;

use dns_proto::{Name, RecordType};

use crate::{Found, Origin, Served, Zone, ZoneId, Zones};

const WHY: &str = "served-signed-before";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

fn zone(id_text: &str, apex: &str) -> Zone {
    Zone::read(
        id(id_text),
        name(apex),
        "$TTL 300\n@ IN SOA ns admin 7 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n\
         *.child IN A 192.0.2.9\n",
    )
    .unwrap()
}

fn withheld(names: &[&str]) -> Vec<(Name<'static>, Arc<str>)> {
    names
        .iter()
        .map(|text| (name(text), Arc::from(WHY)))
        .collect()
}

/// The wider zone `example.test` and an unrelated one, with `child.example.test` withheld.
fn set() -> Zones {
    Zones::new(
        vec![zone("wide", "example.test"), zone("other", "other.test")],
        Served::Upstream,
    )
    .unwrap()
    .with_withheld(&withheld(&["Child.example.test"]))
}

/// The reason that stops the zone which answers for `text`.
fn stop<'z>(zones: &'z Zones, text: &str) -> Option<&'z str> {
    zones.covering_query(&name(text)).unwrap().stopped()
}

/// The set still withholds the child and nothing else.
fn holds(zones: &Zones) {
    for text in [
        "child.example.test",
        "CHILD.example.test",
        "a.b.child.example.test",
    ] {
        assert_eq!(stop(zones, text), Some(WHY), "{text}");
        let covering = zones.covering_in(&name(text), Origin::Operator).unwrap();
        assert_eq!(covering.stopped(), Some(WHY), "{text}");
    }
    for text in ["example.test", "xchild.example.test", "other.test"] {
        assert_eq!(stop(zones, text), None, "{text}");
    }
    assert_eq!(zones.withheld().count(), 1);
}

/// A wider zone, its wildcard too, answers no name at or below a withheld one. No list of the set
/// shows a zone there.
/// Break: `at_suffix` with no look at the withheld names.
#[test]
fn a_wider_zone_answers_nothing_at_or_below_a_withheld_name() {
    let zones = set();
    holds(&zones);
    assert_eq!(zones.len(), zones.iter().count());
    assert!(zones.iter().all(|zone| zone.explicit_stop().is_none()));
    let child = name("a.child.example.test");
    assert_eq!(zones.exit(&child), None);
    let without = zones.with_withheld(&[]);
    let found = without
        .covering_query(&child)
        .unwrap()
        .look_up(&child, RecordType::A);
    assert!(matches!(found, Found::Made(_)), "{found:?}");
    assert_eq!(without.withheld().count(), 0);
}

/// A zone of an operator that is on wins at its own apex. A zone that is off, and a zone that this
/// build serves itself, do not.
/// Break: a zone that is off, or a built-in one, wins too.
#[test]
fn a_zone_that_is_on_wins_and_no_other_does() {
    let on = Zones::new(vec![zone("wide", "example.test")], Served::Locally).unwrap();
    let names = withheld(&["example.test", "10.in-addr.arpa"]);
    let set = on.with_withheld(&names);
    assert_eq!(stop(&set, "ns.example.test"), None);
    assert_eq!(stop(&on, "1.10.in-addr.arpa"), None);
    assert_eq!(stop(&set, "1.10.in-addr.arpa"), Some(WHY));

    let off = zone("wide", "example.test").with_enabled(false);
    let set = Zones::new(vec![off], Served::Upstream)
        .unwrap()
        .with_withheld(&names);
    assert_eq!(stop(&set, "ns.example.test"), Some(WHY));
}

/// The set says that it withholds a name also where a zone that is on stands there. The zone of a
/// name asks every client, so no client goes past it to what else answers there.
#[test]
fn a_set_says_which_names_it_withholds() {
    let on = Zones::new(vec![zone("wide", "example.test")], Served::Upstream).unwrap();
    let set = on.with_withheld(&withheld(&["Example.test", "gone.test"]));
    for (text, is_withheld) in [
        ("example.test", true),
        ("GONE.test", true),
        ("a.gone.test", false),
        ("test", false),
    ] {
        assert_eq!(set.withholds(&name(text)), is_withheld, "{text}");
        assert!(!on.withholds(&name(text)), "{text}");
    }
    let alone: Vec<_> = set.withheld_alone().collect();
    assert_eq!(alone, [(&name("gone.test"), WHY)]);
    let gone = set.at_apex(&name("gone.test")).unwrap();
    let asks = gone.overrides().query_from().unwrap();
    for client in ["198.51.100.7", "2001:db8::7"] {
        let client = client.parse().unwrap();
        assert!(asks.iter().any(|range| range.contains(client)), "{client}");
    }
}

/// Each set that derives from one withholds the same names.
/// Break: `derived` with no `withhold`, or `UncheckedZones::with_shared_zones` with none.
#[test]
fn each_derived_set_withholds_the_same_names() {
    let zones = set();
    let other = || zone("other", "other.test");
    holds(&zones.with_zone(other()).unwrap());
    holds(&zones.with_zones(vec![other()]).unwrap());
    holds(&zones.with_shared_zones(vec![Arc::new(other())]).unwrap());
    holds(
        &zones
            .with_zones_from(&zones.clone(), &[id("other")])
            .unwrap(),
    );
    holds(&zones.with_frozen(&[]));
    holds(&zones.with_reserve(&crate::RecordReserve::new()));
    let stopped = zones.with_stopped(&[(id("other"), Arc::from("replay"))]);
    assert_eq!(stop(&stopped, "a.child.example.test"), Some(WHY));
    // The zone of another set brings its own names nowhere.
    let bare = zones.with_withheld(&[]);
    let taken = bare.with_zones_from(&zones, &[id("other")]).unwrap();
    assert_eq!(taken.withheld().count(), 0);
}

/// A zone that comes to a withheld apex answers there, and the name is withheld again where it
/// goes off.
#[test]
fn a_zone_that_turns_off_gives_its_apex_back() {
    let zones = Zones::new(
        vec![
            zone("wide", "example.test"),
            zone("child", "child.example.test"),
        ],
        Served::Upstream,
    )
    .unwrap()
    .with_withheld(&withheld(&["child.example.test"]));
    assert_eq!(stop(&zones, "ns.child.example.test"), None);
    let off = zone("child", "child.example.test").with_enabled(false);
    let after = zones.with_zone(off).unwrap();
    assert_eq!(stop(&after, "ns.child.example.test"), Some(WHY));
}

/// The id of a withheld name is no id of an operator's zone, so no lookup by id finds one.
#[test]
fn no_zone_of_an_operator_has_the_id_of_a_withheld_name() {
    assert!(ZoneId::new(super::ID).is_err());
    let zones = set();
    let at = name("child.example.test");
    let withheld = zones.at_apex(&at).unwrap();
    assert_eq!(withheld.id().as_str(), super::ID);
    assert!(withheld.held_soa().is_none());
    assert!(zones.differences(withheld).is_none());
    assert!(zones.with_zone(Arc::clone(withheld)).is_err());
}
