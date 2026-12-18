#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use dns_proto::{IpNet, Name};

use super::*;
use crate::{Zone, ZoneId};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// A rule of the networks `from` and the keys `keys`.
fn rule(from: &[&str], keys: &[&str]) -> TransferRule {
    TransferRule::with_keys(
        from.iter()
            .map(|text| IpNet::parse(text).unwrap())
            .collect(),
        keys.iter().map(|text| name(text)).collect(),
    )
    .unwrap()
}

fn forward(rules: Vec<TransferRule>) -> UpdateForward {
    UpdateForward::new(rules).unwrap()
}

/// A requester at `address` whose key `key` passed every check.
fn held(address: &str, key: &str) -> Requester {
    Requester::new(ip(address)).with_key(name(key))
}

/// Eight rules read, and a ninth is refused, so a file cannot grow the uses of a key past the
/// bound of the command line. Break: the cap of `new` taken out.
#[test]
fn the_rules_stop_at_eight() {
    let one = || rule(&["192.0.2.0/24"], &[]);
    assert!(UpdateForward::new(vec![one(); UpdateForward::MAX_RULES]).is_some());
    assert!(UpdateForward::new(vec![one(); UpdateForward::MAX_RULES + 1]).is_none());
    assert!(UpdateForward::new(Vec::new()).unwrap().rules().is_empty());
}

/// The denials of a key that this server does not hold come first. A rule of `key` alone that
/// names the very name the update claims forwards nothing, because nothing checked the claim. A
/// rule of `from` and a key forwards no update from inside `from` that claims another name. A
/// sender outside `from` forwards nothing. Breaks: `forwards_foreign` without the need of `from`
/// (the first assert), and the judge that ignores `key` where `from` is set (the second).
#[test]
fn a_foreign_key_forwards_only_by_from() {
    let claimed = name("client.example");
    let key_alone = forward(vec![rule(&[], &["client.example"])]);
    assert!(
        !key_alone.forwards_foreign(ip("192.0.2.7"), &claimed),
        "a rule of key alone"
    );
    let from_and_key = forward(vec![rule(&["192.0.2.0/24"], &["other.example"])]);
    assert!(
        !from_and_key.forwards_foreign(ip("192.0.2.7"), &claimed),
        "a rule of from and another key"
    );
    let from_alone = forward(vec![rule(&["192.0.2.0/24"], &[])]);
    assert!(
        !from_alone.forwards_foreign(ip("198.51.100.7"), &claimed),
        "an address outside from"
    );
    assert!(!UpdateForward::default().forwards_foreign(ip("192.0.2.7"), &claimed));
    // The grants.
    assert!(from_alone.forwards_foreign(ip("192.0.2.7"), &claimed));
    let named = forward(vec![rule(&["192.0.2.0/24"], &["client.example"])]);
    assert!(named.forwards_foreign(ip("192.0.2.7"), &claimed));
    assert!(
        named.forwards_foreign(ip("192.0.2.7"), &name("CLIENT.Example")),
        "a name in any case"
    );
    // A control: an IPv4 client that a dual-stack socket gives in its mapped form.
    assert!(from_alone.forwards_foreign(ip("::ffff:192.0.2.7"), &claimed));
}

/// The denials of a key that this server holds come first: an unsigned update, a rule of `from`
/// alone, which names no key, a rule of another key, and an address outside the `from` of the
/// rule. Then a rule of the key alone from any address, and of `from` and the key from inside it.
/// Break: a rule of `from` alone forwards a held key (the second assert).
#[test]
fn a_held_key_forwards_only_where_a_rule_names_it() {
    let unsigned = Requester::new(ip("192.0.2.7"));
    let key_alone = forward(vec![rule(&[], &["admin.example"])]);
    assert!(!key_alone.forwards_held(&unsigned), "unsigned");
    let from_alone = forward(vec![rule(&["192.0.2.0/24"], &[])]);
    assert!(
        !from_alone.forwards_held(&held("192.0.2.7", "admin.example")),
        "a rule of from alone"
    );
    assert!(!key_alone.forwards_held(&held("192.0.2.7", "other.example")));
    let both = forward(vec![rule(&["192.0.2.0/24"], &["admin.example"])]);
    assert!(!both.forwards_held(&held("198.51.100.7", "admin.example")));
    // The grants.
    assert!(key_alone.forwards_held(&held("198.51.100.7", "admin.example")));
    assert!(key_alone.forwards_held(&held("198.51.100.7", "ADMIN.example")));
    assert!(both.forwards_held(&held("192.0.2.7", "admin.example")));
    // One rule that allows is enough.
    let two = forward(vec![
        rule(&["192.0.2.0/24"], &[]),
        rule(&[], &["admin.example"]),
    ]);
    assert!(two.forwards_held(&held("198.51.100.7", "admin.example")));
}

/// The rules ride on the overrides of a zone, `None` unless set, and the footprint of the zone
/// counts them. Break: `footprint.rs` leaves the rules out.
#[test]
fn the_rules_ride_on_the_zone_and_count_in_its_footprint() {
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        name("home.arpa"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    assert_eq!(zone.overrides().update_forward(), None);
    // The same zone with no rule, built the same way, so the two differ in the rules alone.
    let without = zone.clone().with_overrides(crate::Overrides::default());
    let rules = forward(vec![
        rule(
            &["192.0.2.0/24", "198.51.100.0/24"],
            &["a.example", "b.example"],
        ),
        rule(&[], &["c.example"]),
    ]);
    let with = zone
        .clone()
        .with_overrides(crate::Overrides::default().with_update_forward(Some(rules.clone())));
    assert_eq!(with.overrides().update_forward(), Some(&rules));
    assert!(rules.heap_bound() > 0);
    assert!(
        with.footprint() >= without.footprint() + rules.heap_bound(),
        "{} against {} and {}",
        with.footprint(),
        without.footprint(),
        rules.heap_bound()
    );
}
