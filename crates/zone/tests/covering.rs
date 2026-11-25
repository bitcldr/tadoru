//! The walks of the suffixes of a name agree with a scan of every zone and every stub.
//!
//! The oracle reads each zone, or each stub, with `is_subdomain_of`, which ignores case, and takes
//! the longest apex by `max_by_key`. It shares no code with the walks: a walk folds the name to lower
//! case once and probes an index for each suffix. The names come in a random case, with random
//! labels in front, from a fixed seed, so each run reads the same names.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use dns_proto::{LowercaseName, Name};
use zone::{Origin, Served, StubServers, StubSource, StubZone, Stubs, Zone, ZoneId, Zones};

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(|| panic!("{text} is a name"))
}

fn zone_at(apex: &str, enabled: bool) -> Zone {
    let text = "$TTL 300\n\
         @ IN SOA ns.example.com. admin.example.com. ( 1 3600 600 604800 300 )\n\
         @ IN NS  ns.example.com.\n";
    Zone::read(
        ZoneId::new(&apex.replace('.', "-")).unwrap(),
        name(apex),
        text,
    )
    .expect("a zone")
    .with_enabled(enabled)
}

fn stub_at(apex: &str, enabled: bool) -> StubZone {
    let text = format!("{apex}. 300 IN NS ns.example.com.\n");
    let servers = StubServers::read(&name(apex), &text).expect("a stub");
    StubZone::new(
        ZoneId::new(&format!("stub-{}", apex.replace('.', "-"))).unwrap(),
        name(apex),
        enabled,
        StubSource::Static(servers),
    )
    .expect("a stub zone")
}

/// The zones of an operator: nested, beside the zones of this build, at the apex of one of them,
/// and one that is off.
const OPERATOR: [&str; 7] = [
    "home.lan",
    "iot.home.lan",
    "corp.example",
    "in-addr.arpa",
    "16.172.in-addr.arpa",
    "x.10.in-addr.arpa",
    "off.example",
];

/// The stubs, nested, and one that is off.
const STUBS: [&str; 4] = ["ad.corp", "dc.ad.corp", "lab.test.net", "off.corp"];

/// The names that the random names are built on: the apexes and names around them.
const BASES: [&str; 19] = [
    "home.lan",
    // A byte inside a label that reads as the length of `home`: no suffix starts there.
    "x\\004home.lan",
    "nas.iot.home.lan",
    "xhome.lan",
    "lan",
    "www.corp.example",
    "1.2.10.in-addr.arpa",
    "4.x.10.in-addr.arpa",
    "5.16.172.in-addr.arpa",
    "9.9.9.9.in-addr.arpa",
    "a.off.example",
    "home.arpa",
    "_dns.resolver.arpa",
    "x.localhost",
    "ad.corp",
    "a.dc.ad.corp",
    "b.lab.test.net",
    "x.off.corp",
    "www.example.com",
];

/// xorshift64 of a fixed seed.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// `base` with up to two random labels in front, each letter in a random case.
fn drawn(base: &str, state: &mut u64) -> Name<'static> {
    let mut text = String::new();
    for _ in 0..next(state) % 3 {
        text.push_str(&format!("l{}.", next(state) % 50));
    }
    text.push_str(base);
    let text: String = text
        .chars()
        .map(|letter| match next(state) % 2 {
            0 => letter.to_ascii_uppercase(),
            _ => letter,
        })
        .collect();
    name(&text)
}

fn zones() -> Zones {
    let mine = OPERATOR
        .iter()
        .map(|apex| zone_at(apex, *apex != "off.example"))
        .collect();
    Zones::new(mine, Served::Locally).expect("a set of zones")
}

/// The longest zone of `origin` that covers `asked`, by a scan of every zone that is on.
fn scanned_in<'z>(zones: &'z Zones, asked: &Name<'_>, origin: Origin) -> Option<&'z Zone> {
    zones
        .iter()
        .filter(|zone| zone.enabled() && zone.origin() == origin)
        .filter(|zone| asked.is_subdomain_of(zone.apex()))
        .max_by_key(|zone| zone.apex().label_count())
}

/// The zone of `Zones::covering`: one of an operator first, whatever the lengths.
fn scanned<'z>(zones: &'z Zones, asked: &Name<'_>) -> Option<&'z Zone> {
    zones
        .iter()
        .filter(|zone| zone.enabled())
        .filter(|zone| asked.is_subdomain_of(zone.apex()))
        .max_by_key(|zone| (zone.origin() == Origin::Operator, zone.apex().label_count()))
}

#[test]
fn the_walks_of_the_zones_agree_with_a_scan_of_every_zone() {
    let zones = zones();
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let mut found = 0;
    for round in 0..400 {
        let asked = drawn(BASES[round % BASES.len()], &mut state);
        let apex = |zone: Option<&Zone>| zone.map(|zone| zone.apex().to_string());
        for origin in [Origin::Operator, Origin::BuiltIn] {
            assert_eq!(
                apex(zones.covering_in(&asked, origin)),
                apex(scanned_in(&zones, &asked, origin)),
                "{asked} {origin:?}"
            );
        }
        assert_eq!(
            apex(zones.covering(&asked)),
            apex(scanned(&zones, &asked)),
            "{asked}"
        );
        found += usize::from(zones.covering(&asked).is_some());
    }
    // The names reach zones of both kinds and names under none, so the loop holds the walk.
    assert!(found > 100 && found < 400, "{found} of 400 names covered");
}

/// Each suffix finds the zone at exactly its apex, of either class, and a zone that is off is not
/// there.
#[test]
fn a_zone_answers_at_the_suffix_of_its_own_apex_alone() {
    let zones = zones();
    let at = |text: &str| {
        let lowercase = LowercaseName::of(&name(text));
        let suffix = lowercase.suffixes().next().expect("a suffix");
        zones
            .at_suffix(suffix)
            .map(|zone| (zone.apex().to_string(), zone.origin()))
    };
    assert_eq!(
        at("Home.LAN"),
        Some(("home.lan.".to_owned(), Origin::Operator))
    );
    assert_eq!(at("nas.home.lan"), None);
    assert_eq!(
        at("10.IN-ADDR.arpa"),
        Some(("10.in-addr.arpa.".to_owned(), Origin::BuiltIn))
    );
    assert_eq!(at("off.example"), None);
    assert_eq!(at("lan"), None);
}

#[test]
fn the_walk_of_the_stubs_agrees_with_a_scan_of_every_stub() {
    let zones = Zones::new(Vec::new(), Served::Upstream).expect("no zones");
    let stubs = Stubs::new(
        STUBS
            .iter()
            .map(|apex| stub_at(apex, *apex != "off.corp"))
            .collect(),
        &zones,
    )
    .expect("a set of stubs");
    let mut state = 0x2545_f491_4f6c_dd1d;
    let mut found = 0;
    for round in 0..400 {
        let asked = drawn(BASES[round % BASES.len()], &mut state);
        let scanned = stubs
            .iter()
            .filter(|stub| stub.enabled() && asked.is_subdomain_of(stub.apex()))
            .max_by_key(|stub| stub.apex().label_count())
            .map(|stub| stub.apex().to_string());
        let walked = stubs.covering(&asked).map(|stub| stub.apex().to_string());
        assert_eq!(walked, scanned, "{asked}");
        found += usize::from(walked.is_some());
    }
    assert!(
        found > 20 && found < 400,
        "{found} of 400 names under a stub"
    );
    let lowercase = LowercaseName::of(&name("DC.AD.Corp"));
    let mut walk = lowercase.suffixes();
    assert_eq!(
        stubs
            .at_suffix(walk.next().unwrap())
            .map(|stub| stub.apex().to_string()),
        Some("dc.ad.corp.".to_owned())
    );
    assert_eq!(
        stubs
            .at_suffix(walk.next().unwrap())
            .map(|stub| stub.apex().to_string()),
        Some("ad.corp.".to_owned())
    );
}
