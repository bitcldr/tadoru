use super::*;

use dns_proto::{Class, RData};

use crate::ZoneId;
use crate::edit::{Add, Lists, Sent, SetTtl};
use crate::update::{Identity, identity};

const ZONE: &str = "$TTL 300
@ IN SOA ns admin 1 3600 600 604800 300
@ IN NS ns
@ IN NS ns2
ns IN A 192.0.2.1
ns2 IN A 192.0.2.2
www 600 IN A 192.0.2.10
www 600 IN A 192.0.2.13
nas 300 IN A 192.0.2.6
sub IN NS ns.sub
sub IN DS 12345 13 2 0000000000000000000000000000000000000000000000000000000000000000
ns.sub IN A 192.0.2.50
;off NAS 900 IN A 192.0.2.5
;off m 300 IN A 192.0.2.21
;off m 600 IN A 192.0.2.22
;off gone IN A 192.0.2.9
;off nas 60 IN A 192.0.2.8
;off @ IN NS ns3
";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn zone() -> Zone {
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), ZONE).unwrap()
}

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).unwrap()
}

/// The address record of `owner` in home.arpa, at `last` of 192.0.2.0/24.
fn a(owner: &str, last: u8, seconds: u32) -> Record<'static> {
    Record::new(
        name(&format!("{owner}.home.arpa")),
        Class::IN,
        ttl(seconds),
        RData::A([192, 0, 2, last].into()),
    )
}

fn item(owner: &str, last: u8) -> Item {
    let record = a(owner, last, 300);
    Item::new(record.name, record.rdata)
}

fn ns_item(server: &str) -> Item {
    Item::new(
        name("home.arpa"),
        RData::Ns(name(&format!("{server}.home.arpa"))),
    )
}

fn sent(item: Item) -> Sent<Item> {
    Sent {
        item,
        text: String::from("a line"),
    }
}

fn add(owner: &str, last: u8, stated: Option<u32>) -> Sent<Add> {
    Sent {
        item: Add {
            item: item(owner, last),
            lifetime: stated.map(ttl),
        },
        text: String::from("a line"),
    }
}

fn set_ttl(owner: &str, seconds: u32) -> SetTtl {
    SetTtl {
        owner: name(&format!("{owner}.home.arpa")),
        rtype: RecordType::A,
        ttl: ttl(seconds),
    }
}

fn line(list: EditList, index: usize) -> EditLine {
    EditLine::new(list, index)
}

fn run(lists: Lists, default: u32) -> Result<Edited, EditError> {
    zone().edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        ttl(default),
        SystemTime::UNIX_EPOCH,
    )
}

/// The zone after an edit that must apply, and its outcomes.
fn applied(lists: Lists, default: u32) -> (Zone, Outcomes) {
    match run(lists, default).unwrap() {
        Edited::Applied { applied, outcomes } => (applied.zone, outcomes),
        Edited::Unchanged { .. } => panic!("unchanged"),
    }
}

fn refused(lists: Lists) -> EditRefusal {
    match run(lists, 3600) {
        Err(EditError::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

/// The identities of the records of `owner` in `zone`, sorted.
fn at(zone: &Zone, owner: &str) -> Vec<Identity> {
    let owner = name(&format!("{owner}.home.arpa"));
    let mut found: Vec<Identity> = zone
        .holds()
        .filter(|record| record.name == owner)
        .map(identity)
        .collect();
    found.sort();
    found
}

fn ids(records: &[Record<'static>]) -> Vec<Identity> {
    let mut found: Vec<Identity> = records.iter().map(identity).collect();
    found.sort();
    found
}

/// The outcome of each line with its list, in the order of the fingerprint, as a row keeps them.
fn outcomes(outcomes: &Outcomes) -> Vec<(EditList, Outcome)> {
    outcomes.lines().to_vec()
}

#[test]
fn a_set_replaced_with_no_lifetime_keeps_its_lifetime() {
    let lists = Lists {
        add: vec![add("www", 30, None), add("www", 31, None)],
        remove: vec![sent(item("www", 10)), sent(item("www", 13))],
        ..Lists::default()
    };
    let (after, _) = applied(lists, 3600);
    assert_eq!(
        at(&after, "www"),
        ids(&[a("www", 30, 600), a("www", 31, 600)])
    );
}

#[test]
fn an_add_at_another_lifetime_is_lifetime_differs() {
    let new = Lists {
        add: vec![add("www", 14, Some(300))],
        ..Lists::default()
    };
    assert_eq!(
        refused(new),
        EditRefusal::LifetimeDiffers {
            line: line(EditList::Add, 0)
        }
    );
    // A record that the zone serves, at another lifetime, is no line in effect.
    let held = Lists {
        add: vec![add("www", 10, Some(300))],
        ..Lists::default()
    };
    assert_eq!(
        refused(held),
        EditRefusal::LifetimeDiffers {
            line: line(EditList::Add, 0)
        }
    );
    // The control: with a set_ttl item, the set takes the lifetime and the add agrees.
    let timed = Lists {
        add: vec![add("www", 14, Some(300))],
        set_ttl: vec![set_ttl("www", 300)],
        ..Lists::default()
    };
    let (after, outcomes_of) = applied(timed, 3600);
    assert_eq!(
        at(&after, "www"),
        ids(&[a("www", 10, 300), a("www", 13, 300), a("www", 14, 300)])
    );
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Add, Outcome::Acted),
            (EditList::SetTtl, Outcome::Acted)
        ]
    );
}

#[test]
fn a_new_set_takes_the_default() {
    let (after, _) = applied(
        Lists {
            add: vec![add("new", 40, None)],
            ..Lists::default()
        },
        1200,
    );
    assert_eq!(at(&after, "new"), ids(&[a("new", 40, 1200)]));
    let (after, _) = applied(
        Lists {
            add: vec![add("new", 40, Some(900))],
            ..Lists::default()
        },
        1200,
    );
    assert_eq!(at(&after, "new"), ids(&[a("new", 40, 900)]));
}

#[test]
fn each_line_acts_or_is_in_effect_by_the_zone_before() {
    let lists = Lists {
        // In effect (served), and acts (new).
        add: vec![add("www", 10, None), add("n1", 1, None)],
        // Acts (served), acts (off), in effect (neither).
        remove: vec![
            sent(item("nas", 6)),
            sent(item("gone", 9)),
            sent(item("x", 1)),
        ],
        // Acts (served), in effect (off, the owner in another case).
        turn_off: vec![sent(item("www", 13)), sent(item("nas", 5))],
        // Acts (off), in effect (served).
        turn_on: vec![sent(item("m", 21)), sent(item("ns", 1))],
        // In effect (the same lifetime), acts (another).
        set_ttl: vec![set_ttl("ns2", 300), set_ttl("www", 60)],
    };
    let (after, outcomes_of) = applied(lists, 3600);
    use EditList::{Add as A, Remove as R, SetTtl as S, TurnOff as F, TurnOn as N};
    use Outcome::{Acted, InEffect};
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (A, InEffect),
            (A, Acted),
            (R, Acted),
            (R, Acted),
            (R, InEffect),
            (F, Acted),
            (F, InEffect),
            (N, Acted),
            (N, InEffect),
            (S, InEffect),
            (S, Acted)
        ]
    );
    assert_eq!(at(&after, "www"), ids(&[a("www", 10, 60)]));
    assert_eq!(at(&after, "m"), ids(&[a("m", 21, 300)]));
    assert!(at(&after, "nas").is_empty());
}

#[test]
fn a_line_that_the_zone_cannot_take_is_refused() {
    let cases = [
        (
            Lists {
                add: vec![add("nas", 5, None)],
                ..Lists::default()
            },
            EditRefusal::TurnedOff {
                line: line(EditList::Add, 0),
            },
        ),
        (
            Lists {
                turn_off: vec![sent(item("x", 1))],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::TurnOff, 0),
            },
        ),
        (
            Lists {
                turn_on: vec![sent(item("x", 1))],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::TurnOn, 0),
            },
        ),
        // A set_ttl item whose set ends empty, and one of a set that nothing names.
        (
            Lists {
                remove: vec![sent(item("nas", 6))],
                set_ttl: vec![set_ttl("nas", 60)],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::SetTtl, 0),
            },
        ),
        (
            Lists {
                set_ttl: vec![set_ttl("x", 60)],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::SetTtl, 0),
            },
        ),
    ];
    for (lists, refusal) in cases {
        assert_eq!(refused(lists), refusal);
    }
    let outside = Lists {
        add: vec![Sent {
            item: Add {
                item: Item::new(name("www.example.net"), RData::A([192, 0, 2, 1].into())),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        ..Lists::default()
    };
    assert_eq!(
        refused(outside),
        EditRefusal::OutsideZone {
            line: line(EditList::Add, 0)
        }
    );
}

#[test]
fn a_set_ttl_item_of_a_new_set_acts() {
    let lists = Lists {
        add: vec![add("q", 1, None)],
        set_ttl: vec![set_ttl("q", 60)],
        ..Lists::default()
    };
    let (after, outcomes_of) = applied(lists, 3600);
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Add, Outcome::Acted),
            (EditList::SetTtl, Outcome::Acted)
        ]
    );
    assert_eq!(at(&after, "q"), ids(&[a("q", 1, 60)]));
}

#[test]
fn glue_counts_as_served() {
    let zone = zone();
    let plan_of = |lists: Lists| plan(&zone, &Edit::new(lists).unwrap(), ttl(3600)).unwrap();
    let added = plan_of(Lists {
        add: vec![add("ns.sub", 50, None)],
        ..Lists::default()
    });
    assert_eq!(
        outcomes(&added.outcomes),
        [(EditList::Add, Outcome::InEffect)]
    );
    let removed = plan_of(Lists {
        remove: vec![sent(item("ns.sub", 50))],
        ..Lists::default()
    });
    assert_eq!(
        outcomes(&removed.outcomes),
        [(EditList::Remove, Outcome::Acted)]
    );
}

#[test]
fn a_turn_on_takes_the_lifetime_of_its_set() {
    let (after, _) = applied(
        Lists {
            turn_on: vec![sent(item("nas", 5))],
            ..Lists::default()
        },
        3600,
    );
    let mut on = a("nas", 5, 300);
    on.name = name("NAS.home.arpa");
    assert_eq!(at(&after, "nas"), ids(&[on, a("nas", 6, 300)]));
}

#[test]
fn two_turns_on_of_a_new_set_at_two_lifetimes_are_refused() {
    let two = || vec![sent(item("m", 22)), sent(item("m", 21))];
    assert_eq!(
        refused(Lists {
            turn_on: two(),
            ..Lists::default()
        }),
        EditRefusal::TwoLifetimes {
            line: line(EditList::TurnOn, 0)
        }
    );
    let (after, _) = applied(
        Lists {
            turn_on: two(),
            set_ttl: vec![set_ttl("m", 60)],
            ..Lists::default()
        },
        3600,
    );
    assert_eq!(at(&after, "m"), ids(&[a("m", 21, 60), a("m", 22, 60)]));
}

#[test]
fn a_request_whose_every_line_is_in_effect_is_unchanged() {
    let lists = Lists {
        add: vec![add("www", 10, None)],
        remove: vec![sent(item("x", 1))],
        ..Lists::default()
    };
    match run(lists, 3600).unwrap() {
        Edited::Unchanged {
            outcomes: outcomes_of,
            serial,
        } => {
            assert_eq!(serial, 1);
            assert_eq!(
                outcomes(&outcomes_of),
                [
                    (EditList::Add, Outcome::InEffect),
                    (EditList::Remove, Outcome::InEffect)
                ]
            );
        }
        Edited::Applied { .. } => panic!("applied"),
    }
}

#[test]
fn the_planner_keeps_one_ns_record_at_the_apex() {
    let zone = zone();
    let plan_of = |lists: Lists| plan(&zone, &Edit::new(lists).unwrap(), ttl(3600));
    let removed = Lists {
        remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert_eq!(plan_of(removed).unwrap_err(), EditRefusal::LastApexNs);
    let off = Lists {
        turn_off: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert_eq!(plan_of(off).unwrap_err(), EditRefusal::LastApexNs);
    // The control: one NS record added in the same request.
    let replaced = Lists {
        add: vec![Sent {
            item: Add {
                item: ns_item("ns.sub"),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert!(plan_of(replaced).is_ok());
}

/// The NS set of the apex keeps a record turned on in the same request: every served NS removed,
/// or turned off, and one turned on; and one served NS removed beside the deletion of one held
/// off, or beside a set_ttl of the set, leaves the other (RZ4-002, RZN4-003).
#[test]
fn the_apex_keeps_an_ns_record_turned_on_in_the_request() {
    let zone = zone();
    let plan_of = |lists: Lists| plan(&zone, &Edit::new(lists).unwrap(), ttl(3600));
    let both = || vec![sent(ns_item("ns")), sent(ns_item("ns2"))];
    for lists in [
        Lists {
            remove: both(),
            turn_on: vec![sent(ns_item("ns3"))],
            ..Lists::default()
        },
        Lists {
            turn_off: both(),
            turn_on: vec![sent(ns_item("ns3"))],
            ..Lists::default()
        },
        Lists {
            remove: vec![sent(ns_item("ns")), sent(ns_item("ns3"))],
            ..Lists::default()
        },
        Lists {
            remove: vec![sent(ns_item("ns"))],
            set_ttl: vec![SetTtl {
                owner: name("home.arpa"),
                rtype: RecordType::NS,
                ttl: ttl(60),
            }],
            ..Lists::default()
        },
    ] {
        let planned = plan_of(lists).unwrap();
        assert!(
            planned
                .outcomes
                .lines()
                .iter()
                .all(|(_, outcome)| *outcome == Outcome::Acted)
        );
    }
}

/// An add and a turn on of a new set at two lifetimes are refused, the turn on named, as it ranks
/// after the add; at one lifetime, or with a set_ttl item, they apply (RZ4-003).
#[test]
fn an_add_and_a_turn_on_of_a_new_set_at_two_lifetimes_are_refused() {
    let lists = |stated: u32, timed: Option<u32>| Lists {
        add: vec![add("m", 23, Some(stated))],
        turn_on: vec![sent(item("m", 21))],
        set_ttl: timed
            .map(|seconds| set_ttl("m", seconds))
            .into_iter()
            .collect(),
        ..Lists::default()
    };
    assert_eq!(
        refused(lists(600, None)),
        EditRefusal::TwoLifetimes {
            line: line(EditList::TurnOn, 0)
        }
    );
    let (after, _) = applied(lists(300, None), 3600);
    assert_eq!(at(&after, "m"), ids(&[a("m", 21, 300), a("m", 23, 300)]));
    let (after, _) = applied(lists(60, Some(60)), 3600);
    assert_eq!(at(&after, "m"), ids(&[a("m", 21, 60), a("m", 23, 60)]));
}

/// Turns on into a served set take the lifetime that the zone served it with, whatever their
/// `;off` lines hold, and an add at that lifetime beside them applies (RZN4-002).
#[test]
fn turns_on_into_a_served_set_take_its_lifetime() {
    let (after, _) = applied(
        Lists {
            add: vec![add("nas", 9, Some(300))],
            turn_on: vec![sent(item("nas", 5)), sent(item("nas", 8))],
            ..Lists::default()
        },
        3600,
    );
    let mut upper = a("nas", 5, 300);
    upper.name = name("NAS.home.arpa");
    assert_eq!(
        at(&after, "nas"),
        ids(&[upper, a("nas", 6, 300), a("nas", 8, 300), a("nas", 9, 300)])
    );
}

/// A set_ttl item outside the zone is `outside-zone` on its line (RZN4-004).
#[test]
fn a_set_ttl_item_outside_the_zone_is_refused() {
    let lists = Lists {
        set_ttl: vec![SetTtl {
            owner: name("www.example.net"),
            rtype: RecordType::A,
            ttl: ttl(60),
        }],
        ..Lists::default()
    };
    assert_eq!(
        refused(lists),
        EditRefusal::OutsideZone {
            line: line(EditList::SetTtl, 0)
        }
    );
}

/// The NS and DS records of a cut count as served: an add of one is in effect, and a removal
/// acts (RZN4-005).
#[test]
fn the_records_of_a_cut_count_as_served() {
    let zone = zone();
    let ds = zone
        .holds()
        .find(|record| record.record_type() == RecordType::DS)
        .unwrap()
        .clone();
    let cut_ns = Item::new(name("sub.home.arpa"), RData::Ns(name("ns.sub.home.arpa")));
    let planned = plan(
        &zone,
        &Edit::new(Lists {
            add: vec![Sent {
                item: Add {
                    item: cut_ns,
                    lifetime: None,
                },
                text: String::from("a line"),
            }],
            remove: vec![sent(Item::new(ds.name, ds.rdata))],
            ..Lists::default()
        })
        .unwrap(),
        ttl(3600),
    )
    .unwrap();
    assert_eq!(
        outcomes(&planned.outcomes),
        [
            (EditList::Add, Outcome::InEffect),
            (EditList::Remove, Outcome::Acted)
        ]
    );
}

/// A removal of a record held off at a set that the zone serves, beside a set_ttl item of that set:
/// both act, the record served takes the lifetime, and the `;off` line goes. The set does not end
/// empty, because the record removed was not served (RZ5-001).
#[test]
fn a_set_ttl_beside_the_removal_of_a_record_held_off_acts() {
    let lists = Lists {
        remove: vec![sent(item("nas", 5))],
        set_ttl: vec![set_ttl("nas", 60)],
        ..Lists::default()
    };
    let (after, outcomes_of) = applied(lists, 3600);
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Remove, Outcome::Acted),
            (EditList::SetTtl, Outcome::Acted)
        ]
    );
    assert_eq!(at(&after, "nas"), ids(&[a("nas", 6, 60)]));
    let gone = RData::A([192, 0, 2, 5].into());
    assert!(
        after
            .turned_off()
            .iter()
            .all(|record| !(record.name == name("nas.home.arpa") && record.rdata == gone))
    );
}
