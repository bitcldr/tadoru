use super::*;

use dns_proto::{Class, RData, Serial};

use crate::ZoneId;
use crate::edit::{Add, Lists, Sent, SetTtl};
use crate::journal::Transaction;
use crate::update::{Identity, identity};

mod apex_ns;
mod notes;
mod replace;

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
        AddLifetimes::new(ttl(default)),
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

/// Rule 4 for the type NS: a new NS set that no line gives a lifetime takes the
/// lifetime of NS, and a new set of another type in the same request keeps the default. The
/// control is the same request with one lifetime for both. Rules 2 and 3 still come first: the
/// NS set of the apex keeps the lifetime it is served with, and an add that states one gives it.
#[test]
fn a_new_ns_set_takes_the_lifetime_of_ns() {
    let delegation = |server: &str, stated: Option<u32>| Sent {
        item: Add {
            item: Item::new(
                name("deleg.home.arpa"),
                RData::Ns(name(&format!("{server}.example.net"))),
            ),
            lifetime: stated.map(ttl),
        },
        text: String::from("a line"),
    };
    let apex = |server: &str| Sent {
        item: Add {
            item: ns_item(server),
            lifetime: None,
        },
        text: String::from("a line"),
    };
    let lifetimes_of = |zone: &Zone, owner: &str, rtype: RecordType| -> Vec<u32> {
        let owner = name(owner);
        zone.holds()
            .filter(|record| record.name == owner && record.record_type() == rtype)
            .map(|record| record.ttl.seconds())
            .collect()
    };
    let run_with = |lists: Lists, lifetimes: AddLifetimes| -> Zone {
        match zone()
            .edit(
                &Edit::new(lists).unwrap(),
                SerialScheme::Increment,
                lifetimes,
                SystemTime::UNIX_EPOCH,
            )
            .unwrap()
        {
            Edited::Applied { applied, .. } => applied.zone,
            Edited::Unchanged { .. } => panic!("unchanged"),
        }
    };
    let both = || Lists {
        add: vec![
            delegation("ns1", None),
            delegation("ns2", None),
            add("new", 40, None),
            apex("ns4"),
        ],
        ..Lists::default()
    };
    let ns = AddLifetimes::new(ttl(1200)).with_ns(ttl(86400));
    let after = run_with(both(), ns);
    assert_eq!(
        lifetimes_of(&after, "deleg.home.arpa", RecordType::NS),
        [86400, 86400]
    );
    assert_eq!(at(&after, "new"), ids(&[a("new", 40, 1200)]));
    assert_eq!(
        lifetimes_of(&after, "home.arpa", RecordType::NS),
        [300, 300, 300],
        "the NS set of the apex is served at 300"
    );
    let control = run_with(both(), AddLifetimes::new(ttl(1200)));
    assert_eq!(
        lifetimes_of(&control, "deleg.home.arpa", RecordType::NS),
        [1200, 1200]
    );
    let stated = run_with(
        Lists {
            add: vec![delegation("ns1", Some(900))],
            ..Lists::default()
        },
        ns,
    );
    assert_eq!(
        lifetimes_of(&stated, "deleg.home.arpa", RecordType::NS),
        [900]
    );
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
        replace: Vec::new(),
        notes: Vec::new(),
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
    let plan_of = |lists: Lists| {
        plan(
            &zone,
            &Edit::new(lists).unwrap(),
            AddLifetimes::new(ttl(3600)),
            SystemTime::UNIX_EPOCH,
        )
        .unwrap()
    };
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
    let plan_of = |lists: Lists| {
        plan(
            &zone,
            &Edit::new(lists).unwrap(),
            AddLifetimes::new(ttl(3600)),
            SystemTime::UNIX_EPOCH,
        )
    };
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

/// The NS set of the apex keeps a record turned on in the same request: every served NS removed, or
/// turned off, and one turned on; and one served NS removed beside the deletion of one held off, or
/// beside a set_ttl of the set, leaves the other.
#[test]
fn the_apex_keeps_an_ns_record_turned_on_in_the_request() {
    let zone = zone();
    let plan_of = |lists: Lists| {
        plan(
            &zone,
            &Edit::new(lists).unwrap(),
            AddLifetimes::new(ttl(3600)),
            SystemTime::UNIX_EPOCH,
        )
    };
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
/// after the add; at one lifetime, or with a set_ttl item, they apply.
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

/// Turns on into a served set take the lifetime that the zone served it with, whatever their `;off`
/// lines hold, and an add at that lifetime beside them applies.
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

/// A set_ttl item outside the zone is `outside-zone` on its line.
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

/// The NS and DS records of a cut count as served: an add of one is in effect, and a removal acts.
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
        AddLifetimes::new(ttl(3600)),
        SystemTime::UNIX_EPOCH,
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
/// empty, because the record removed was not served.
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

/// The zone of the matrix of CNAME, DNAME and WKS.
const MATRIX: &str = "$TTL 300
@ IN SOA ns admin 1 3600 600 604800 300
@ IN NS ns
ns IN A 192.0.2.1
host IN A 192.0.2.10
alias IN CNAME host
map IN DNAME example.net.
a.web IN A 192.0.2.20
sub IN NS ns.sub
ns.sub IN A 192.0.2.50
svc IN TYPE11 \\# 6 C000020106 40
;off host IN CNAME other
;off x.map IN A 192.0.2.9
;off alias IN CNAME ns.sub
;off map IN DNAME example.com.
;off svc IN TYPE11 \\# 6 C0000201060C
;off svc IN TYPE11 \\# 6 C000020206 40
;off lone IN CNAME host
";

fn matrix() -> Zone {
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), MATRIX).unwrap()
}

/// A record of `rdata` at `owner` in home.arpa, as an item.
fn at_item(owner: &str, rdata: RData<'static>) -> Item {
    Item::new(name(&format!("{owner}.home.arpa")), rdata)
}

fn wks(protocol: u8, bitmap: u8) -> RData<'static> {
    let data = [192, 0, 2, 1, protocol, bitmap];
    RData::Unknown(
        dns_proto::UnknownRdata::new(RecordType::new(11), &data)
            .unwrap()
            .into_owned(),
    )
}

fn adding(items: Vec<Item>) -> Lists {
    Lists {
        add: items
            .into_iter()
            .map(|item| Sent {
                item: Add {
                    item,
                    lifetime: None,
                },
                text: String::from("a line"),
            })
            .collect(),
        ..Lists::default()
    }
}

fn edit_matrix(lists: Lists) -> Result<Edited, EditError> {
    matrix().edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        AddLifetimes::new(ttl(300)),
        SystemTime::UNIX_EPOCH,
    )
}

fn matrix_refusal(lists: Lists) -> EditRefusal {
    match edit_matrix(lists) {
        Err(EditError::Refused(refusal)) => refusal,
        other => panic!("{other:?}"),
    }
}

/// The aliases and the data at one name, each refusal with its line.
#[test]
fn an_alias_and_data_never_share_a_name() {
    let add0 = line(EditList::Add, 0);
    let cases = [
        (
            at_item("host", RData::Cname(name("ns.home.arpa"))),
            EditRefusal::CnameBesideData { line: add0 },
        ),
        (
            at_item("alias", RData::A([192, 0, 2, 11].into())),
            EditRefusal::DataAtCname { line: add0 },
        ),
        (
            at_item("alias", RData::Dname(name("example.org"))),
            EditRefusal::DataAtCname { line: add0 },
        ),
        (
            at_item("map", RData::Cname(name("host.home.arpa"))),
            EditRefusal::CnameBesideData { line: add0 },
        ),
    ];
    for (item, refusal) in cases {
        assert_eq!(matrix_refusal(adding(vec![item])), refusal);
    }
    // A turn on that brings a CNAME beside data names its line.
    let on = Lists {
        turn_on: vec![sent(at_item("host", RData::Cname(name("other.home.arpa"))))],
        ..Lists::default()
    };
    assert_eq!(
        matrix_refusal(on),
        EditRefusal::CnameBesideData {
            line: line(EditList::TurnOn, 0)
        }
    );
}

/// An add of a CNAME, a DNAME or a WKS record that replaces a served record of its set, which the
/// request keeps, is `replaces-record`, and the planner says so alone. With the old record
/// removed or turned off in the same request, it acts.
#[test]
fn a_line_that_replaces_a_served_record_is_refused() {
    let zone = matrix();
    let planned = |lists: Lists| {
        plan(
            &zone,
            &Edit::new(lists).unwrap(),
            AddLifetimes::new(ttl(300)),
            SystemTime::UNIX_EPOCH,
        )
    };
    let add0 = line(EditList::Add, 0);
    let new_alias = || at_item("alias", RData::Cname(name("ns.home.arpa")));
    let new_map = || at_item("map", RData::Dname(name("example.org")));
    for item in [new_alias(), new_map(), at_item("svc", wks(6, 0x80))] {
        assert_eq!(
            planned(adding(vec![item])).unwrap_err(),
            EditRefusal::ReplacesRecord { line: add0 }
        );
    }
    // The old one removed, or turned off, in the same request: the alias acts.
    let removed = Lists {
        remove: vec![sent(at_item("alias", RData::Cname(name("host.home.arpa"))))],
        ..adding(vec![new_alias()])
    };
    let turned_off = Lists {
        turn_off: vec![sent(at_item("alias", RData::Cname(name("host.home.arpa"))))],
        ..adding(vec![new_alias()])
    };
    for lists in [removed, turned_off] {
        match edit_matrix(lists).unwrap() {
            Edited::Applied { applied, .. } => {
                let alias: Vec<Identity> = applied
                    .zone
                    .holds()
                    .filter(|record| record.name == name("alias.home.arpa"))
                    .map(identity)
                    .collect();
                let mut want = new_alias().record(ttl(300));
                want.ttl = ttl(300);
                assert_eq!(alias, [identity(&want)]);
            }
            Edited::Unchanged { .. } => panic!("unchanged"),
        }
    }
    // A WKS record of another protocol replaces nothing.
    let other = planned(adding(vec![at_item("svc", wks(17, 0x80))])).unwrap();
    assert_eq!(outcomes(&other.outcomes), [(EditList::Add, Outcome::Acted)]);
}

/// The rules of a zone after the change, each a `broken` with no line.
#[test]
fn a_change_that_breaks_a_rule_of_a_zone_is_broken() {
    let broken = |lists: Lists| match matrix_refusal(lists) {
        EditRefusal::Broken(error) => error,
        other => panic!("{other:?}"),
    };
    // A refusal of the rules of a zone names no line, through both types.
    let refusal = EditRefusal::Broken(crate::ZoneError::NoSoa {
        id: ZoneId::new("home-arpa").unwrap(),
        apex: name("home.arpa"),
    });
    assert_eq!((refusal.rule(), refusal.line()), ("broken", None));
    let error = EditError::Refused(refusal);
    assert_eq!((error.rule(), error.line()), (Some("broken"), None));
    let one = |owner: &str, rdata: RData<'static>| broken(adding(vec![at_item(owner, rdata)]));
    assert!(matches!(
        one("y.map", RData::A([192, 0, 2, 3].into())),
        crate::ZoneError::BelowDname { .. }
    ));
    assert!(matches!(
        one("web", RData::Dname(name("example.org"))),
        crate::ZoneError::BelowDname { .. }
    ));
    assert!(matches!(
        one("sub", RData::Dname(name("example.org"))),
        crate::ZoneError::DnameAtCut { .. } | crate::ZoneError::DataAtCut { .. }
    ));
    assert!(matches!(
        one("*.wild", RData::Dname(name("example.org"))),
        crate::ZoneError::WildcardDname { .. }
    ));
    let mx = RData::Mx {
        preference: 10,
        exchange: name("alias.home.arpa"),
    };
    assert!(matches!(
        one("mail", mx),
        crate::ZoneError::TargetIsAlias { .. }
    ));
    let loops = broken(adding(vec![
        at_item("one", RData::Dname(name("two.home.arpa"))),
        at_item("two", RData::Dname(name("one.home.arpa"))),
    ]));
    assert!(
        matches!(loops, crate::ZoneError::DnameLoops { .. }),
        "{loops:?}"
    );
    // A record turned off below a DNAME, turned on.
    let below = broken(Lists {
        turn_on: vec![sent(at_item("x.map", RData::A([192, 0, 2, 9].into())))],
        ..Lists::default()
    });
    assert!(
        matches!(below, crate::ZoneError::BelowDname { .. }),
        "{below:?}"
    );
}

/// A zone with `count` addresses at `big`, at 300 seconds.
fn big(count: usize) -> Zone {
    let mut text = String::from(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    );
    for at in 0..count {
        text += &format!(
            "big IN A 10.{}.{}.{}\n",
            at / 65_536,
            (at / 256) % 256,
            at % 256
        );
    }
    for at in 0..600 {
        text += &format!("off{at} IN A 192.0.2.{}\n", at % 250);
        text += &format!(";off on{at} IN A 192.0.2.{}\n", at % 250);
    }
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap()
}

fn edit_on(zone: &Zone, lists: Lists) -> Result<Edited, EditError> {
    zone.edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        AddLifetimes::new(ttl(300)),
        SystemTime::UNIX_EPOCH,
    )
}

/// A change holds 10,000 records at most, its SOA pair and the records turned off or on counted
/// as two each: a set_ttl item of a set of 4,999 records fits, and one of 5,000 does not. A
/// set_ttl of 4,500 records beside 500 turns off, or 500 turns on, is refused only where a turn off
/// or a turn on counts twice.
#[test]
fn the_change_holds_ten_thousand_records_at_most() {
    let retime = || Lists {
        set_ttl: vec![set_ttl("big", 60)],
        ..Lists::default()
    };
    assert!(matches!(
        edit_on(&big(4_999), retime()),
        Ok(Edited::Applied { .. })
    ));
    assert_eq!(
        edit_on(&big(5_000), retime()).unwrap_err(),
        EditError::Refused(EditRefusal::ChangeTooLarge {
            records: 10_002,
            octets: None
        })
    );
    let turned_off = Lists {
        set_ttl: vec![set_ttl("big", 60)],
        turn_off: (0..500)
            .map(|at| {
                sent(at_item(
                    &format!("off{at}"),
                    RData::A([192, 0, 2, u8::try_from(at % 250).unwrap()].into()),
                ))
            })
            .collect(),
        ..Lists::default()
    };
    assert_eq!(
        edit_on(&big(4_500), turned_off).unwrap_err(),
        EditError::Refused(EditRefusal::ChangeTooLarge {
            records: 10_002,
            octets: None
        })
    );
    let turned_on = Lists {
        set_ttl: vec![set_ttl("big", 60)],
        turn_on: (0..500)
            .map(|at| {
                sent(at_item(
                    &format!("on{at}"),
                    RData::A([192, 0, 2, u8::try_from(at % 250).unwrap()].into()),
                ))
            })
            .collect(),
        ..Lists::default()
    };
    assert_eq!(
        edit_on(&big(4_500), turned_on).unwrap_err(),
        EditError::Refused(EditRefusal::ChangeTooLarge {
            records: 10_002,
            octets: None
        })
    );
    // The text names the cap passed and the two ways on.
    assert_eq!(
        EditRefusal::ChangeTooLarge {
            records: 10_002,
            octets: None
        }
        .to_string(),
        "the change holds 10002 records, and one change holds 10000 at most. Send the changes of \
         many sets in more requests. A set_ttl of a set of more than about 5,000 records cannot be \
         split: freeze the zone, edit its file, and thaw it"
    );
}

/// The frame of a change holds 1 MiB at most: 900 records of 1,200 octets are past it, though
/// they are far below the cap of records, and 800 fit.
#[test]
fn the_change_holds_one_mebibyte_at_most() {
    let adds = |count: usize| {
        adding(
            (0..count)
                .map(|at| {
                    let data = vec![u8::try_from(at % 256).unwrap(); 1_200];
                    let rdata = dns_proto::UnknownRdata::new(RecordType::new(65_280), &data)
                        .unwrap()
                        .into_owned();
                    at_item(&format!("blob{at}"), RData::Unknown(rdata))
                })
                .collect(),
        )
    };
    assert!(matches!(
        edit_on(&zone(), adds(800)),
        Ok(Edited::Applied { .. })
    ));
    match edit_on(&zone(), adds(900)).unwrap_err() {
        EditError::Refused(EditRefusal::ChangeTooLarge { records, octets }) => {
            assert_eq!(records, 902);
            assert!(
                octets.is_some_and(|octets| octets > MAX_CHANGE_OCTETS),
                "{octets:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// Each refusal of the zone gives its rule token and its line, which config stores.
#[test]
fn each_refusal_gives_its_rule_and_its_line() {
    let at = line(EditList::Add, 3);
    let cases = [
        (EditRefusal::Kind, "kind", None),
        (
            EditRefusal::OutsideZone { line: at },
            "outside-zone",
            Some(at),
        ),
        (EditRefusal::TurnedOff { line: at }, "turned-off", Some(at)),
        (EditRefusal::Absent { line: at }, "absent", Some(at)),
        (
            EditRefusal::TwoLifetimes { line: at },
            "two-lifetimes",
            Some(at),
        ),
        (
            EditRefusal::LifetimeDiffers { line: at },
            "lifetime-differs",
            Some(at),
        ),
        (
            EditRefusal::ReplacesRecord { line: at },
            "replaces-record",
            Some(at),
        ),
        (EditRefusal::LastApexNs, "last-apex-ns", None),
        (
            EditRefusal::ApexNsExpiry { line: None },
            "apex-ns-expiry",
            None,
        ),
        (
            EditRefusal::CnameBesideData { line: at },
            "cname-beside-data",
            Some(at),
        ),
        (
            EditRefusal::DataAtCname { line: at },
            "data-at-cname",
            Some(at),
        ),
        (
            EditRefusal::ChangeTooLarge {
                records: 1,
                octets: Some(2),
            },
            "change-too-large",
            None,
        ),
    ];
    for (refusal, rule, named) in cases {
        assert_eq!((refusal.rule(), refusal.line()), (rule, named));
        let error = EditError::Refused(refusal);
        assert_eq!((error.rule(), error.line()), (Some(rule), named));
    }
    let defect = EditError::Unreplayable {
        name: name("home.arpa"),
        rtype: RecordType::SOA,
    };
    assert_eq!((defect.rule(), defect.line()), (Some("unreplayable"), None));
    let guard = EditError::NotEditable(crate::edit::NotEditable::Stopped);
    assert_eq!((guard.rule(), guard.line()), (None, None));
}

/// Each of the twelve places where the planner refuses a request, reached through `Zone::edit`,
/// with the rule token, the line and the text that an operator reads, each held by a literal. The
/// ten kinds of refusal of the planner are all here: `absent` at its three places (the table of a
/// list, a `set_ttl` item whose set ends empty, a note of a record that the request does not
/// leave). The cases run in the order of the checks of the planner.
#[test]
fn each_refusal_of_the_planner_keeps_its_rule_its_line_and_its_text() {
    const NOW: u64 = 1_900_000_000;
    let keyed = || {
        let files = crate::Files::one(ZONE).with_record_expiry(true);
        Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
    };
    let note = |item: Item, expires_at: crate::edit::NoteField<u64>| crate::edit::Note {
        item,
        comment: crate::edit::NoteField::Keep,
        expires_at,
    };
    let notes = |notes: Vec<crate::edit::Note>| Lists {
        notes,
        ..Lists::default()
    };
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
    let cases: Vec<(Zone, Lists, &str, Option<EditLine>, &str)> = vec![
        (
            zone(),
            outside,
            "outside-zone",
            Some(line(EditList::Add, 0)),
            "the line names a record outside the zone",
        ),
        (
            zone(),
            Lists {
                add: vec![add("nas", 5, None)],
                ..Lists::default()
            },
            "turned-off",
            Some(line(EditList::Add, 0)),
            "the zone holds the record turned off, and only a turn on brings it back",
        ),
        // The table of a list.
        (
            zone(),
            Lists {
                turn_off: vec![sent(item("x", 1))],
                ..Lists::default()
            },
            "absent",
            Some(line(EditList::TurnOff, 0)),
            "the zone holds no such record or set",
        ),
        // A set_ttl item whose set ends empty.
        (
            zone(),
            Lists {
                remove: vec![sent(item("nas", 6))],
                set_ttl: vec![set_ttl("nas", 60)],
                ..Lists::default()
            },
            "absent",
            Some(line(EditList::SetTtl, 0)),
            "the zone holds no such record or set",
        ),
        (
            zone(),
            Lists {
                turn_on: vec![sent(item("m", 22)), sent(item("m", 21))],
                ..Lists::default()
            },
            "two-lifetimes",
            Some(line(EditList::TurnOn, 0)),
            "the adds and the turns on of a new set state two lifetimes",
        ),
        (
            zone(),
            Lists {
                add: vec![add("www", 14, Some(300))],
                ..Lists::default()
            },
            "lifetime-differs",
            Some(line(EditList::Add, 0)),
            "the lifetime of the add is not the lifetime of its set",
        ),
        (
            matrix(),
            adding(vec![at_item("alias", RData::Cname(name("ns.home.arpa")))]),
            "replaces-record",
            Some(line(EditList::Add, 0)),
            "the line replaces a record that the zone serves, and the request keeps it",
        ),
        // A note of a record that the request does not leave.
        (
            zone(),
            Lists {
                remove: vec![sent(item("nas", 6))],
                notes: vec![note(item("nas", 6), crate::edit::NoteField::Clear)],
                ..Lists::default()
            },
            "absent",
            Some(line(EditList::Notes, 0)),
            "the zone holds no such record or set",
        ),
        (
            zone(),
            notes(vec![note(
                item("nas", 6),
                crate::edit::NoteField::Set(NOW + 60),
            )]),
            "expiry-off",
            Some(line(EditList::Notes, 0)),
            "the zone has no record_expiry, so a record takes no expiry time",
        ),
        (
            keyed(),
            notes(vec![note(item("nas", 6), crate::edit::NoteField::Set(NOW))]),
            "expiry-time",
            Some(line(EditList::Notes, 0)),
            "the expiry time is not after the time of the change",
        ),
        (
            zone(),
            Lists {
                remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
                ..Lists::default()
            },
            "last-apex-ns",
            None,
            "the apex keeps one NS record at least",
        ),
        (
            keyed(),
            notes(vec![
                note(ns_item("ns"), crate::edit::NoteField::Set(NOW + 60)),
                note(ns_item("ns2"), crate::edit::NoteField::Set(NOW + 60)),
            ]),
            "apex-ns-expiry",
            Some(line(EditList::Notes, 0)),
            "the apex keeps one NS record with no expiry time",
        ),
    ];
    assert_eq!(cases.len(), 12);
    for (zone, lists, rule, named, text) in cases {
        let edited = zone.edit(
            &Edit::new(lists).unwrap(),
            SerialScheme::Increment,
            AddLifetimes::new(ttl(300)),
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(NOW),
        );
        let Err(EditError::Refused(refusal)) = edited else {
            panic!("{rule}: {edited:?}");
        };
        assert_eq!(
            (refusal.rule(), refusal.line(), refusal.to_string().as_str()),
            (rule, named, text)
        );
    }
}

/// Each check of the planner runs before the next one: a request that breaks two checks that come
/// one after the other is refused by the earlier one, for each such pair in the order of the
/// checks. Where the two lines are of one list, the line of the later check comes first in the
/// request, so the earlier refusal is not the line sent first. Break: run the check of the notes
/// (`absent`, `expiry-off`) before `replaces-record`, and the pair of those two gives `absent`.
#[test]
fn of_two_broken_checks_of_the_planner_the_earlier_one_refuses() {
    const NOW: u64 = 1_900_000_000;
    let keyed = || {
        let files = crate::Files::one(ZONE).with_record_expiry(true);
        Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
    };
    let note = |item: Item, expires_at: crate::edit::NoteField<u64>| crate::edit::Note {
        item,
        comment: crate::edit::NoteField::Set(String::from("x")),
        expires_at,
    };
    let keep = || crate::edit::NoteField::Keep;
    let outside = Sent {
        item: Add {
            item: Item::new(name("www.example.net"), RData::A([192, 0, 2, 1].into())),
            lifetime: None,
        },
        text: String::from("a line"),
    };
    let stated = |item: Item, seconds: u32| Sent {
        item: Add {
            item,
            lifetime: Some(ttl(seconds)),
        },
        text: String::from("a line"),
    };
    let alias = || at_item("alias", RData::Cname(name("ns.home.arpa")));
    let add0 = line(EditList::Add, 0);
    let cases: Vec<(&str, Zone, Lists, EditRefusal)> = vec![
        (
            "outside-zone before turned-off",
            zone(),
            Lists {
                add: vec![add("nas", 5, None), outside],
                ..Lists::default()
            },
            EditRefusal::OutsideZone {
                line: line(EditList::Add, 1),
            },
        ),
        (
            "turned-off before the absent of a set_ttl",
            zone(),
            Lists {
                add: vec![add("nas", 5, None)],
                remove: vec![sent(item("nas", 6))],
                set_ttl: vec![set_ttl("nas", 60)],
                ..Lists::default()
            },
            EditRefusal::TurnedOff { line: add0 },
        ),
        (
            "the absent of a set_ttl before two-lifetimes",
            zone(),
            Lists {
                remove: vec![sent(item("nas", 6))],
                turn_on: vec![sent(item("m", 22)), sent(item("m", 21))],
                set_ttl: vec![set_ttl("nas", 60)],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::SetTtl, 0),
            },
        ),
        (
            "two-lifetimes before lifetime-differs",
            zone(),
            Lists {
                add: vec![add("www", 14, Some(300))],
                turn_on: vec![sent(item("m", 22)), sent(item("m", 21))],
                ..Lists::default()
            },
            EditRefusal::TwoLifetimes {
                line: line(EditList::TurnOn, 0),
            },
        ),
        (
            "lifetime-differs before replaces-record",
            matrix(),
            Lists {
                add: vec![
                    Sent {
                        item: Add {
                            item: alias(),
                            lifetime: None,
                        },
                        text: String::from("a line"),
                    },
                    stated(at_item("host", RData::A([192, 0, 2, 11].into())), 600),
                ],
                ..Lists::default()
            },
            EditRefusal::LifetimeDiffers {
                line: line(EditList::Add, 1),
            },
        ),
        (
            "replaces-record before the absent of a note",
            matrix(),
            Lists {
                notes: vec![note(
                    at_item("host", RData::A([192, 0, 2, 99].into())),
                    keep(),
                )],
                ..adding(vec![alias()])
            },
            EditRefusal::ReplacesRecord { line: add0 },
        ),
        (
            "the absent of a note before expiry-off",
            zone(),
            Lists {
                notes: vec![
                    note(item("nas", 6), crate::edit::NoteField::Set(NOW + 60)),
                    note(item("www", 99), keep()),
                ],
                ..Lists::default()
            },
            EditRefusal::Absent {
                line: line(EditList::Notes, 1),
            },
        ),
        (
            "expiry-off before expiry-time",
            zone(),
            Lists {
                notes: vec![note(item("nas", 6), crate::edit::NoteField::Set(NOW))],
                ..Lists::default()
            },
            EditRefusal::ExpiryOff {
                line: line(EditList::Notes, 0),
            },
        ),
        (
            "expiry-time before last-apex-ns",
            keyed(),
            Lists {
                remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
                notes: vec![note(item("nas", 6), crate::edit::NoteField::Set(NOW))],
                ..Lists::default()
            },
            EditRefusal::ExpiryTime {
                line: line(EditList::Notes, 0),
            },
        ),
        (
            "last-apex-ns before apex-ns-expiry",
            keyed(),
            Lists {
                remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
                notes: vec![note(item("nas", 6), crate::edit::NoteField::Set(NOW + 60))],
                ..Lists::default()
            },
            EditRefusal::LastApexNs,
        ),
    ];
    for (pair, zone, lists, refusal) in cases {
        let edited = zone.edit(
            &Edit::new(lists).unwrap(),
            SerialScheme::Increment,
            AddLifetimes::new(ttl(300)),
            SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(NOW),
        );
        let Err(EditError::Refused(refused)) = edited else {
            panic!("{pair}: {edited:?}");
        };
        assert_eq!(refused, refusal, "{pair}");
    }
}

/// Records of `sizes` octets of data each, as adds of a type of private use, at names of their own.
fn blobs(sizes: &[usize]) -> Lists {
    adding(
        sizes
            .iter()
            .enumerate()
            .map(|(at, size)| {
                let data = vec![7u8; *size];
                let rdata = dns_proto::UnknownRdata::new(RecordType::new(65_280), &data)
                    .unwrap()
                    .into_owned();
                at_item(&format!("blob{at}"), RData::Unknown(rdata))
            })
            .collect(),
    )
}

/// A frame of exactly [`MAX_CHANGE_OCTETS`] octets fits, and one octet more is refused with the
/// octets that it takes. The test measures the frame of a first change below the cap, and grows the
/// data of its last record by the octets left.
#[test]
fn a_frame_of_exactly_the_cap_fits() {
    let mut sizes = vec![60_000; 17];
    sizes.push(1_000);
    let Edited::Applied { applied, .. } = edit_on(&zone(), blobs(&sizes)).unwrap() else {
        panic!("unchanged");
    };
    let mut frame = Vec::new();
    Transaction::change(
        0,
        (Serial::new(1), Serial::new(2)),
        0,
        [0; 16],
        &applied.change,
    )
    .unwrap()
    .write(&mut frame)
    .unwrap();
    let left = MAX_CHANGE_OCTETS - frame.len();
    let last = sizes.len() - 1;
    sizes[last] += left;
    assert!(matches!(
        edit_on(&zone(), blobs(&sizes)),
        Ok(Edited::Applied { .. })
    ));
    sizes[last] += 1;
    let refused = edit_on(&zone(), blobs(&sizes)).unwrap_err();
    assert_eq!(
        refused,
        EditError::Refused(EditRefusal::ChangeTooLarge {
            records: 20,
            octets: Some(MAX_CHANGE_OCTETS + 1)
        })
    );
    // The text names the cap of octets that it passed, and not the cap of records.
    let EditError::Refused(refusal) = refused else {
        panic!("a refusal");
    };
    assert_eq!(
        refusal.to_string(),
        "the change takes 1048577 octets in the journal, and one change takes 1048576 at most. \
         Send the changes of many sets in more requests. A set_ttl of a set of more than about \
         5,000 records cannot be split: freeze the zone, edit its file, and thaw it"
    );
}

/// A turn on of a CNAME, a DNAME or a WKS record that replaces a served record of its set is
/// `replaces-record`, at the planner alone, with the owner in any case. A turn on acts where the
/// served record goes in the same request, an add beside a record held off acts, because a record
/// held off is not served, and a WKS record of another address replaces nothing.
#[test]
fn a_turn_on_that_replaces_a_served_record_is_refused() {
    let zone = matrix();
    let planned = |lists: Lists| {
        plan(
            &zone,
            &Edit::new(lists).unwrap(),
            AddLifetimes::new(ttl(300)),
            SystemTime::UNIX_EPOCH,
        )
    };
    let on = |item: Item| Lists {
        turn_on: vec![sent(item)],
        ..Lists::default()
    };
    let turn_on0 = line(EditList::TurnOn, 0);
    for item in [
        at_item("alias", RData::Cname(name("ns.sub.home.arpa"))),
        Item::new(
            name("ALIAS.home.arpa"),
            RData::Cname(name("ns.sub.home.arpa")),
        ),
        at_item("map", RData::Dname(name("example.com"))),
        at_item("svc", wks(6, 0x0c)),
    ] {
        assert_eq!(
            planned(on(item)).unwrap_err(),
            EditRefusal::ReplacesRecord { line: turn_on0 }
        );
    }
    let served_alias = || at_item("alias", RData::Cname(name("host.home.arpa")));
    for lists in [
        Lists {
            remove: vec![sent(served_alias())],
            ..on(at_item("alias", RData::Cname(name("ns.sub.home.arpa"))))
        },
        Lists {
            turn_off: vec![sent(served_alias())],
            ..on(at_item("alias", RData::Cname(name("ns.sub.home.arpa"))))
        },
    ] {
        let plan = planned(lists).unwrap();
        assert!(
            plan.outcomes
                .lines()
                .iter()
                .all(|(_, outcome)| *outcome == Outcome::Acted)
        );
    }
    let other_address = {
        let data = [192, 0, 2, 2, 6, 0x40];
        RData::Unknown(
            dns_proto::UnknownRdata::new(RecordType::new(11), &data)
                .unwrap()
                .into_owned(),
        )
    };
    let plan = planned(on(at_item("svc", other_address))).unwrap();
    assert_eq!(
        outcomes(&plan.outcomes),
        [(EditList::TurnOn, Outcome::Acted)]
    );
    let beside_off = planned(adding(vec![at_item(
        "lone",
        RData::Cname(name("ns.home.arpa")),
    )]))
    .unwrap();
    assert_eq!(
        outcomes(&beside_off.outcomes),
        [(EditList::Add, Outcome::Acted)]
    );
}
