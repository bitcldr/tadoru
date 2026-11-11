//! The list `replace` of a record change (ADR-334 point 8, task 12a of
//! `11-console-parity/01-zone-editing.md`): what a replace takes, what it keeps, the lifetime of a
//! replaced set, and its refusals.

use super::*;

use crate::edit::Replace;

/// The zone of [`ZONE`] with a third address at `www`, so its set at 600 is `.10`, `.11`, `.13`.
fn three() -> Zone {
    let text = format!("{ZONE}www 600 IN A 192.0.2.11\n");
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap()
}

/// A replace of the address set of `owner` in home.arpa.
fn replace(owner: &str) -> Replace {
    Replace {
        owner: name(&format!("{owner}.home.arpa")),
        rtype: RecordType::A,
    }
}

/// The result of `lists` on `zone`, with `default` for a new set and 7200 for a new NS set.
fn on(zone: &Zone, lists: Lists, default: u32) -> Result<Edited, EditError> {
    zone.edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        AddLifetimes::new(ttl(default)).with_ns(ttl(7200)),
        SystemTime::UNIX_EPOCH,
    )
}

fn applied_on(zone: &Zone, lists: Lists, default: u32) -> (Zone, Outcomes, crate::Change) {
    match on(zone, lists, default).unwrap() {
        Edited::Applied { applied, outcomes } => (applied.zone, outcomes, applied.change),
        Edited::Unchanged { .. } => panic!("unchanged"),
    }
}

/// The records turned off of `zone` at `owner`, by identity, sorted.
fn off_at(zone: &Zone, owner: &str) -> Vec<Identity> {
    let owner = name(&format!("{owner}.home.arpa"));
    let mut found: Vec<Identity> = zone
        .turned_off()
        .iter()
        .filter(|record| record.name == owner)
        .map(identity)
        .collect();
    found.sort();
    found
}

/// "Replace the records": a set of three, two adds and a replace of the set. The zone serves the
/// two, the third is gone, and the set has the lifetime of the adds, the record that stays
/// included. Break: keep each served record that no line names (take nothing in `plan`).
#[test]
fn a_replace_takes_each_served_record_that_no_line_names() {
    let lists = Lists {
        add: vec![add("www", 10, Some(300)), add("www", 20, Some(300))],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let (after, outcomes_of, change) = applied_on(&three(), lists, 3600);
    assert_eq!(
        at(&after, "www"),
        ids(&[a("www", 10, 300), a("www", 20, 300)])
    );
    // The two records that no line names leave as removals of the change.
    let removed: Vec<Identity> = ids(&change.removed)
        .into_iter()
        .filter(|id| id.1 == RecordType::A.value())
        .collect();
    assert!(
        removed.contains(&identity(&a("www", 11, 600))),
        "{removed:?}"
    );
    assert!(
        removed.contains(&identity(&a("www", 13, 600))),
        "{removed:?}"
    );
    use EditList::{Add as A, Replace as P};
    use Outcome::{Acted, InEffect};
    assert_eq!(
        outcomes(&outcomes_of),
        [(A, InEffect), (A, Acted), (P, Acted)]
    );
    // The same request again is in effect, every line of it.
    let again = Lists {
        add: vec![add("www", 10, Some(300)), add("www", 20, Some(300))],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let Ok(Edited::Unchanged {
        outcomes: again, ..
    }) = on(&after, again, 3600)
    else {
        panic!("the same request again");
    };
    assert!(again.unchanged());
}

/// A replace whose set holds no record that no line names, at the lifetime that the request leaves
/// it, is in effect, as is a replace of a set that the zone does not hold. Break: make a replace
/// act always.
#[test]
fn a_replace_with_nothing_to_take_is_in_effect() {
    let named = Lists {
        add: vec![add("www", 10, None), add("www", 13, None)],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let none = Lists {
        replace: vec![replace("none")],
        ..Lists::default()
    };
    for lists in [named, none] {
        let Ok(Edited::Unchanged { outcomes, serial }) = on(&zone(), lists, 3600) else {
            panic!("unchanged");
        };
        assert!(outcomes.unchanged());
        assert_eq!(serial, 1);
    }
    // The control: the same replace with one of the two left out takes it.
    let one = Lists {
        add: vec![add("www", 10, None)],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), one, 3600);
    assert_eq!(at(&after, "www"), ids(&[a("www", 10, 600)]));
}

/// A replace keeps the records of its set that the zone holds off. A `remove` takes one, and a
/// `turn_on` brings one back at the lifetime of the set. Break: take the records off with the
/// served ones.
#[test]
fn a_replaced_set_keeps_its_records_turned_off() {
    // `nas` serves `.6` at 300, and holds `NAS .5` at 900 and `nas .8` at 60 off.
    let lists = Lists {
        add: vec![add("nas", 7, None)],
        replace: vec![replace("nas")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), lists, 3600);
    assert_eq!(at(&after, "nas"), ids(&[a("nas", 7, 300)]));
    let mut kept = a("nas", 5, 900);
    kept.name = name("NAS.home.arpa");
    let mut both = vec![identity(&kept), identity(&a("nas", 8, 60))];
    both.sort();
    assert_eq!(off_at(&after, "nas"), both);
    let lists = Lists {
        add: vec![add("nas", 7, None)],
        remove: vec![sent(item("nas", 8))],
        turn_on: vec![sent(item("nas", 5))],
        replace: vec![replace("nas")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), lists, 3600);
    let mut on = a("nas", 5, 300);
    on.name = name("NAS.home.arpa");
    assert_eq!(at(&after, "nas"), ids(&[on, a("nas", 7, 300)]));
    assert_eq!(off_at(&after, "nas"), Vec::<Identity>::new());
}

/// Level 1: the `set_ttl` item of a replaced set. Level 3: the lifetime served, where no add
/// states one. Break: give a replaced set the lifetime served first.
#[test]
fn a_replaced_set_takes_its_set_ttl_else_the_lifetime_served() {
    let lists = Lists {
        add: vec![add("www", 10, None)],
        set_ttl: vec![set_ttl("www", 60)],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let (after, outcomes_of, _) = applied_on(&zone(), lists, 3600);
    assert_eq!(at(&after, "www"), ids(&[a("www", 10, 60)]));
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Add, Outcome::InEffect),
            (EditList::SetTtl, Outcome::Acted),
            (EditList::Replace, Outcome::Acted),
        ]
    );
    let lists = Lists {
        add: vec![add("www", 14, None)],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), lists, 3600);
    assert_eq!(at(&after, "www"), ids(&[a("www", 14, 600)]));
}

/// Level 2, decision 479: an add that states a lifetime sets the lifetime of the replaced set. The
/// replace acts and retimes the set where every record stays, and each add stays in effect.
/// Without the replace, the same add is `lifetime-differs`. Break: leave the replace in effect
/// where it takes nothing.
#[test]
fn a_replace_whose_records_all_stay_retimes_its_set() {
    let lists = || Lists {
        add: vec![add("www", 10, Some(300)), add("www", 13, None)],
        replace: vec![replace("www")],
        ..Lists::default()
    };
    let (after, outcomes_of, change) = applied_on(&zone(), lists(), 3600);
    assert_eq!(
        at(&after, "www"),
        ids(&[a("www", 10, 300), a("www", 13, 300)])
    );
    assert!(
        after
            .holds()
            .filter(|record| record.name == name("www.home.arpa"))
            .all(|record| record.ttl == ttl(300)),
        "the set at its new lifetime"
    );
    assert_eq!(
        outcomes(&outcomes_of),
        [
            (EditList::Add, Outcome::InEffect),
            (EditList::Add, Outcome::InEffect),
            (EditList::Replace, Outcome::Acted),
        ]
    );
    assert_eq!(after.soa().serial, 2, "the retime moves the serial");
    assert!(!change.added.is_empty());
    // The same request again is in effect.
    let Ok(Edited::Unchanged { .. }) = on(&after, lists(), 3600) else {
        panic!("the same request again");
    };
    let plain = Lists {
        add: vec![add("www", 10, Some(300))],
        ..Lists::default()
    };
    assert!(matches!(
        on(&zone(), plain, 3600),
        Err(EditError::Refused(EditRefusal::LifetimeDiffers { line: at })) if at == line(EditList::Add, 0)
    ));
}

/// Level 4: a replaced set that the zone does not serve takes the default of its type, `ns` for an
/// NS set. Q2: a turn on in a replaced set states no lifetime, so two records off at 300 and 600
/// come on at the default, where without the replace they are `two-lifetimes`. Break: let a turn
/// on state the lifetime of a replaced set.
#[test]
fn a_new_replaced_set_takes_the_default_and_a_turn_on_states_none() {
    let lists = Lists {
        add: vec![add("new", 30, None)],
        replace: vec![replace("new")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), lists, 3600);
    assert_eq!(at(&after, "new"), ids(&[a("new", 30, 3600)]));
    let delegation = Item::new(name("deleg.home.arpa"), RData::Ns(name("ns.example.net")));
    let lists = Lists {
        add: vec![Sent {
            item: Add {
                item: delegation.clone(),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        replace: vec![Replace {
            owner: name("deleg.home.arpa"),
            rtype: RecordType::NS,
        }],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), lists, 3600);
    let served: Vec<u32> = after
        .holds()
        .filter(|record| record.name == name("deleg.home.arpa"))
        .map(|record| record.ttl.seconds())
        .collect();
    assert_eq!(served, [7200]);
    let two = || vec![sent(item("m", 21)), sent(item("m", 22))];
    let replaced = Lists {
        turn_on: two(),
        replace: vec![replace("m")],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), replaced, 3600);
    assert_eq!(at(&after, "m"), ids(&[a("m", 21, 3600), a("m", 22, 3600)]));
    let plain = Lists {
        turn_on: two(),
        ..Lists::default()
    };
    assert!(matches!(
        on(&zone(), plain, 3600),
        Err(EditError::Refused(EditRefusal::TwoLifetimes { line: at })) if at == line(EditList::TurnOn, 1)
    ));
}

/// The refusals of a replace under the lock, each with its line where it has one. Break, one at a
/// time: count no record that a replace takes in `ends`, and leave it out of `gone`.
#[test]
fn a_replace_meets_the_rules_of_a_removal() {
    let outside = Lists {
        replace: vec![Replace {
            owner: name("www.example.org"),
            rtype: RecordType::A,
        }],
        ..Lists::default()
    };
    assert_eq!(
        refused(outside),
        EditRefusal::OutsideZone {
            line: line(EditList::Replace, 0)
        }
    );
    let apex = || Replace {
        owner: name("home.arpa"),
        rtype: RecordType::NS,
    };
    let emptied = Lists {
        replace: vec![apex()],
        ..Lists::default()
    };
    assert_eq!(refused(emptied), EditRefusal::LastApexNs);
    // The control: an NS record added with it is the set that stays, and the old two leave.
    let swapped = Lists {
        add: vec![Sent {
            item: Add {
                item: ns_item("ns9"),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        replace: vec![apex()],
        ..Lists::default()
    };
    let (after, _, _) = applied_on(&zone(), swapped, 3600);
    let ns: Vec<Identity> = after
        .holds()
        .filter(|record| record.name == name("home.arpa") && record.record_type() == RecordType::NS)
        .map(identity)
        .collect();
    let mut wanted = a("ns9", 1, 300);
    wanted.name = name("home.arpa");
    wanted.rdata = RData::Ns(name("ns9.home.arpa"));
    assert_eq!(ns, [identity(&wanted)]);
    // A set_ttl item of a set that the replace empties is `absent`.
    let empty = Lists {
        set_ttl: vec![set_ttl("nas", 60)],
        replace: vec![replace("nas")],
        ..Lists::default()
    };
    assert_eq!(
        refused(empty),
        EditRefusal::Absent {
            line: line(EditList::SetTtl, 0)
        }
    );
}

/// An add of a CNAME that replaces the served CNAME of its name is `replaces-record`, and passes
/// where a replace of the CNAME set takes the old one. Break: leave the records of a replace out of
/// `gone`.
#[test]
fn a_replace_of_a_cname_set_lets_an_add_take_its_place() {
    let cname = || at_item("alias", RData::Cname(name("ns.home.arpa")));
    assert_eq!(
        matrix_refusal(adding(vec![cname()])),
        EditRefusal::ReplacesRecord {
            line: line(EditList::Add, 0)
        }
    );
    let lists = Lists {
        replace: vec![Replace {
            owner: name("alias.home.arpa"),
            rtype: RecordType::CNAME,
        }],
        ..adding(vec![cname()])
    };
    let Ok(Edited::Applied { applied, .. }) = edit_matrix(lists) else {
        panic!("the replace takes the CNAME");
    };
    let at_alias: Vec<RData<'static>> = applied
        .zone
        .holds()
        .filter(|record| record.name == name("alias.home.arpa"))
        .map(|record| record.rdata.clone())
        .collect();
    assert_eq!(at_alias, [RData::Cname(name("ns.home.arpa"))]);
}
