//! The refusal `apex-ns-expiry` of a record change (ADR-334 point 5, task 11 of
//! `11-console-parity/01-zone-editing.md`). The zone of these tests is [`ZONE`] with the key
//! `record_expiry`, its NS `ns` with an expiry time, so `ns2` is the last NS record of the apex
//! without one. `ns3` is turned off with no time, or with one where the test says so.

use super::*;

use crate::Files;

/// The zone of [`ZONE`] with the mark `;expires=` on `ns`, and on the record `ns3` turned off
/// where `off_timed` says so, read with `record_expiry` where `keyed` says so.
fn timed(keyed: bool, off_timed: bool) -> Zone {
    let mut text = ZONE.replacen(
        "@ IN NS ns\n",
        "@ IN NS ns ;expires=2027-01-15T08:00:00Z\n",
        1,
    );
    if off_timed {
        text = text.replacen(
            ";off @ IN NS ns3\n",
            ";off @ IN NS ns3 ;expires=2027-01-15T08:00:00Z\n",
            1,
        );
    }
    let files = Files::one(&text).with_record_expiry(keyed);
    Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap()
}

/// The result of `lists` on `zone`.
fn edited(zone: &Zone, lists: Lists) -> Result<Edited, EditError> {
    zone.edit(
        &Edit::new(lists).unwrap(),
        SerialScheme::Increment,
        AddLifetimes::new(ttl(3600)),
        SystemTime::UNIX_EPOCH,
    )
}

/// The refusal of `lists` on `zone`, which the planner gives itself, before the engine, whose
/// refusal of the zone after is a guard of the same rule.
fn refusal(zone: &Zone, lists: Lists) -> EditRefusal {
    let planned = plan(
        zone,
        &Edit::new(lists.clone()).unwrap(),
        AddLifetimes::new(ttl(3600)),
        SystemTime::UNIX_EPOCH,
    );
    match edited(zone, lists) {
        Err(EditError::Refused(refusal)) => {
            assert_eq!(
                planned.err(),
                Some(refusal.clone()),
                "the planner refuses it"
            );
            refusal
        }
        other => panic!("{other:?}"),
    }
}

/// The add of the NS record of the apex that names `server`, with no lifetime of its own.
fn add_ns(server: &str) -> Sent<Add> {
    Sent {
        item: Add {
            item: ns_item(server),
            lifetime: None,
        },
        text: String::from("a line"),
    }
}

/// A removal or a turn off of `ns2` is `apex-ns-expiry`, which names no line. Break: take the
/// check out of `plan`.
#[test]
fn a_change_that_takes_the_last_ns_without_a_time_is_refused() {
    let zone = timed(true, false);
    let removed = Lists {
        remove: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    let refused = refusal(&zone, removed);
    assert_eq!(refused, EditRefusal::ApexNsExpiry { line: None });
    assert_eq!((refused.rule(), refused.line()), ("apex-ns-expiry", None));
    let off = Lists {
        turn_off: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert_eq!(
        refusal(&zone, off),
        EditRefusal::ApexNsExpiry { line: None }
    );
}

/// The rule of the last NS of all comes first: a request that removes both NS records of the apex
/// is `last-apex-ns`. Break: check the expiry times before the size of the set.
#[test]
fn the_last_ns_of_all_comes_first() {
    let zone = timed(true, false);
    let both = Lists {
        remove: vec![sent(ns_item("ns")), sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert_eq!(refusal(&zone, both), EditRefusal::LastApexNs);
}

/// An add of a new NS of the apex, which has no notes, keeps the rule, so the removal of `ns2`
/// beside it applies. A turn on of `ns3`, which has no time, does too. Break: count every record
/// that the request leaves as timed.
#[test]
fn a_new_ns_or_one_turned_on_without_a_time_keeps_the_rule() {
    let zone = timed(true, false);
    let added = Lists {
        add: vec![add_ns("ns.sub")],
        remove: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert!(matches!(edited(&zone, added), Ok(Edited::Applied { .. })));
    let turned_on = Lists {
        remove: vec![sent(ns_item("ns2"))],
        turn_on: vec![sent(ns_item("ns3"))],
        ..Lists::default()
    };
    let Ok(Edited::Applied { applied, .. }) = edited(&zone, turned_on) else {
        panic!("applied");
    };
    let apex_ns: Vec<String> = applied
        .zone
        .holds()
        .filter(|record| record.name == name("home.arpa") && record.record_type() == RecordType::NS)
        .map(|record| record.rdata.to_string())
        .collect();
    assert_eq!(apex_ns.len(), 2, "{apex_ns:?}");
}

/// A turn on of `ns3` turned off with an expiry time keeps its time (decision 6), so the removal
/// of `ns2` beside it is refused. Break: count the records turned on as without a time.
#[test]
fn a_ns_turned_on_with_a_time_does_not_keep_the_rule() {
    let zone = timed(true, true);
    let turned_on = Lists {
        remove: vec![sent(ns_item("ns2"))],
        turn_on: vec![sent(ns_item("ns3"))],
        ..Lists::default()
    };
    assert_eq!(
        refusal(&zone, turned_on),
        EditRefusal::ApexNsExpiry { line: None }
    );
}

/// The control: the same zone read without the key holds no expiry time, so the removal of `ns2`
/// applies. Break: read the marks of the comments in `keeps_untimed_apex_ns`.
#[test]
fn without_the_key_the_removal_applies() {
    let zone = timed(false, false);
    let removed = Lists {
        remove: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert!(matches!(edited(&zone, removed), Ok(Edited::Applied { .. })));
}

/// The rule is the last rule of the planner, so it answers before a rule of the engine: a removal
/// of `ns2` beside an add of a CNAME at `www`, which holds an address, is `apex-ns-expiry`, and the
/// same request without the key is `cname-beside-data` (review NE-A-002). Break: judge the rule
/// after the engine, on the zone after alone.
#[test]
fn the_rule_answers_before_the_rules_of_the_engine() {
    let lists = || Lists {
        add: vec![Sent {
            item: Add {
                item: Item::new(name("www.home.arpa"), RData::Cname(name("nas.home.arpa"))),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        remove: vec![sent(ns_item("ns2"))],
        ..Lists::default()
    };
    assert_eq!(
        refusal(&timed(true, false), lists()),
        EditRefusal::ApexNsExpiry { line: None }
    );
    let plain = edited(&timed(false, false), lists());
    assert!(
        matches!(
            plain,
            Err(EditError::Refused(EditRefusal::CnameBesideData { .. }))
        ),
        "{plain:?}"
    );
}

/// The control of the order: with `ns2` kept, the add of a CNAME at `www`, which holds an
/// address, is `cname-beside-data` in the zone with the key too, and the planner passes it (review
/// NE-C2-001). Break: refuse every request with an add of a CNAME in `keeps_untimed_apex_ns`.
#[test]
fn a_request_that_keeps_the_ns_meets_the_rules_of_the_engine() {
    let zone = timed(true, false);
    let lists = Lists {
        add: vec![Sent {
            item: Add {
                item: Item::new(name("www.home.arpa"), RData::Cname(name("nas.home.arpa"))),
                lifetime: None,
            },
            text: String::from("a line"),
        }],
        ..Lists::default()
    };
    assert!(
        plan(
            &zone,
            &Edit::new(lists.clone()).unwrap(),
            AddLifetimes::new(ttl(3600)),
            SystemTime::UNIX_EPOCH,
        )
        .is_ok()
    );
    let refused = edited(&zone, lists);
    assert!(
        matches!(
            refused,
            Err(EditError::Refused(EditRefusal::CnameBesideData { .. }))
        ),
        "{refused:?}"
    );
}
