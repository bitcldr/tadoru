use super::*;

use crate::edit::EditList;

use crate::edit::record_octets;
use crate::journal::{Addition, Removal};
use crate::update::{Identity, identity};
use crate::{Files, ZoneId};

const ZONE: &str = "$TTL 300
@ IN SOA ns admin 1 3600 600 604800 300
@ IN NS ns
@ IN NS ns2
ns IN A 192.0.2.1
ns2 IN A 192.0.2.2
ns3 IN A 192.0.2.3
nsb IN A 192.0.2.4
two 600 IN A 192.0.2.13
two 600 IN A 192.0.2.10
www 600 IN A 192.0.2.10
www 600 IN A 192.0.2.13
Mixed 600 IN A 192.0.2.12
alias IN CNAME www
;off NAS 900 IN A 192.0.2.5
;off alias IN A 192.0.2.7
;off gone IN A 192.0.2.9
;off @ IN NS ns3
";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn zone() -> Zone {
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), ZONE).unwrap()
}

/// The one record of `line`, read in a zone at home.arpa with `$TTL 300`.
fn record(line: &str) -> Record<'static> {
    let text = format!("$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n{line}\n");
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let mut records: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| !matches!(record.record_type(), RecordType::SOA | RecordType::NS))
        .cloned()
        .collect();
    assert_eq!(records.len(), 1, "{line}");
    records.remove(0)
}

/// The NS record of the apex that names `server`, at 300 seconds.
fn apex_ns(server: &str) -> Record<'static> {
    Record::new(
        name("home.arpa"),
        dns_proto::Class::IN,
        ttl(300),
        dns_proto::RData::Ns(name(&format!("{server}.home.arpa"))),
    )
}

fn ns_item(server: &str) -> Item {
    let record = apex_ns(server);
    Item::new(record.name, record.rdata)
}

fn item(line: &str) -> Item {
    let record = record(line);
    Item::new(record.name, record.rdata)
}

fn ttl(seconds: u32) -> Ttl {
    Ttl::new(seconds).unwrap()
}

/// The steps of `acts`, each the line of its index in a list of its own kind.
fn steps(acts: Vec<Act>) -> Steps {
    let placed = acts
        .into_iter()
        .enumerate()
        .map(|(at, act)| {
            let list = match &act {
                Act::Add(_) => EditList::Add,
                Act::Remove(_) => EditList::Remove,
                Act::TurnOff(_) => EditList::TurnOff,
                Act::TurnOn(..) => EditList::TurnOn,
                Act::SetTtl(..) => EditList::SetTtl,
            };
            Step {
                line: EditLine::new(list, at),
                octets: vec![u8::try_from(at).unwrap()],
                act,
            }
        })
        .collect();
    Steps::new(placed, &name("home.arpa"))
}

fn apply(zone: &Zone, acts: Vec<Act>) -> Result<Applied, EditError> {
    zone.apply_steps(
        &steps(acts),
        SerialScheme::Increment,
        SystemTime::UNIX_EPOCH,
    )
}

fn sorted(records: impl Iterator<Item = Identity>) -> Vec<Identity> {
    let mut all: Vec<Identity> = records.collect();
    all.sort();
    all
}

/// The transaction of `applied` from `before`, and a check that its replay onto `before` gives the
/// zone after: the same records, the same records turned off in order, and the same serial.
fn replays(before: &Zone, applied: &Applied) -> Transaction {
    let transaction = Transaction::change(
        1,
        (before.soa().serial, applied.zone.soa().serial),
        0,
        [0; 16],
        &applied.change,
    );
    let replayed = before.replay(&transaction).unwrap();
    assert_eq!(
        sorted(replayed.holds().map(identity)),
        sorted(applied.zone.holds().map(identity))
    );
    let off = |zone: &Zone| -> Vec<Identity> { zone.turned_off().iter().map(identity).collect() };
    assert_eq!(off(&replayed), off(&applied.zone));
    assert_eq!(replayed.soa().serial, applied.zone.soa().serial);
    transaction
}

#[test]
fn a_deletion_while_off_alone_moves_the_serial() {
    let before = zone();
    let applied = apply(&before, vec![Act::Remove(item("gone IN A 192.0.2.9"))]).unwrap();
    assert_eq!(applied.zone.soa().serial, 2);
    assert_eq!(
        applied
            .change
            .off_removed
            .iter()
            .map(identity)
            .collect::<Vec<_>>(),
        [identity(&record("gone IN A 192.0.2.9"))]
    );
    let transaction = replays(&before, &applied);
    let gone = transaction
        .removed
        .iter()
        .find(|removed| removed.record.name == name("gone.home.arpa"))
        .unwrap();
    assert_eq!(gone.how, Removal::DeletedWhileOff);
    assert_eq!(applied.zone.turned_off().len(), 3);
}

#[test]
fn a_turned_off_record_keeps_its_case_and_its_lifetime() {
    let before = zone();
    let applied = apply(&before, vec![Act::TurnOff(item("mixed IN A 192.0.2.12"))]).unwrap();
    let written = identity(&record("Mixed 600 IN A 192.0.2.12"));
    assert_eq!(
        applied
            .change
            .off_added
            .iter()
            .map(identity)
            .collect::<Vec<_>>(),
        std::slice::from_ref(&written)
    );
    let transaction = replays(&before, &applied);
    let off = transaction
        .removed
        .iter()
        .find(|removed| identity(&removed.record) == written)
        .unwrap();
    assert_eq!(off.how, Removal::TurnedOff);
}

#[test]
fn a_turn_on_takes_the_case_of_its_off_line_at_the_lifetime_given() {
    let before = zone();
    let applied = apply(
        &before,
        vec![Act::TurnOn(item("nas IN A 192.0.2.5"), ttl(600))],
    )
    .unwrap();
    let served = identity(&record("NAS 600 IN A 192.0.2.5"));
    assert!(
        applied
            .change
            .added
            .iter()
            .any(|record| identity(record) == served)
    );
    assert_eq!(
        applied
            .change
            .off_removed
            .iter()
            .map(identity)
            .collect::<Vec<_>>(),
        [identity(&record("NAS 900 IN A 192.0.2.5"))]
    );
    let transaction = replays(&before, &applied);
    let on = transaction
        .added
        .iter()
        .find(|added| identity(&added.record) == served)
        .unwrap();
    assert_eq!(on.how, Addition::TurnedOn);
}

#[test]
fn data_that_a_turn_on_brings_to_a_cname_names_the_line() {
    let refused = apply(
        &zone(),
        vec![Act::TurnOn(item("alias IN A 192.0.2.7"), ttl(300))],
    );
    assert_eq!(
        refused.unwrap_err(),
        EditError::Refused(EditRefusal::DataAtCname {
            line: EditLine::new(EditList::TurnOn, 0)
        })
    );
}

#[test]
fn a_set_ttl_retimes_its_set_alone() {
    let before = zone();
    let applied = apply(
        &before,
        vec![Act::SetTtl(name("www.home.arpa"), RecordType::A, ttl(60))],
    )
    .unwrap();
    let retimed: Vec<Identity> = applied
        .zone
        .holds()
        .filter(|record| record.name == name("www.home.arpa"))
        .map(identity)
        .collect();
    assert_eq!(
        sorted(retimed.into_iter()),
        sorted(
            [
                record("www 60 IN A 192.0.2.10"),
                record("www 60 IN A 192.0.2.13")
            ]
            .iter()
            .map(identity)
        )
    );
    // Two records out and in, and the SOA.
    assert_eq!(
        (applied.change.removed.len(), applied.change.added.len()),
        (3, 3)
    );
    replays(&before, &applied);
}

#[test]
fn the_apex_takes_its_new_ns_records_before_its_last_one_goes() {
    let before = zone();
    let applied = apply(
        &before,
        vec![
            Act::Remove(ns_item("ns")),
            Act::Remove(ns_item("ns2")),
            Act::Add(apex_ns("nsb")),
        ],
    )
    .unwrap();
    let ns: Vec<Identity> = applied
        .zone
        .holds()
        .filter(|record| record.record_type() == RecordType::NS)
        .map(identity)
        .collect();
    assert_eq!(ns, [identity(&apex_ns("nsb"))]);
    replays(&before, &applied);
}

#[test]
fn the_guards_of_the_working_sets_refuse_what_the_planner_keeps_out() {
    let before = zone();
    // A CNAME that replaces the CNAME of its name.
    assert_eq!(
        apply(&before, vec![Act::Add(record("alias IN CNAME ns"))]).unwrap_err(),
        EditError::Unreplayable {
            name: name("alias.home.arpa"),
            rtype: RecordType::CNAME
        }
    );
    // The last NS record of the apex.
    assert_eq!(
        apply(
            &before,
            vec![Act::Remove(ns_item("ns")), Act::Remove(ns_item("ns2"))]
        )
        .unwrap_err(),
        EditError::Unreplayable {
            name: name("home.arpa"),
            rtype: RecordType::NS
        }
    );
    // A turn on of a record that is served, not off.
    assert_eq!(
        apply(
            &before,
            vec![Act::TurnOn(item("www IN A 192.0.2.10"), ttl(600))]
        )
        .unwrap_err(),
        EditError::Unreplayable {
            name: name("www.home.arpa"),
            rtype: RecordType::A
        }
    );
}

#[test]
fn a_split_zone_or_a_stopped_one_takes_no_edit() {
    let text = format!("{ZONE}$INCLUDE more.zone\n");
    let mut files = Files::one(&text);
    files.insert("more.zone", "printer IN A 192.168.1.9\n");
    let split =
        Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap();
    let add = || vec![Act::Add(record("laptop IN A 192.0.2.40"))];
    assert_eq!(
        apply(&split, add()).unwrap_err(),
        EditError::Refused(EditRefusal::Kind)
    );
    let stopped = zone().with_stopped(std::sync::Arc::from("behind its journal"));
    assert_eq!(
        apply(&stopped, add()).unwrap_err(),
        EditError::NotEditable(NotEditable::Stopped)
    );
    let applied = apply(&zone(), add()).unwrap();
    assert_eq!(applied.zone.soa().serial, 2);
    assert!(
        applied
            .zone
            .holds()
            .any(|held| identity(held) == identity(&record("laptop IN A 192.0.2.40")))
    );
    // A zone both split and stopped is `kind`, as ADR-095 Decision 5 answers it first.
    assert_eq!(
        apply(
            &split.with_stopped(std::sync::Arc::from("behind its journal")),
            add()
        )
        .unwrap_err(),
        EditError::Refused(EditRefusal::Kind)
    );
}

/// The steps of `acts` in the order given, with the octets of Decision 4 of each line: a record
/// with no lifetime stated.
fn sent_steps(acts: Vec<Act>) -> Steps {
    let mut counts = [0usize; 5];
    let placed = acts
        .into_iter()
        .map(|act| {
            let (list, octets) = match &act {
                Act::Add(record) => (EditList::Add, record_octets(&item_of(record), None)),
                Act::Remove(item) => (EditList::Remove, record_octets(item, None)),
                Act::TurnOff(item) => (EditList::TurnOff, record_octets(item, None)),
                Act::TurnOn(item, _) => (EditList::TurnOn, record_octets(item, None)),
                Act::SetTtl(..) => (EditList::SetTtl, Vec::new()),
            };
            let at = EditList::ALL.iter().position(|each| *each == list).unwrap();
            counts[at] += 1;
            Step {
                line: EditLine::new(list, counts[at] - 1),
                octets,
                act,
            }
        })
        .collect();
    Steps::new(placed, &name("home.arpa"))
}

fn item_of(record: &Record<'static>) -> Item {
    Item::new(record.name.clone(), record.rdata.clone())
}

/// The first step holds the adds and the turns on of NS records at the apex, and runs in the
/// order of their octets, not of their lists: the turn on of `ns3` comes before the add of `nsb`,
/// in the change, in the journal and in the zone. Both NS records of the apex go in the same
/// request. Review found the add first (RZ1-001, RZN1-001).
#[test]
fn the_first_step_runs_in_the_order_of_the_octets() {
    let before = zone();
    let steps = sent_steps(vec![
        Act::Remove(ns_item("ns")),
        Act::Remove(ns_item("ns2")),
        Act::Add(apex_ns("nsb")),
        Act::TurnOn(ns_item("ns3"), ttl(300)),
    ]);
    let applied = before
        .apply_steps(&steps, SerialScheme::Increment, SystemTime::UNIX_EPOCH)
        .unwrap();
    let want = [identity(&apex_ns("ns3")), identity(&apex_ns("nsb"))];
    let ns_of = |records: &mut dyn Iterator<Item = &Record<'static>>| -> Vec<Identity> {
        records
            .filter(|record| record.record_type() == RecordType::NS)
            .map(identity)
            .collect()
    };
    assert_eq!(ns_of(&mut applied.change.added.iter()), want);
    assert_eq!(ns_of(&mut applied.zone.holds()), want);
    let transaction = replays(&before, &applied);
    assert_eq!(
        ns_of(&mut transaction.added.iter().map(|added| &added.record)),
        want
    );
}

/// Records turned off join the list in the order of their octets, whatever the order of the
/// zone. The set holds `two .13` before `two .10`, and the list after ends with `.10`, then `.13`,
/// written here by hand rather than read back from a replay (RZ1-002).
#[test]
fn turned_off_records_join_the_list_in_the_order_of_their_octets() {
    let before = zone();
    let steps = sent_steps(vec![
        Act::TurnOff(item("two IN A 192.0.2.13")),
        Act::TurnOff(item("two IN A 192.0.2.10")),
    ]);
    let applied = before
        .apply_steps(&steps, SerialScheme::Increment, SystemTime::UNIX_EPOCH)
        .unwrap();
    let mut want: Vec<Identity> = before.turned_off().iter().map(identity).collect();
    want.push(identity(&record("two 600 IN A 192.0.2.10")));
    want.push(identity(&record("two 600 IN A 192.0.2.13")));
    let off: Vec<Identity> = applied.zone.turned_off().iter().map(identity).collect();
    assert_eq!(off, want);
    let replayed = before.replay(&replays(&before, &applied)).unwrap();
    let off: Vec<Identity> = replayed.turned_off().iter().map(identity).collect();
    assert_eq!(off, want, "a start reads another list");
}

/// Two adds at one name, an address and an alias, run in the order of their octets in each order
/// sent: the address first, so the alias is the line that is refused (RZN1-002).
#[test]
fn two_adds_at_one_name_name_the_same_line_in_each_order() {
    let address = record("fresh IN A 192.0.2.44");
    let alias = record("fresh IN CNAME www");
    for acts in [
        vec![Act::Add(address.clone()), Act::Add(alias.clone())],
        vec![Act::Add(alias.clone()), Act::Add(address.clone())],
    ] {
        let alias_at = acts
            .iter()
            .position(
                |act| matches!(act, Act::Add(record) if record.record_type() == RecordType::CNAME),
            )
            .unwrap();
        let refused = zone()
            .apply_steps(
                &sent_steps(acts),
                SerialScheme::Increment,
                SystemTime::UNIX_EPOCH,
            )
            .unwrap_err();
        assert_eq!(
            refused,
            EditError::Refused(EditRefusal::CnameBesideData {
                line: EditLine::new(EditList::Add, alias_at)
            })
        );
    }
}

/// The zone after a change runs the checks of one transaction that a start runs, and refuses a
/// change that holds something and leaves the serial where it was (RZN1-003).
#[test]
fn a_change_that_a_start_would_refuse_does_not_replay() {
    let before = zone();
    let sets = || crate::update::Replaying::of_zone(&before);
    let unmoved = Change {
        removed: vec![record("Mixed 600 IN A 192.0.2.12")],
        ..Change::default()
    };
    assert_eq!(
        before.replayed(&unmoved, sets()).unwrap_err(),
        EditError::Unreplayable {
            name: name("home.arpa"),
            rtype: RecordType::SOA
        }
    );
    // A record of another class, with the serial moved: the check of a start refuses it.
    let soa = |serial: u32| {
        let mut soa = before
            .holds()
            .find(|record| record.record_type() == RecordType::SOA)
            .unwrap()
            .clone();
        if let dns_proto::RData::Soa(fields) = &mut soa.rdata {
            fields.serial = serial;
        }
        soa
    };
    let mut chaos = record("odd IN A 192.0.2.77");
    chaos.class = dns_proto::Class::CH;
    let classed = Change {
        removed: vec![soa(1)],
        added: vec![soa(2), chaos],
        ..Change::default()
    };
    assert_eq!(
        before.replayed(&classed, sets()).unwrap_err(),
        EditError::Unreplayable {
            name: name("odd.home.arpa"),
            rtype: RecordType::A
        }
    );
}
