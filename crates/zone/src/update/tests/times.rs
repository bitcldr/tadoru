//! The time of a record in the zone (A1a2 of ADR-156, `10-dynamic-updates-later.md`): from the
//! marks of the files, through every change of the zone, as literal maps. The expected times are
//! written out here, never computed by the code under test.

use std::num::NonZeroU64;

use super::*;
use crate::{Add, Edit, Item, Lists, Sent, SetTtl};

/// 2026-10-01T00:00:00Z and the days after it, as seconds since 1970.
const DAY_1: u64 = 1_790_812_800;
const DAY_2: u64 = 1_790_899_200;
const DAY_3: u64 = 1_790_985_600;
const DAY_4: u64 = 1_791_072_000;
const DAY_5: u64 = 1_791_158_400;
const DAY_6: u64 = 1_791_244_800;

/// A zone whose file marks an address, an owner in capitals, two names whose byte order and label
/// order differ, the NS and DS records of a cut and the glue below it, and holds a record turned off.
const MARKED: &str = "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns
ns       A     192.0.2.1
www  60  A     192.0.2.80 ;refreshed=2026-10-01T00:00:00Z
WEB      A     192.0.2.81 ;refreshed=2026-10-02T00:00:00Z
b.a      A     192.0.2.90 ;refreshed=2026-10-03T00:00:00Z
a.b      A     192.0.2.91 ;refreshed=2026-10-04T00:00:00Z
lab      NS    ns.lab ;refreshed=2026-10-05T00:00:00Z
lab      DS    12345 13 2 0000000000000000000000000000000000000000000000000000000000000000 ;refreshed=2026-10-05T00:00:00Z
ns.lab   A     192.0.2.53 ;refreshed=2026-10-06T00:00:00Z
mail     A     192.0.2.25
;off old 60 A 192.0.2.9
";

fn marked() -> Zone {
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), MARKED).unwrap()
}

/// The times of `zone` as text: one `owner type data time` for each timed record, in the order of
/// `Zone::times`.
fn times(zone: &Zone) -> Vec<String> {
    zone.times()
        .into_iter()
        .map(|(record, time)| {
            format!(
                "{} {} {} {time}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                record.rdata
            )
        })
        .collect()
}

/// The times of [`marked`], in canonical order, with `but` left out.
fn marked_but(but: &[&str]) -> Vec<String> {
    let all = [
        format!("b.a.home.arpa. A 192.0.2.90 {DAY_3}"),
        format!("a.b.home.arpa. A 192.0.2.91 {DAY_4}"),
        format!("lab.home.arpa. NS ns.lab.home.arpa. {DAY_5}"),
        format!(
            "lab.home.arpa. DS 12345 13 2 \
             0000000000000000000000000000000000000000000000000000000000000000 {DAY_5}"
        ),
        format!("ns.lab.home.arpa. A 192.0.2.53 {DAY_6}"),
        format!("web.home.arpa. A 192.0.2.81 {DAY_2}"),
        format!("www.home.arpa. A 192.0.2.80 {DAY_1}"),
    ];
    all.into_iter()
        .filter(|line| !but.iter().any(|left| line.starts_with(left)))
        .collect()
}

/// Every timed key is a record that the zone serves.
fn held(zone: &Zone) -> bool {
    zone.times().iter().all(|(record, _)| {
        zone.holds()
            .any(|held| record_key(held) == record_key(record))
    }) && zone.times.len() == zone.times().len()
}

/// The marks of the files become the times of their records, each by the identity of its record
/// before the compile moves records into a cut and its glue: an ordinary address, an owner in
/// capitals, the NS and DS records of a cut and the glue below it. `Zone::times` gives them in the
/// canonical DNS order, where `b.a` comes before `a.b`, and a record turned off and an
/// unmarked record have none. Break: drop the carry of the marks in `Zone::from_file`, or sort the
/// times by the bytes of their keys.
#[test]
fn the_marks_of_the_files_are_the_times_of_their_records() {
    let zone = marked();
    assert_eq!(times(&zone), marked_but(&[]));
    assert!(held(&zone));
    let www = Record::new(at("WWW"), Class::IN, Ttl::new(600).unwrap(), a(80));
    assert_eq!(
        zone.time_of(&www),
        NonZeroU64::new(DAY_1),
        "by identity, whatever the case and the lifetime"
    );
    let mail = Record::new(at("mail"), Class::IN, Ttl::new(300).unwrap(), a(25));
    assert_eq!(zone.time_of(&mail), None, "static");
    let old = Record::new(at("old"), Class::IN, Ttl::new(60).unwrap(), a(9));
    assert_eq!(zone.time_of(&old), None, "turned off");
}

/// A mark in a file that `$INCLUDE` reads is the time of its record too.
#[test]
fn a_mark_of_an_included_file_is_a_time() {
    let start = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n\
                 $INCLUDE more.zone\n";
    let more = "inc A 192.0.2.70 ;refreshed=2026-10-01T00:00:00Z\n";
    let mut files = Files::one(start);
    files.insert("more.zone", more);
    let zone =
        Zone::read_files(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &files).unwrap();
    assert_eq!(
        times(&zone),
        [format!("inc.home.arpa. A 192.0.2.70 {DAY_1}")]
    );
}

/// A change of a zone that keeps its records keeps its times: its policy, `enabled`, a freeze, its
/// overrides, and a set of zones that takes it whole. A stop clears them, because a stopped zone
/// holds no record. Break: keep the times in `Zone::with_stopped`.
#[test]
fn a_change_that_keeps_the_records_keeps_the_times() {
    let zone = marked();
    let kept = [
        zone.clone().with_policy(None),
        zone.clone().with_enabled(false),
        zone.clone().with_enabled(false).with_enabled(true),
        zone.clone().with_frozen(Some(crate::journal::Frozen {
            sequence: 1,
            serial: 1,
            since: 1,
        })),
        zone.clone()
            .with_overrides(crate::Overrides::new(Some(60), None, None)),
    ];
    for (at, kept) in kept.iter().enumerate() {
        assert_eq!(times(kept), marked_but(&[]), "{at}");
        assert!(held(kept), "{at}");
    }
    let zones = Zones::new(vec![zone.clone()], Served::Upstream).unwrap();
    let whole = zones.iter().find(|held| held.id() == zone.id()).unwrap();
    assert_eq!(times(whole), marked_but(&[]));
    let stopped = zone.with_stopped("damaged".into());
    assert!(times(&stopped).is_empty());
    assert!(held(&stopped));
}

/// An update of `marked`, with these records in its update section.
fn update(updates: &[Vec<u8>]) -> Applied {
    update_of(&marked(), updates)
}

/// An update of `zone`, with these records in its update section.
fn update_of(zone: &Zone, updates: &[Vec<u8>]) -> Applied {
    let bytes = message(&[], updates);
    let update = Update::parse(&bytes).expect("an update that reads");
    zone.update(&update, SerialScheme::Increment, now())
        .unwrap()
}

/// An edit of `marked` through the API.
fn edit(lists: Lists) -> Zone {
    match marked()
        .edit(
            &Edit::new(lists).unwrap(),
            SerialScheme::Increment,
            Ttl::new(300).unwrap(),
            now(),
        )
        .unwrap()
    {
        crate::Edited::Applied { applied, .. } => applied.zone,
        crate::Edited::Unchanged { .. } => panic!("unchanged"),
    }
}

fn sent<T>(item: T) -> Sent<T> {
    Sent {
        item,
        text: String::from("line"),
    }
}

/// The oracle of the writers, part 1: what an update and an edit do to the times, each case with
/// its expected map written out. A removal and a turn off drop the time of their record, a turn on
/// gives none, a new record is static, a delete and an add of the same record keeps
/// its time, and a change of the SOA (every change has one) keeps the others. A new lifetime and a
/// new case of the owner are a removal and an add of one identity, so the record keeps its time
/// (A1a4). Each zone after holds only timed keys that it serves, and its export writes no mark
/// until A2b. Breaks: keep the time of a removed record in `Replaying::remove_as_written`; drop the
/// carry of `Change::carry_times`, and the rows of a replacement lose the time.
#[test]
fn the_writers_keep_and_drop_the_times() {
    let www = || data("www", Class::IN, 60, a(80));
    let delete =
        |owner: &str, ttl: u32, rdata: RData<'static>| data(owner, Class::NONE, ttl, rdata);
    let cases: Vec<(&str, Zone, Vec<String>)> = vec![
        (
            "removal",
            update(&[delete("www", 0, a(80))]).zone,
            marked_but(&["www."]),
        ),
        (
            "new record",
            update(&[data("new", Class::IN, 300, a(30))]).zone,
            marked_but(&[]),
        ),
        (
            "same record",
            update(&[delete("www", 0, a(80)), www()]).zone,
            marked_but(&[]),
        ),
        (
            "new lifetime",
            update(&[delete("www", 0, a(80)), data("www", Class::IN, 600, a(80))]).zone,
            marked_but(&[]),
        ),
        (
            "owner case",
            update(&[delete("www", 0, a(80)), data("WWW", Class::IN, 60, a(80))]).zone,
            marked_but(&[]),
        ),
        (
            "turn off",
            edit(Lists {
                turn_off: vec![sent(Item::new(at("www"), a(80)))],
                ..Lists::default()
            }),
            marked_but(&["www."]),
        ),
        (
            "turn on",
            edit(Lists {
                turn_on: vec![sent(Item::new(at("old"), a(9)))],
                ..Lists::default()
            }),
            marked_but(&[]),
        ),
        (
            "add by the API",
            edit(Lists {
                add: vec![sent(Add {
                    item: Item::new(at("new"), a(30)),
                    lifetime: None,
                })],
                ..Lists::default()
            }),
            marked_but(&[]),
        ),
        (
            "removal by the API",
            edit(Lists {
                remove: vec![sent(Item::new(at("a.b"), a(91)))],
                ..Lists::default()
            }),
            marked_but(&["a.b."]),
        ),
    ];
    for (label, zone, want) in cases {
        assert_eq!(times(&zone), want, "{label}");
        assert!(held(&zone), "{label}");
        assert!(!zone.export().contains(";refreshed="), "{label}: a mark");
    }
}

/// The edit property test and the replay agree on the times: the zone that an update serves and
/// the replay of its frame onto the zone before hold one map.
#[test]
fn the_replay_of_an_update_gives_its_times() {
    let before = marked();
    for updates in [
        vec![data("www", Class::NONE, 0, a(80))],
        vec![data("new", Class::IN, 300, a(30))],
        vec![
            data("www", Class::NONE, 0, a(80)),
            data("www", Class::IN, 600, a(80)),
        ],
    ] {
        let applied = update(&updates);
        let replayed = before.replay(&transaction_of(&before, &applied)).unwrap();
        assert_eq!(replayed, applied.zone);
    }
}

/// `Zone::times` is in canonical DNS order: the owner by RFC 4034 section 6.1, then the type number,
/// then the canonical data. At the apex a timed A record comes before the timed NS set, where the
/// export writes the NS set first, and two A records of one owner come in the order of their data,
/// not of the file (A1C-002). Breaks: compare the owners alone, and the file order stands; put the
/// NS set first, as the export does.
#[test]
fn the_times_are_in_canonical_dns_order() {
    let text = "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns ;refreshed=2026-10-02T00:00:00Z
@        A     192.0.2.5 ;refreshed=2026-10-01T00:00:00Z
ns       A     192.0.2.1
two      A     192.0.2.20 ;refreshed=2026-10-03T00:00:00Z
two      A     192.0.2.10 ;refreshed=2026-10-04T00:00:00Z
";
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), text).unwrap();
    assert_eq!(
        times(&zone),
        [
            format!("home.arpa. A 192.0.2.5 {DAY_1}"),
            format!("home.arpa. NS ns.home.arpa. {DAY_2}"),
            format!("two.home.arpa. A 192.0.2.10 {DAY_4}"),
            format!("two.home.arpa. A 192.0.2.20 {DAY_3}"),
        ]
    );
}

/// A zone built from records keeps only the times of the records it serves: a time of a record
/// that left it is dropped, so it cannot come back with a record of its identity (A1C-001).
/// `Zone::times_are_held` holds the invariant, and reads a stray time as broken. Break: assign the
/// times in `Zone::with_records_and_off` with no filter.
#[test]
fn a_zone_keeps_only_the_times_of_the_records_it_serves() {
    let zone = marked();
    let records: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| record.name != at("www"))
        .cloned()
        .collect();
    let built = zone
        .with_records_and_off(records, zone.turned_off().to_vec(), zone.times.clone())
        .unwrap();
    assert_eq!(times(&built), marked_but(&["www."]));
    assert_eq!(built.times.len(), built.times().len());
    assert!(built.times_are_held());
    let mut stray = zone.clone();
    stray.times.insert(
        record_key(&Record::new(
            at("gone"),
            Class::IN,
            Ttl::new(300).unwrap(),
            a(77),
        )),
        NonZeroU64::new(DAY_1).unwrap(),
    );
    assert!(!stray.times_are_held());
}

/// The oracle of the writers, part 3 (A1a4): a replacement with the same identity carries the time
/// of the record, in the zone after and in the frame. A new lifetime by an update carries it in
/// `Change.times`, and `Transaction::change` writes it on that add alone. A new case of a name in
/// the data, a CNAME whose target changes case, carries it too, because the identity reads the data
/// in canonical form. A new lifetime by the API (`set_ttl`) carries it. Breaks: carry by the record
/// as written instead of by identity, and the case rows lose the time; write no time in
/// `Transaction::change`, and the frame holds none.
#[test]
fn a_replacement_carries_its_time() {
    let delete = |owner: &str, rdata: RData<'static>| data(owner, Class::NONE, 0, rdata);
    let applied = update(&[delete("www", a(80)), data("www", Class::IN, 600, a(80))]);
    let www_600 = Record::new(at("www"), Class::IN, Ttl::new(600).unwrap(), a(80));
    let day_1 = NonZeroU64::new(DAY_1).unwrap();
    assert_eq!(applied.change.times, [(www_600.clone(), day_1)]);
    let frame = transaction_of(&marked(), &applied);
    for added in &frame.added {
        let want = (identity(&added.record) == identity(&www_600)).then_some(day_1);
        assert_eq!(added.refreshed, want, "{:?}", added.record);
    }
    assert_eq!(marked().replay(&frame).unwrap(), applied.zone);
    assert_eq!(applied.zone.time_of(&www_600), Some(day_1));

    let text = format!("{MARKED}alias 60 CNAME mail ;refreshed=2026-10-07T00:00:00Z\n");
    let with_alias =
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let target = |owner: &str| RData::Cname(at(owner));
    let applied = update_of(
        &with_alias,
        &[
            delete("alias", target("mail")),
            data("alias", Class::IN, 60, target("MAIL")),
        ],
    );
    let alias = Record::new(
        at("alias"),
        Class::IN,
        Ttl::new(60).unwrap(),
        target("MAIL"),
    );
    assert_eq!(applied.zone.time_of(&alias), NonZeroU64::new(1_791_331_200));
    assert_eq!(
        with_alias
            .replay(&transaction_of(&with_alias, &applied))
            .unwrap(),
        applied.zone
    );

    let zone = edit(Lists {
        set_ttl: vec![SetTtl {
            owner: at("www"),
            rtype: RecordType::A,
            ttl: Ttl::new(600).unwrap(),
        }],
        ..Lists::default()
    });
    assert_eq!(times(&zone), marked_but(&[]));
    assert_eq!(zone.time_of(&www_600), Some(day_1));
}

/// A replacement with another identity carries no time: an add of a CNAME at a marked alias
/// replaces it (RFC 2136 section 3.4.2.2), and the new target is new data. The change holds no
/// time, the frame writes none, and the alias is static, in the zone after and after the replay.
/// Break: carry by the owner and the type alone in `Change::carry_times`, and the new target takes
/// the time of the old one.
#[test]
fn a_replacement_with_another_identity_carries_no_time() {
    let text = format!("{MARKED}alias 60 CNAME mail ;refreshed=2026-10-07T00:00:00Z\n");
    let with_alias =
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let applied = update_of(
        &with_alias,
        &[data("alias", Class::IN, 60, RData::Cname(at("web")))],
    );
    let alias = Record::new(
        at("alias"),
        Class::IN,
        Ttl::new(60).unwrap(),
        RData::Cname(at("web")),
    );
    let cnames = |records: &[Record<'static>]| -> Vec<Record<'static>> {
        records
            .iter()
            .filter(|record| record.record_type() == RecordType::CNAME)
            .cloned()
            .collect()
    };
    let old = Record::new(
        at("alias"),
        Class::IN,
        Ttl::new(60).unwrap(),
        RData::Cname(at("mail")),
    );
    assert_eq!(cnames(&applied.change.removed), [old]);
    assert_eq!(cnames(&applied.change.added), std::slice::from_ref(&alias));
    assert_eq!(applied.change.times, []);
    let frame = transaction_of(&with_alias, &applied);
    assert!(frame.added.iter().all(|added| added.refreshed.is_none()));
    let replayed = with_alias.replay(&frame).unwrap();
    assert_eq!(replayed, applied.zone);
    for zone in [&applied.zone, &replayed] {
        assert_eq!(zone.time_of(&alias), None);
        assert_eq!(times(zone), marked_but(&[]));
    }
}

/// A removal drops the time of its record in the sets that a replay or an update works on, not
/// only in the zone after: the filter of `Zone::with_records_and_off` runs only at the end, and
/// from A1a4 on the carry of a replacement hides the drop from the other tests. Break: keep the
/// time in `Replaying::remove_as_written`.
#[test]
fn a_removal_drops_the_time_in_the_sets_it_replays() {
    let zone = marked();
    let www = zone
        .holds()
        .find(|record| record.name == at("www"))
        .unwrap()
        .clone();
    let mut replaying = Replaying::of_zone(&zone);
    assert!(replaying.remove_as_written(&www));
    let (_, times) = replaying.into_parts();
    assert!(!times.contains_key(&record_key(&www)));
    assert_eq!(times.len(), 6);
}

/// The setter of a time holds the range of a mark: the last moment that a `;refreshed=` mark can
/// hold, 9999-12-31T23:59:59Z, is taken, and the second after it is refused with nothing changed, so
/// no zone holds a time that its file and its export cannot write (A2b-1, ADR-156 point 5). Break:
/// the setter that takes any time.
#[test]
fn the_setter_of_a_time_holds_the_range_of_a_mark() {
    let zone = marked();
    let www = zone
        .holds()
        .find(|record| record.name == at("www"))
        .unwrap()
        .clone();
    let mut replaying = Replaying::of_zone(&zone);
    let last = crate::replay::LAST_TIME;
    assert!(replaying.set_time(&www, NonZeroU64::new(last)));
    assert!(!replaying.set_time(&www, NonZeroU64::new(last + 1)));
    let (_, times) = replaying.into_parts();
    assert_eq!(
        times.get(&crate::record_key(&www)).map(|time| time.get()),
        Some(last)
    );
}

/// An update whose `Change` gives a time past the last moment of a mark fails with `Unreplayable`,
/// and gives no zone, because the start could not replay its frame (`ReplayError::TimeRange`). No
/// update of this build brings such a time, since `carry_times` copies the times of the zone, so
/// the test builds the `Change` itself and runs the last step of `Zone::update`, `applied`, on it.
/// The same change at the last moment gives the zone with that time. Break: the failed set of the
/// time thrown away (review B2C-005).
#[test]
fn an_update_with_a_time_past_the_range_of_a_mark_is_unreplayable() {
    let zone = marked();
    let www = zone
        .holds()
        .find(|record| record.name == at("www"))
        .unwrap()
        .clone();
    let last = crate::replay::LAST_TIME;
    let step = |time: u64| {
        let working = Working::of(zone.holds(), HashSet::new(), zone.soa().serial);
        let change = Change {
            times: vec![(www.clone(), NonZeroU64::new(time).unwrap())],
            ..working.change()
        };
        zone.applied(working, change)
    };
    match step(last + 1) {
        Err(UpdateError::Unreplayable { name, rtype }) => {
            assert_eq!((name, rtype), (www.name.clone(), www.record_type()));
        }
        other => panic!("a time past the range: {other:?}"),
    }
    let applied = step(last).unwrap();
    assert_eq!(applied.zone.time_of(&www).map(NonZeroU64::get), Some(last));
}
