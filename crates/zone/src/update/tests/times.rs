//! The time of a record in the zone: from the marks of the files, through every change of the zone,
//! as literal maps. The expected times are written out here, never computed by the code under test.

use std::num::NonZeroU64;

use dns_proto::Serial;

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
                "{} {} {} {}",
                record.name.to_string().to_ascii_lowercase(),
                record.record_type(),
                record.rdata,
                time.get()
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
        Refreshed::new(DAY_1),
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
            serial: Serial::new(1),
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
            crate::AddLifetimes::new(Ttl::new(300).unwrap()),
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
/// gives none, a new record is static, a delete and an add of the same record keeps its time, and a
/// change of the SOA (every change has one) keeps the others. A new lifetime and a new case of the
/// owner are a removal and an add of one identity, so the record keeps its time. Each zone after
/// holds only timed keys that it serves, and its export, which writes the mark of every time, reads
/// back with the same times. Breaks: keep the time of a removed record in
/// `Replaying::remove_as_written`; drop the carry of `Change::carry_times`, and the rows of a
/// replacement lose the time.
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
        let again = Zone::read(zone.id().clone(), zone.apex().clone(), &zone.export()).unwrap();
        assert_eq!(times(&again), want, "{label}: the export");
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

/// `Zone::times` is in canonical DNS order: the owner by RFC 4034 section 6.1, then the type
/// number, then the canonical data. At the apex a timed A record comes before the timed NS set,
/// where the export writes the NS set first, and two A records of one owner come in the order of
/// their data, not of the file. Breaks: compare the owners alone, and the file order stands; put
/// the NS set first, as the export does.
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

/// A zone built from records keeps only the times of the records it serves: a time of a record that
/// left it is dropped, so it cannot come back with a record of its identity. `Zone::times_are_held`
/// holds the invariant, and reads a stray time as broken. Break: assign the times in
/// `Zone::with_records_and_off` with no filter.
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
        Refreshed::new(DAY_1).unwrap(),
    );
    assert!(!stray.times_are_held());
}

/// The oracle of the writers, part 3: a replacement with the same identity carries the time of the
/// record, in the zone after and in the frame. A new lifetime by an update carries it in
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
    let day_1 = Refreshed::new(DAY_1).unwrap();
    assert_eq!(applied.change.times.as_slice(), [(www_600.clone(), day_1)]);
    let frame = transaction_of(&marked(), &applied);
    for added in &frame.added {
        let want =
            (identity(&added.record) == identity(&www_600)).then_some(NonZeroU64::from(day_1));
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
    assert_eq!(applied.zone.time_of(&alias), Refreshed::new(1_791_331_200));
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
    assert!(applied.change.times.is_empty());
    let frame = transaction_of(&with_alias, &applied);
    assert!(frame.added.iter().all(|added| added.refreshed.is_none()));
    let replayed = with_alias.replay(&frame).unwrap();
    assert_eq!(replayed, applied.zone);
    for zone in [&applied.zone, &replayed] {
        assert_eq!(zone.time_of(&alias), None);
        assert_eq!(times(zone), marked_but(&[]));
    }
}

/// A removal drops the time of its record in the sets that a replay or an update works on, not only
/// in the zone after: the filter of `Zone::with_records_and_off` runs only at the end, and the
/// carry of a replacement hides the drop from the other tests. Break: keep the time in
/// `Replaying::remove_as_written`.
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

/// The last step of `Zone::update`, `applied`, takes a time at the last moment of a mark. A time
/// one second past it is no `Refreshed`, so no change carries it, and the start replays every
/// change that `applied` takes. Break: a range one second short in `Refreshed::new`.
#[test]
fn an_update_takes_a_time_at_the_last_moment_of_a_mark() {
    let zone = marked();
    let www = zone
        .holds()
        .find(|record| record.name == at("www"))
        .unwrap()
        .clone();
    let last = Refreshed::MAX;
    assert_eq!(Refreshed::new(last + 1), None);
    let working = Working::of(zone.holds(), HashSet::new(), zone.soa().serial);
    let change = Change {
        times: Times::new(vec![(www.clone(), Refreshed::new(last).unwrap())]).unwrap(),
        ..working.change()
    };
    let applied = zone.applied(working, change).unwrap();
    assert_eq!(applied.zone.time_of(&www).map(Refreshed::get), Some(last));
}

/// Every constructor of a zone keeps a time only for a record that it serves and that is no SOA,
/// which never ages. A time on the SOA and one on a record that left the zone both go. Review found
/// the SOA let through. Breaks: keep the SOA in `Zone::keep_times`, or keep every key.
#[test]
fn a_zone_keeps_no_time_on_the_soa_or_on_a_record_it_does_not_serve() {
    let zone = marked();
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let gone = Record::new(at("gone"), Class::IN, Ttl::new(300).unwrap(), a(77));
    let mut given = zone.times.clone();
    given.insert(record_key(&soa), Refreshed::new(DAY_2).unwrap());
    given.insert(record_key(&gone), Refreshed::new(DAY_3).unwrap());
    let records: Vec<Record<'static>> = zone.holds().cloned().collect();
    let built = zone
        .with_records_and_off(records, zone.turned_off().to_vec(), given)
        .unwrap();
    assert_eq!(times(&built), marked_but(&[]));
    assert_eq!(built.time_of(&soa), None);
    assert!(built.times_are_held());
    let mut on_soa = zone.clone();
    on_soa
        .times
        .insert(record_key(&soa), Refreshed::new(DAY_2).unwrap());
    assert!(!on_soa.times_are_held());
}

/// The bound of a zone of each kind of line, counted by hand from the master line of each record
/// (`owner lifetime class type data`) and the slack of the checkpoint, with 32 octets for the mark
/// of the one timed record:
///
/// - the head: `home.arpa.` 10, and 25: 35
/// - the SOA: `home.arpa. 300 IN SOA ns.home.arpa. admin.home.arpa. 1 3600 600 604800 300` 74,
///   64 and 512: 650
/// - the NS: `home.arpa. 300 IN NS ns.home.arpa.` 34 and 64: 98
/// - `ns.home.arpa. 300 IN A 192.0.2.1` 32 and 64: 96
/// - `www.home.arpa. 60 IN A 192.0.2.80` 33, 64 and 32 for its mark: 129
/// - `web.home.arpa. 300 IN A 192.0.2.81` 34 and 64: 98, static
/// - the off line `old.home.arpa. 60 IN A 192.0.2.9` 32 and 64: 96, with no mark
/// - the ANAME: `alias.home.arpa.` 16, `www.home.arpa.` 14, and 80: 110
///
/// 1,312 in all. Breaks: count no mark in `Zone::text_bound` (1,280), or a mark on the off line
/// (1,344).
#[test]
fn the_bound_of_a_zone_counts_the_mark_of_each_timed_record() {
    let text = "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns
ns       A     192.0.2.1
www  60  A     192.0.2.80 ;refreshed=2026-10-01T00:00:00Z
web      A     192.0.2.81
alias    ANAME www
;off old 60 A 192.0.2.9
";
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), text).unwrap();
    assert_eq!(zone.text_bound(), 1_312);
}

/// A change of times alone of `zone`: each record of `entries` added as written, with its time or
/// none, and its frame at the equal serial of the zone.
fn times_alone(
    zone: &Zone,
    entries: &[(Record<'static>, Option<u64>)],
) -> (Change, crate::journal::Transaction) {
    let times = entries
        .iter()
        .filter_map(|(record, time)| Some((record.clone(), Refreshed::new((*time)?)?)))
        .collect();
    let change = Change {
        added: entries.iter().map(|(record, _)| record.clone()).collect(),
        ..Change::default()
    }
    .with_times(Times::new(times).unwrap())
    .unwrap();
    let serial = zone.soa().serial;
    let frame =
        crate::journal::Transaction::change(1, (serial, serial), 1, [0; 16], &change).unwrap();
    (change, frame)
}

/// An edit of `zone` through the API, with the change it gives.
fn edited(zone: &Zone, lists: Lists) -> Applied {
    match zone
        .edit(
            &Edit::new(lists).unwrap(),
            SerialScheme::Increment,
            crate::AddLifetimes::new(Ttl::new(300).unwrap()),
            now(),
        )
        .unwrap()
    {
        crate::Edited::Applied { applied, .. } => *applied,
        crate::Edited::Unchanged { .. } => panic!("unchanged"),
    }
}

/// The bound after a change is the bound of the zone after, and moves by the octets of its lines
/// and marks, written out for each kind of change of `marked`. The
/// serial goes from 1 to 2, so the SOA keeps its length. `www` at 60 takes 97 octets and 32 for its
/// mark, and `mail` 99 with no mark:
///
/// - a set of the time of `mail`, a static record, in a frame of times alone: +32
/// - a new time of `www`: 0, and a clear of it: -32
/// - a removal of `www`: -129
/// - a turn off of `www`: its line of 129 out, its `;off` line of 97 in: -32
/// - a turn on of `old`: its `;off` line of 96 out, its line of 96 in, with no mark: 0
/// - a new lifetime of `www`, 600, which carries the time: one digit more, +1
/// - a delete and an add of `www` as written in one update: 0
/// - a new case of the owner, `WWW` at 60, which carries the time: 0
/// - a frame that removes `www` and adds it as written with no time: 129 out, 97 in: -32
/// - an add of `new` A 192.0.2.30, with every timed record untouched: +98
/// - the CNAME at a marked `alias` to `web` in place of `mail`: 140 out, 107 in: -33
/// - the same CNAME to `MAIL`, another case of a name in its data, which carries the time: 0
///
/// Breaks: count the line of a time change again in `Change::text_bound_after` (the set and the
/// clear rows); judge the adds before the removals (the frame that removes and adds `www`); take
/// the old time of a removed record as none (the removal row); compare the identity by its key and
/// its lifetime in `Zone::serves_as_written`, which reads a new case as a time change (the two rows
/// of a case). Review found no row of a case.
#[test]
fn the_bound_after_a_change_moves_by_its_lines_and_marks() {
    let zone = marked();
    let before = zone.text_bound();
    let delete = |owner: &str, rdata: RData<'static>| data(owner, Class::NONE, 0, rdata);
    let record = |owner: &str, ttl: u32, last: u8| {
        Record::new(at(owner), Class::IN, Ttl::new(ttl).unwrap(), a(last))
    };
    let mut rows: Vec<(&str, Zone, Change, i64)> = Vec::new();
    for (label, entries, delta) in [
        ("a set", vec![(record("mail", 300, 25), Some(DAY_6))], 32),
        ("a new time", vec![(record("www", 60, 80), Some(DAY_6))], 0),
        ("a clear", vec![(record("www", 60, 80), None)], -32),
    ] {
        let (change, frame) = times_alone(&zone, &entries);
        rows.push((label, zone.replay(&frame).unwrap(), change, delta));
    }
    // A frame that removes `www` and adds it again as written, with no time: the add is judged
    // after the removal, so it is a new record and static, not a time change: 129 out, 97 in.
    let soa = zone
        .holds()
        .find(|held| held.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let mut next = soa.clone();
    if let RData::Soa(numbers) = &mut next.rdata {
        numbers.serial = Serial::new(2);
    }
    let again = Change {
        removed: vec![soa, record("www", 60, 80)],
        added: vec![next, record("www", 60, 80)],
        ..Change::default()
    };
    let frame = crate::journal::Transaction::change(
        1,
        (Serial::new(1), Serial::new(2)),
        1,
        [0; 16],
        &again,
    )
    .unwrap();
    rows.push((
        "a removal and an add as written",
        zone.replay(&frame).unwrap(),
        again,
        -32,
    ));
    for (label, updates, delta) in [
        ("a removal", vec![delete("www", a(80))], -129),
        (
            "a new lifetime",
            vec![delete("www", a(80)), data("www", Class::IN, 600, a(80))],
            1,
        ),
        (
            "a delete and an add",
            vec![delete("www", a(80)), data("www", Class::IN, 60, a(80))],
            0,
        ),
        ("a new record", vec![data("new", Class::IN, 300, a(30))], 98),
        (
            "a new case of the owner",
            vec![delete("www", a(80)), data("WWW", Class::IN, 60, a(80))],
            0,
        ),
    ] {
        let applied = update(&updates);
        rows.push((label, applied.zone, applied.change, delta));
    }
    for (label, lists, delta) in [
        (
            "a turn off",
            Lists {
                turn_off: vec![sent(Item::new(at("www"), a(80)))],
                ..Lists::default()
            },
            -32,
        ),
        (
            "a turn on",
            Lists {
                turn_on: vec![sent(Item::new(at("old"), a(9)))],
                ..Lists::default()
            },
            0,
        ),
    ] {
        let applied = edited(&zone, lists);
        rows.push((label, applied.zone, applied.change, delta));
    }
    for (label, after, change, delta) in rows {
        let bound = after.text_bound();
        assert_eq!(
            change.text_bound_after(&zone, before),
            Some(bound),
            "{label}"
        );
        assert_eq!(
            i64::try_from(bound).unwrap() - i64::try_from(before).unwrap(),
            delta,
            "{label}"
        );
    }

    let text = format!("{MARKED}alias 60 CNAME mail ;refreshed=2026-10-07T00:00:00Z\n");
    let with_alias =
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let applied = update_of(
        &with_alias,
        &[data("alias", Class::IN, 60, RData::Cname(at("web")))],
    );
    let before = with_alias.text_bound();
    let bound = applied.zone.text_bound();
    assert_eq!(
        applied.change.text_bound_after(&with_alias, before),
        Some(bound)
    );
    assert_eq!(before - bound, 33);
    let applied = update_of(
        &with_alias,
        &[
            delete("alias", RData::Cname(at("mail"))),
            data("alias", Class::IN, 60, RData::Cname(at("MAIL"))),
        ],
    );
    assert_eq!(
        applied.change.text_bound_after(&with_alias, before),
        Some(applied.zone.text_bound())
    );
    assert_eq!(
        applied.zone.text_bound(),
        before,
        "a new case of a name in the data"
    );
}

/// The same zone with and without marks: five timed records of five types, an address, the NS and
/// the DS of a cut, a TXT record and a record of a type in the generic form, and beside them the
/// SOA, an ANAME and a record turned off, which take no mark. The marked zone counts 160 octets
/// more, 32 for each timed record whatever its type. Review found every row of the bound on an
/// address or an alias. Break: give a DS no mark in `Zone::record_text_bound`.
#[test]
fn a_mark_counts_the_same_on_each_type_of_record() {
    let text = |mark: &str| {
        format!(
            "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns
ns       A     192.0.2.1
www  60  A     192.0.2.80{mark}
lab      NS    ns.lab{mark}
lab      DS    12345 13 2 0000000000000000000000000000000000000000000000000000000000000000{mark}
ns.lab   A     192.0.2.53
note     TXT   \"a note\"{mark}
odd      TYPE65280 \\# 2 0102{mark}
alias    ANAME www
;off old 60 A 192.0.2.9
"
        )
    };
    let read = |text: &str| {
        Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), text).unwrap()
    };
    let plain = read(&text(""));
    let marked = read(&text(" ;refreshed=2026-10-01T00:00:00Z"));
    assert_eq!(times(&plain).len(), 0);
    assert_eq!(times(&marked).len(), 5);
    assert_eq!(marked.text_bound() - plain.text_bound(), 160);
}

/// A bound that holds less than a time change takes away drifted from its zone, as one that holds
/// less than the records that a change removes: a clear of the mark of `www`
/// needs 32 octets. Break: saturate the mark of a time change in `Change::text_bound_after`.
#[test]
fn a_bound_below_the_mark_that_a_clear_takes_drifted() {
    let zone = marked();
    let www = Record::new(at("www"), Class::IN, Ttl::new(60).unwrap(), a(80));
    let (change, _) = times_alone(&zone, &[(www, None)]);
    assert_eq!(change.text_bound_after(&zone, 31), None);
    assert_eq!(change.text_bound_after(&zone, 32), Some(0));
}

/// `Times` holds one time per record in canonical DNS order, whatever the order of its list: `web`
/// before `www`. It refuses a record twice by its identity, at the same lifetime, at another one,
/// or in another case of the owner, so the order of a list never decides which time a frame writes.
/// Breaks: sort nothing in `Times::new`; take a record twice.
#[test]
fn times_are_in_canonical_order_with_one_entry_per_record() {
    let www = Record::new(at("www"), Class::IN, Ttl::new(60).unwrap(), a(80));
    let web = Record::new(at("WEB"), Class::IN, Ttl::new(300).unwrap(), a(81));
    let (day_1, day_2) = (
        Refreshed::new(DAY_1).unwrap(),
        Refreshed::new(DAY_2).unwrap(),
    );
    let one = Times::new(vec![(www.clone(), day_1), (web.clone(), day_2)]).unwrap();
    let other = Times::new(vec![(web.clone(), day_2), (www.clone(), day_1)]).unwrap();
    assert_eq!(one, other);
    assert_eq!(one.as_slice(), [(web, day_2), (www.clone(), day_1)]);
    for twice in [
        www.clone(),
        Record::new(at("www"), Class::IN, Ttl::new(600).unwrap(), a(80)),
        Record::new(at("WWW"), Class::IN, Ttl::new(60).unwrap(), a(80)),
    ] {
        assert_eq!(
            Times::new(vec![(www.clone(), day_1), (twice, day_2)]),
            Err(TimesError::Twice {
                name: at("www"),
                rtype: RecordType::A,
            })
        );
    }
}

/// A change takes a time only for a record that it adds as written, and none on the SOA. A time on
/// a record that it turns on is taken, for the change of a checkpoint, and its frame refuses it, as
/// it refuses a time on a record that the change does not add: no frame drops a time without a
/// word. Breaks: drop the check of the adds in `Change::with_times`, or of the SOA; drop the check
/// of the times in `Transaction::change`.
#[test]
fn a_change_takes_times_for_its_adds_and_its_frame_only_for_new_records() {
    let www = Record::new(at("www"), Class::IN, Ttl::new(60).unwrap(), a(80));
    let old = Record::new(at("old"), Class::IN, Ttl::new(60).unwrap(), a(9));
    let soa = marked()
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    let change = Change {
        added: vec![www.clone(), old.clone(), soa.clone()],
        off_removed: vec![old.clone()],
        ..Change::default()
    };
    let day_1 = Refreshed::new(DAY_1).unwrap();
    let given = |record: &Record<'static>| Times::new(vec![(record.clone(), day_1)]).unwrap();
    let taken = change.clone().with_times(given(&www)).unwrap();
    assert_eq!(taken.times().as_slice(), [(www.clone(), day_1)]);
    let frame = crate::journal::Transaction::change(
        1,
        (Serial::new(1), Serial::new(2)),
        1,
        [0; 16],
        &taken,
    )
    .unwrap();
    let www_time = frame
        .added
        .iter()
        .find(|added| added.record == www)
        .and_then(|added| added.refreshed);
    assert_eq!(www_time, std::num::NonZeroU64::new(DAY_1));
    for (record, rtype) in [
        (
            Record::new(at("web"), Class::IN, Ttl::new(300).unwrap(), a(81)),
            RecordType::A,
        ),
        (
            Record::new(at("www"), Class::IN, Ttl::new(600).unwrap(), a(80)),
            RecordType::A,
        ),
        (
            Record::new(at("WWW"), Class::IN, Ttl::new(60).unwrap(), a(80)),
            RecordType::A,
        ),
    ] {
        assert_eq!(
            change.clone().with_times(given(&record)),
            Err(TimesError::NotAdded {
                name: record.name.clone(),
                rtype,
            })
        );
    }
    assert_eq!(change.clone().with_times(given(&soa)), Err(TimesError::Soa));
    let on = change.clone().with_times(given(&old)).unwrap();
    let unwritten = |name: &str| {
        Err(crate::journal::JournalError::TimeUnwritten {
            name: at(name),
            rtype: RecordType::A,
        })
    };
    assert_eq!(
        crate::journal::Transaction::change(1, (Serial::new(1), Serial::new(2)), 1, [0; 16], &on),
        unwritten("old")
    );
    // A time set in the crate past `with_times`, on a record that the change does not add.
    let mut unmatched = change;
    unmatched.times = given(&Record::new(
        at("web"),
        Class::IN,
        Ttl::new(300).unwrap(),
        a(81),
    ));
    assert_eq!(
        crate::journal::Transaction::change(
            1,
            (Serial::new(1), Serial::new(2)),
            1,
            [0; 16],
            &unmatched
        ),
        unwritten("web")
    );
}

/// The times that a change carries are in canonical DNS order, whatever the order of its adds: `ab`
/// before `b`, where the update keeps its owners in the order of their keys, which puts `b` first
/// (a label of one octet before one of two). Review found a test whose owners came sorted already.
/// Break: sort nothing in `Times::new`.
#[test]
fn the_carried_times_are_in_canonical_order() {
    let text = format!(
        "{MARKED}b 60 A 192.0.2.70 ;refreshed=2026-10-01T00:00:00Z\n\
         ab 60 A 192.0.2.71 ;refreshed=2026-10-02T00:00:00Z\n"
    );
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let delete = |owner: &str, rdata: RData<'static>| data(owner, Class::NONE, 0, rdata);
    let applied = update_of(
        &zone,
        &[
            delete("b", a(70)),
            delete("ab", a(71)),
            data("b", Class::IN, 600, a(70)),
            data("ab", Class::IN, 600, a(71)),
        ],
    );
    let owners: Vec<String> = applied
        .change
        .times()
        .iter()
        .map(|(record, _)| record.name.to_string())
        .collect();
    assert_eq!(owners, ["ab.home.arpa.", "b.home.arpa."]);
}

/// A record of `marked` at `owner`, A 192.0.2.`last`, at `ttl`.
fn host(owner: &str, ttl: u32, last: u8) -> Record<'static> {
    Record::new(at(owner), Class::IN, Ttl::new(ttl).unwrap(), a(last))
}

/// A change of times alone sets the time of `mail`, a static record, clears the time of `www` and
/// gives `WEB` another. The zone after holds those times, written out, and the same records and
/// serial. The frame of the change at the serial of the zone replays, alone and in a fold, to the
/// same zone. The change adds the three records in canonical DNS order, and a list in the other
/// order gives the same change and the same bytes of its frame. Breaks: sort nothing in
/// `Zone::time_change`; set no time on the zone after.
#[test]
fn a_change_of_times_alone_gives_its_zone_and_replays_to_it() {
    let zone = marked();
    let (mail, www) = (host("mail", 300, 25), host("www", 60, 80));
    let web = host("WEB", 300, 81);
    let entries = vec![
        (www.clone(), None),
        (mail.clone(), Refreshed::new(DAY_6)),
        (web.clone(), Refreshed::new(DAY_5)),
    ];
    let (change, after) = zone.time_change(entries.clone()).unwrap();
    assert_eq!(
        times(&after),
        [
            format!("b.a.home.arpa. A 192.0.2.90 {DAY_3}"),
            format!("a.b.home.arpa. A 192.0.2.91 {DAY_4}"),
            format!("lab.home.arpa. NS ns.lab.home.arpa. {DAY_5}"),
            format!(
                "lab.home.arpa. DS 12345 13 2 \
                 0000000000000000000000000000000000000000000000000000000000000000 {DAY_5}"
            ),
            format!("ns.lab.home.arpa. A 192.0.2.53 {DAY_6}"),
            format!("mail.home.arpa. A 192.0.2.25 {DAY_6}"),
            format!("web.home.arpa. A 192.0.2.81 {DAY_5}"),
        ]
    );
    assert_eq!(after.soa().serial, zone.soa().serial);
    assert_eq!(after.holds().count(), zone.holds().count());
    assert_eq!(change.added, [mail.clone(), web.clone(), www]);
    assert_eq!(
        change.times.as_slice(),
        [
            (mail, Refreshed::new(DAY_6).unwrap()),
            (web, Refreshed::new(DAY_5).unwrap())
        ]
    );
    let serial = zone.soa().serial;
    let frame_of = |change: &Change| {
        crate::journal::Transaction::change(1, (serial, serial), 1, [0; 16], change).unwrap()
    };
    let frame = frame_of(&change);
    assert_eq!(zone.replay(&frame).unwrap(), after);
    assert_eq!(
        zone.replay_all(std::slice::from_ref(&frame)).unwrap(),
        after
    );
    assert_eq!(
        change.text_bound_after(&zone, zone.text_bound()),
        Some(after.text_bound())
    );
    let mut reversed = entries;
    reversed.reverse();
    let (again, _) = zone.time_change(reversed).unwrap();
    assert_eq!(again, change);
    let bytes = |frame: &crate::journal::Transaction| {
        let mut out = Vec::new();
        frame.write(&mut out).unwrap();
        out
    };
    assert_eq!(bytes(&frame_of(&again)), bytes(&frame));
}

/// An entry that changes nothing goes: the time that the record holds, or a clear of a static
/// record. A list of such entries alone gives the empty change, which writes no frame, and the
/// zone as it was. Break: keep every entry in `Zone::time_change`.
#[test]
fn a_time_change_that_changes_nothing_is_the_empty_change() {
    let zone = marked();
    let (change, after) = zone
        .time_change(vec![
            (host("www", 60, 80), Refreshed::new(DAY_1)),
            (host("mail", 300, 25), None),
        ])
        .unwrap();
    assert!(change.is_empty(), "{change:?}");
    assert_eq!(after, zone);
}

/// A change of times alone is refused for a record that the zone does not serve as written (at
/// another lifetime, in another case of the owner, or not at all), for the SOA, and for a record
/// named twice. The whole list is checked before an entry that changes nothing goes, so two entries
/// of `www` that change nothing are refused too. Breaks: check a record twice after the no-ops go;
/// take the SOA; take a record that the zone serves at another lifetime.
#[test]
fn a_time_change_is_refused_for_a_record_not_served_the_soa_or_a_record_twice() {
    let zone = marked();
    let day_6 = Refreshed::new(DAY_6);
    for record in [
        host("www", 600, 80),
        host("WWW", 60, 80),
        host("gone", 300, 77),
    ] {
        assert_eq!(
            zone.time_change(vec![(record.clone(), day_6)]),
            Err(TimeChangeError::NotServed {
                name: record.name.clone(),
                rtype: RecordType::A,
            })
        );
    }
    let soa = zone
        .holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone();
    assert_eq!(
        zone.time_change(vec![(soa, None)]),
        Err(TimeChangeError::Soa)
    );
    let www = host("www", 60, 80);
    for second in [None, day_6, Refreshed::new(DAY_1)] {
        let first = Refreshed::new(DAY_1);
        assert_eq!(
            zone.time_change(vec![(www.clone(), first), (www.clone(), second)]),
            Err(TimeChangeError::Twice {
                name: at("www"),
                rtype: RecordType::A,
            })
        );
    }
}

/// A change of times alone of a zone that this build serves itself is refused, as `Zone::update`
/// refuses one, and so is one with a record of another class than IN, which the replay of its frame
/// would refuse. The same record in class IN passes. Breaks: take any class in `Zone::time_change`;
/// take a built-in zone.
#[test]
fn a_time_change_is_refused_for_another_class_and_a_built_in_zone() {
    let zone = marked();
    let in_class = host("www", 60, 80);
    let mut none = in_class.clone();
    none.class = Class::NONE;
    let time = Refreshed::new(DAY_6);
    assert!(zone.time_change(vec![(in_class.clone(), time)]).is_ok());
    assert_eq!(
        zone.time_change(vec![(none, time)]),
        Err(TimeChangeError::Class {
            name: at("www"),
            rtype: RecordType::A,
        })
    );
    let mut built_in = zone.clone();
    built_in.origin = crate::Origin::BuiltIn;
    assert_eq!(
        built_in.time_change(vec![(in_class, time)]),
        Err(TimeChangeError::BuiltIn)
    );
}

/// On drawn zones, a change of times alone gives the zone that the replay of its frame gives: the
/// same records, the same times and the same serial, and the bound that the change carries. Each
/// zone mixes the case of an owner, holds a cut with glue in two orders, an ANAME, records turned
/// off and marks on drawn lines. The replay compiles the zone again, so the case that a name keeps
/// and the order of the glue of one owner are not compared. Break: set no time on the zone after in
/// `Zone::time_change`.
#[test]
fn a_time_change_gives_what_the_replay_of_its_frame_gives_on_drawn_zones() {
    let identities = |zone: &Zone| {
        let mut all: Vec<Identity> = zone.holds().map(identity).collect();
        all.sort();
        all
    };
    for seed in 1..=200u64 {
        let mut draw = crate::testing::Draw(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let (_, text) = crate::testing::drawn_zone(&mut draw);
        let mut marked = String::new();
        for line in text.lines() {
            marked += line;
            if !line.starts_with(';')
                && line.contains(" IN ")
                && !line.contains(" SOA ")
                && draw.below(3) == 0
            {
                marked += " ;refreshed=2026-10-01T00:00:00Z";
            }
            marked += "\n";
        }
        marked += "lab IN NS ns.lab\nns.lab IN A 192.0.2.54\nns.lab IN A 192.0.2.53\n\
                   Www IN TXT \"x\"\nwww 60 IN A 192.0.2.80 ;refreshed=2026-10-02T00:00:00Z\n\
                   alias IN ANAME www\n";
        let zone = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            name("home.arpa"),
            &marked,
        )
        .unwrap();
        let held: Vec<Record<'static>> = zone
            .holds()
            .filter(|record| record.record_type() != RecordType::SOA)
            .cloned()
            .collect();
        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for _ in 0..draw.below(6) + 1 {
            let record = held[draw.below(held.len())].clone();
            if !seen.insert(crate::record_key(&record)) {
                continue;
            }
            let time = match draw.below(3) {
                0 => None,
                _ => {
                    Refreshed::new(1_790_000_000 + 3_600 * u64::try_from(draw.below(100)).unwrap())
                }
            };
            entries.push((record, time));
        }
        let (change, after) = zone.time_change(entries).unwrap();
        // A change of nothing writes no frame, and leaves the zone as it was.
        if change.is_empty() {
            assert_eq!(after, zone, "seed {seed}");
            continue;
        }
        let serial = zone.soa().serial;
        let frame =
            crate::journal::Transaction::change(1, (serial, serial), 1, [0; 16], &change).unwrap();
        let replayed = zone
            .replay(&frame)
            .unwrap_or_else(|error| panic!("seed {seed}: {error} for {change:?}"));
        assert_eq!(identities(&after), identities(&replayed), "seed {seed}");
        assert_eq!(times(&after), times(&replayed), "seed {seed}");
        assert_eq!(after.soa().serial, replayed.soa().serial, "seed {seed}");
        assert_eq!(
            change.text_bound_after(&zone, zone.text_bound()),
            Some(after.text_bound()),
            "seed {seed}"
        );
    }
}
