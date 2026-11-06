//! Aging in an update (A3 of `10-dynamic-updates-later.md`, ADR-156 points 1, 7 and 9): the trace
//! of the adds, the time of a new record by each reading of the clock of aging. Every expected time
//! is written out here, never computed by the code under test.

use std::time::Duration;

use super::*;
use crate::{Aging, NamePattern, UpdatePolicy, UpdateRule, UpdateTypes};
use dns_proto::{IpNet, TxtData};

/// 2026-10-01T00:00:00Z, the mark of the zone of these tests, and one day.
const DAY_1: u64 = 1_790_812_800;
const DAY: u64 = 86_400;

/// The sender of the updates of these tests, which the rule of [`policy`] covers.
const SENDER: std::net::IpAddr = std::net::IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));

/// A zone with a timed address, static records beside it, an alias, a cut with its glue and a
/// record turned off.
const AGED: &str = "$TTL 300
@        SOA   ns admin 1 3600 600 604800 300
@        NS    ns
ns       A     192.0.2.1
nas      A     192.0.2.10 ;refreshed=2026-10-01T00:00:00Z
nas      TXT   \"storage\"
files    CNAME nas
lab      NS    ns.lab
ns.lab   A     192.0.2.53
;off old 300 A 192.0.2.9
";

/// The intervals of these tests: a no-refresh interval of one day and a refresh interval of three,
/// so a gate that reads the wrong one fails (A3N-005).
fn intervals() -> Aging {
    Aging::new(Duration::from_secs(DAY), Duration::from_secs(3 * DAY)).unwrap()
}

/// A policy that lets every name of the zone change, with `aging`.
fn policy(aging: Option<Aging>) -> UpdatePolicy {
    let rule = UpdateRule::new(
        vec![IpNet::parse("192.0.2.0/24").unwrap()],
        vec![NamePattern::parse("*.home.arpa").unwrap()],
        UpdateTypes::Every,
        true,
    )
    .unwrap();
    UpdatePolicy::new(vec![rule]).unwrap().with_aging(aging)
}

/// The zone of [`AGED`], with a policy with aging, or without it.
fn aged_with(aging: Option<Aging>) -> Zone {
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), AGED)
        .unwrap()
        .with_policy(Some(policy(aging)))
}

fn aged() -> Zone {
    aged_with(Some(intervals()))
}

/// `seconds` since 1970 as a time of aging.
fn time(seconds: u64) -> Refreshed {
    Refreshed::new(seconds).unwrap()
}

/// The update of `home.arpa` with these records in its update section.
fn update_message(updates: &[Vec<u8>]) -> Vec<u8> {
    message(&[], updates)
}

/// `update_aged` of `zone` with `updates` at `reading`.
fn aged_update(zone: &Zone, updates: &[Vec<u8>], reading: AgingNow) -> Applied {
    let bytes = update_message(updates);
    let update = Update::parse(&bytes).expect("an update that reads");
    zone.update_aged(
        &update,
        SerialScheme::Increment,
        now(),
        reading,
        SENDER,
        false,
    )
    .expect("an update that applies")
}

/// The trace of `updates` on `zone`, as `owner type data` lines, sorted.
fn traced(zone: &Zone, updates: &[Vec<u8>]) -> Vec<String> {
    let bytes = update_message(updates);
    let update = Update::parse(&bytes).expect("an update that reads");
    let mut lines: Vec<String> = zone
        .trace_of(&update)
        .into_iter()
        .map(|(owner, rtype, data)| format!("{owner:?} {rtype} {data:?}"))
        .collect();
    lines.sort();
    lines
}

/// The trace line of one record, as [`traced`] writes it.
fn trace_line(owner: &str, rdata: RData<'static>) -> String {
    let record = Record::new(at(owner), Class::IN, Ttl::new(300).unwrap(), rdata);
    let (owner, rtype, data) = record_key(&record);
    format!("{owner:?} {rtype} {data:?}")
}

/// The times of `zone`, one `owner type data time` for each timed record, in canonical order.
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

/// The trace holds each add past the rules of an add: one that takes effect, and a repeat add of a
/// record that the set holds with its lifetime, which changes nothing and is a refresh. A CNAME
/// beside data, data at a CNAME, a SOA that is not ahead and a SOA that replaces the SOA are not in
/// it. Breaks: the trace taken before the rules of an alias; a SOA in the trace; a repeat add left
/// out.
#[test]
fn the_trace_holds_the_adds_that_take_effect_or_change_nothing() {
    let zone = aged();
    let updates = [
        data("nas", Class::IN, 300, a(10)),
        data("printer", Class::IN, 300, a(40)),
        data(
            "files",
            Class::IN,
            300,
            RData::Txt(TxtData::new(b"\x01x").unwrap()),
        ),
        data("nas", Class::IN, 300, RData::Cname(at("elsewhere"))),
        data("@", Class::IN, 300, soa_of(1)),
        data("@", Class::IN, 300, soa_of(5)),
    ];
    assert_eq!(traced(&zone, &updates), {
        let mut lines = vec![trace_line("nas", a(10)), trace_line("printer", a(40))];
        lines.sort();
        lines
    });
}

/// An add of a record that the zone holds turned off never reaches the rules of an add, so it is
/// not in the trace, and the update gives it no time (A3Q-008). Break: trace the add in the loop of
/// the update before the check of the records held off.
#[test]
fn an_add_of_a_record_held_off_is_not_traced() {
    let zone = aged();
    let off = [data("old", Class::IN, 300, a(9))];
    assert_eq!(traced(&zone, &off), Vec::<String>::new());
    let applied = aged_update(&zone, &off, AgingNow::Running(time(DAY_1 + DAY)));
    assert!(applied.change.is_empty());
    assert_eq!(times(&applied.zone), times(&zone));
}

/// A new record takes the time of a running clock and of a held one, and none where the clock has
/// no time, and the update still adds it. A repeat add of the timed address inside its no-refresh
/// interval, or with a held clock, keeps its time. The frame replays onto the zone before to the
/// zone after, times included. Breaks: a stamp on `Unavailable`; the held time ignored; no stamp.
#[test]
fn a_new_record_takes_the_time_of_the_reading() {
    let zone = aged();
    let updates = [
        data("printer", Class::IN, 300, a(40)),
        data("nas", Class::IN, 300, a(10)),
    ];
    let old = format!("nas.home.arpa. A 192.0.2.10 {DAY_1}");
    for (reading, expected) in [
        (
            AgingNow::Running(time(DAY_1 + DAY - 1)),
            vec![
                old.clone(),
                format!("printer.home.arpa. A 192.0.2.40 {}", DAY_1 + DAY - 1),
            ],
        ),
        (
            AgingNow::Held(time(DAY_1 + 2 * DAY)),
            vec![
                old.clone(),
                format!("printer.home.arpa. A 192.0.2.40 {}", DAY_1 + 2 * DAY),
            ],
        ),
        (AgingNow::Unavailable, vec![old.clone()]),
    ] {
        let applied = aged_update(&zone, &updates, reading);
        assert_eq!(times(&applied.zone), expected, "{reading:?}");
        assert_eq!(set(&applied.zone, "printer", RecordType::A).len(), 1);
        let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
        assert_eq!(replayed, applied.zone, "{reading:?}");
    }
}

/// `Zone::update`, the writer of ACME, and `Zone::update_strict` give a new record no time, and
/// neither does `update_aged` in a zone without aging. `Zone::edit`, the writer of the API, has a
/// test of its own. Breaks: age in `update`; age a zone without `[update.aging]`.
#[test]
fn only_a_client_update_of_a_zone_with_aging_gives_a_time() {
    let updates = [data("printer", Class::IN, 300, a(40))];
    let bytes = update_message(&updates);
    let update = Update::parse(&bytes).unwrap();
    let only_old = vec![format!("nas.home.arpa. A 192.0.2.10 {DAY_1}")];
    let zone = aged();
    let plain = zone
        .update(&update, SerialScheme::Increment, now())
        .unwrap();
    assert_eq!(times(&plain.zone), only_old);
    let strict = zone
        .update_strict(&update, SerialScheme::Increment, now())
        .unwrap();
    assert_eq!(times(&strict.zone), only_old);
    let without = aged_with(None);
    let applied = aged_update(&without, &updates, AgingNow::Running(time(DAY_1 + DAY)));
    assert_eq!(times(&applied.zone), only_old);
}

/// A record that the zone served by its identity before is not new: an add of a static record at a
/// new lifetime replaces it and stays static, and a record added and deleted again in one update
/// adds nothing. Breaks: a replacement taken as new; the trace read without the change.
#[test]
fn a_replacement_or_an_add_deleted_again_takes_no_time() {
    let zone = aged();
    let updates = [
        data("ns", Class::IN, 60, a(1)),
        data("gone", Class::IN, 300, a(41)),
        data("gone", Class::NONE, 0, a(41)),
    ];
    let applied = aged_update(&zone, &updates, AgingNow::Running(time(DAY_1 + DAY)));
    assert_eq!(set(&applied.zone, "ns", RecordType::A)[0].ttl.seconds(), 60);
    assert!(set(&applied.zone, "gone", RecordType::A).is_empty());
    assert_eq!(
        times(&applied.zone),
        [format!("nas.home.arpa. A 192.0.2.10 {DAY_1}")]
    );
    assert!(applied.change.times().is_empty());
    let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
    assert_eq!(replayed, applied.zone);
}

/// The record of `line` as the zone of [`AGED`] reads it, for data that a test cannot build.
fn record_of(line: &str) -> Record<'static> {
    let text = format!("{AGED}{line}\n");
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text).unwrap();
    let wanted = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), AGED).unwrap();
    zone.holds()
        .find(|record| {
            !wanted
                .holds()
                .any(|held| identity(held) == identity(record))
        })
        .unwrap()
        .clone()
}

/// A new record of any type takes the time: an alias at a new name, a TXT record, and a DS record
/// at a cut, which can age (ADR-164). The frame carries each time and replays. Review found the
/// stamp tested on A records alone (A3C-003). Break: stamp the A records alone.
#[test]
fn a_new_record_of_any_type_takes_the_time() {
    let zone = aged();
    let ds = record_of(
        "lab DS 12345 13 2 0000000000000000000000000000000000000000000000000000000000000000",
    );
    let updates = [
        data("alias", Class::IN, 300, RData::Cname(at("nas"))),
        data(
            "note",
            Class::IN,
            300,
            RData::Txt(TxtData::new(b"\x01n").unwrap()),
        ),
        data("lab", Class::IN, 300, ds.rdata.clone()),
    ];
    let now = DAY_1 + 2 * DAY;
    let applied = aged_update(&zone, &updates, AgingNow::Running(time(now)));
    assert_eq!(applied.change.times().len(), 3);
    assert_eq!(
        times(&applied.zone),
        [
            format!("alias.home.arpa. CNAME nas.home.arpa. {now}"),
            format!("lab.home.arpa. DS {} {now}", ds.rdata),
            format!("nas.home.arpa. A 192.0.2.10 {DAY_1}"),
            format!("note.home.arpa. TXT \"n\" {now}"),
        ]
    );
    let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
    assert_eq!(replayed, applied.zone);
}

/// A replacement of a timed record keeps its time with a held clock and with a clock that has no
/// time: a new lifetime, and a delete and an add in another case. The change applies and replays
/// from its frame (ADR-165). Review found no test of a carried time beside those readings
/// (A3C-002). Break: clear the carried times where the reading gives no time.
#[test]
fn a_carried_time_stays_with_a_held_clock_or_none() {
    let zone = aged();
    let longer = vec![data("nas", Class::IN, 600, a(10))];
    let other_case = vec![
        data("nas", Class::NONE, 0, a(10)),
        data("NAS", Class::IN, 300, a(10)),
    ];
    for updates in [longer, other_case] {
        for reading in [AgingNow::Held(time(DAY_1 + 5 * DAY)), AgingNow::Unavailable] {
            let applied = aged_update(&zone, &updates, reading);
            assert_eq!(applied.change.removed.len(), 2, "{reading:?}");
            assert_eq!(
                times(&applied.zone),
                [format!("nas.home.arpa. A 192.0.2.10 {DAY_1}")],
                "{reading:?}"
            );
            let replayed = zone.replay(&transaction_of(&zone, &applied)).unwrap();
            assert_eq!(replayed, applied.zone, "{reading:?}");
        }
    }
}

/// `Zone::edit`, the writer of the API, gives a new record no time in a zone with aging, and a new
/// lifetime keeps the carried time. Review found the API named as a caller of
/// `Zone::update_strict` (A3C-004). Break: age the adds of an edit.
#[test]
fn an_edit_of_the_api_gives_no_time() {
    use crate::{Add, Edit, Item, Lists, Sent, SetTtl};
    let sent = |item| Sent {
        item,
        text: String::from("line"),
    };
    let lists = Lists {
        add: vec![sent(Add {
            item: Item::new(at("printer"), a(40)),
            lifetime: None,
        })],
        set_ttl: vec![SetTtl {
            owner: at("nas"),
            rtype: RecordType::A,
            ttl: Ttl::new(600).unwrap(),
        }],
        ..Lists::default()
    };
    let edited = aged()
        .edit(
            &Edit::new(lists).unwrap(),
            SerialScheme::Increment,
            crate::AddLifetimes::new(Ttl::new(300).unwrap()),
            now(),
        )
        .unwrap();
    let crate::Edited::Applied { applied, .. } = edited else {
        panic!("an edit that changes the zone");
    };
    assert_eq!(set(&applied.zone, "printer", RecordType::A).len(), 1);
    assert_eq!(
        set(&applied.zone, "nas", RecordType::A)[0].ttl.seconds(),
        600
    );
    assert_eq!(
        times(&applied.zone),
        [format!("nas.home.arpa. A 192.0.2.10 {DAY_1}")]
    );
}

/// `Zone::applied` takes an add of a record that the zone serves as written as a time change only
/// where the change gives it a time. Without one it is a defect of the change, `Unreplayable`,
/// and never a silent clear (A3N-002). Break: read such an add as a clear.
#[test]
fn an_add_as_written_with_no_time_is_unreplayable() {
    let zone = aged();
    let nas = set(&zone, "nas", RecordType::A).remove(0);
    let working = Working::of(zone.holds(), HashSet::new(), zone.soa().serial);
    let change = Change {
        added: vec![nas.clone()],
        ..working.change()
    };
    assert!(matches!(
        zone.applied(working, change),
        Err(UpdateError::Unreplayable { .. })
    ));
    let working = Working::of(zone.holds(), HashSet::new(), zone.soa().serial);
    let change = Change {
        added: vec![nas.clone()],
        ..working.change()
    }
    .with_times(Times::new(vec![(nas, time(DAY_1 + DAY))]).unwrap())
    .unwrap();
    let applied = zone.applied(working, change).unwrap();
    assert_eq!(
        times(&applied.zone),
        [format!("nas.home.arpa. A 192.0.2.10 {}", DAY_1 + DAY)]
    );
}

/// The records of a zone with `count` timed A records at `big`, from 2026-10-01.
fn big(count: usize) -> Zone {
    let mut text = String::from(AGED);
    for at in 0..count {
        text.push_str(&format!(
            "big A 10.{}.{}.{} ;refreshed=2026-10-01T00:00:00Z\n",
            at >> 16,
            (at >> 8) & 255,
            at & 255
        ));
    }
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text)
        .unwrap()
        .with_policy(Some(policy(Some(intervals()))))
}

/// The keys that one aged update computes grow with its adds and the records it touches, not with
/// their product: 1,000 new records at a name of 50,000, inside the no-refresh interval. The count
/// holds the bound and a clock does not. Review found a scan of the name for each add, under the
/// lock of the applier (A3N-001). Break: the scan of the name for each add.
#[test]
fn an_aged_update_costs_its_adds_and_not_their_product() {
    let zone = big(50_000);
    let updates: Vec<Vec<u8>> = (0..1_000u32)
        .map(|at| {
            let [_, _, high, low] = at.to_be_bytes();
            data(
                "big",
                Class::IN,
                300,
                RData::A(Ipv4Addr::new(11, 0, high, low)),
            )
        })
        .collect();
    crate::RECORD_KEYS.with(|count| count.set(0));
    let applied = aged_update(&zone, &updates, AgingNow::Running(time(DAY_1 + DAY / 2)));
    let keys = crate::RECORD_KEYS.with(core::cell::Cell::get);
    assert_eq!(applied.change.times().len(), 1_000);
    assert!(keys < 10 * 51_000, "{keys} keys");
}

/// `aged_update`, with the frame of its change replayed onto the zone before to the zone after, and
/// the bound of the text that the change carries the bound of the zone after.
fn checked(zone: &Zone, updates: &[Vec<u8>], reading: AgingNow) -> Applied {
    let applied = aged_update(zone, updates, reading);
    if !applied.change.is_empty() {
        let replayed = zone.replay(&transaction_of(zone, &applied)).unwrap();
        assert_eq!(replayed, applied.zone, "{reading:?}");
        assert_eq!(
            applied.change.text_bound_after(zone, zone.text_bound()),
            Some(applied.zone.text_bound()),
            "{reading:?}"
        );
    }
    applied
}

/// The timed address of [`AGED`] at the time `at`.
fn nas_at(at: u64) -> String {
    format!("nas.home.arpa. A 192.0.2.10 {at}")
}

/// A repeat add of a timed record moves its time once its no-refresh interval has passed, and not a
/// second before (ADR-156 point 6). The move is a change of times alone: the change adds the record
/// as the zone serves it, removes nothing and keeps the serial, and its frame replays (A3Q-002).
/// Breaks: `>` for `>=`; the time change left out of the change; `Zone::applied` without the time
/// changes of the replay.
#[test]
fn a_repeat_add_moves_a_time_once_its_no_refresh_interval_has_passed() {
    let zone = aged();
    let repeat = [data("nas", Class::IN, 300, a(10))];
    let inside = checked(&zone, &repeat, AgingNow::Running(time(DAY_1 + DAY - 1)));
    assert!(inside.change.is_empty());
    assert_eq!(times(&inside.zone), [nas_at(DAY_1)]);
    let past = checked(&zone, &repeat, AgingNow::Running(time(DAY_1 + DAY)));
    assert!(past.change.removed.is_empty());
    assert_eq!(past.change.added, set(&zone, "nas", RecordType::A));
    assert!(past.change.changes_times_alone(&zone));
    assert_eq!(past.zone.soa().serial, zone.soa().serial);
    assert_eq!(times(&past.zone), [nas_at(DAY_1 + DAY)]);
}

/// A delete and an add of one record refresh it as a repeat add does: nothing inside the interval,
/// a change of times alone past it.
#[test]
fn a_delete_and_an_add_refresh_as_a_repeat_add_does() {
    let zone = aged();
    let again = [
        data("nas", Class::NONE, 0, a(10)),
        data("nas", Class::IN, 300, a(10)),
    ];
    let inside = checked(&zone, &again, AgingNow::Running(time(DAY_1 + 3_600)));
    assert!(inside.change.is_empty());
    let past = checked(&zone, &again, AgingNow::Running(time(DAY_1 + 2 * DAY)));
    assert!(past.change.changes_times_alone(&zone));
    assert_eq!(times(&past.zone), [nas_at(DAY_1 + 2 * DAY)]);
}

/// An add at a new lifetime replaces the record. Inside the interval it keeps its carried time,
/// and past it the time moves to the reading (D4 of the plan). Break: the carried time kept past
/// the interval.
#[test]
fn a_new_lifetime_takes_the_carried_time_or_the_reading() {
    let zone = aged();
    let longer = [data("nas", Class::IN, 600, a(10))];
    let inside = checked(&zone, &longer, AgingNow::Running(time(DAY_1 + 3_600)));
    assert_eq!(
        set(&inside.zone, "nas", RecordType::A)[0].ttl.seconds(),
        600
    );
    assert_eq!(times(&inside.zone), [nas_at(DAY_1)]);
    let past = checked(&zone, &longer, AgingNow::Running(time(DAY_1 + 2 * DAY)));
    assert_eq!(times(&past.zone), [nas_at(DAY_1 + 2 * DAY)]);
    assert_ne!(past.zone.soa().serial, zone.soa().serial);
}

/// Two TXT records at one owner are two groups (ADR-156 point 7): with one old and one fresh, a
/// repeat add of both moves the old one and keeps the time of the fresh one (A3Q-003). Break: the
/// gate on the newest time of the set.
#[test]
fn two_records_of_one_set_refresh_apart() {
    let text = format!(
        "{AGED}t TXT \"a\" ;refreshed=2026-10-01T00:00:00Z\n\
         t TXT \"b\" ;refreshed=2026-10-02T12:00:00Z\n"
    );
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text)
        .unwrap()
        .with_policy(Some(policy(Some(intervals()))));
    let txt = |text: &'static [u8]| -> RData<'static> { RData::Txt(TxtData::new(text).unwrap()) };
    let both = [
        data("t", Class::IN, 300, txt(b"\x01a")),
        data("t", Class::IN, 300, txt(b"\x01b")),
    ];
    let now = DAY_1 + 2 * DAY;
    let applied = checked(&zone, &both, AgingNow::Running(time(now)));
    assert_eq!(
        times(&applied.zone),
        [
            nas_at(DAY_1),
            format!("t.home.arpa. TXT \"a\" {now}"),
            format!("t.home.arpa. TXT \"b\" {}", DAY_1 + DAY + DAY / 2),
        ]
    );
}

/// A held clock and a clock with no time move no time, however old the record (ADR-156 point 9).
/// Break: the gate open on a held reading.
#[test]
fn a_held_clock_or_no_time_moves_nothing() {
    let zone = aged();
    let repeat = [data("nas", Class::IN, 300, a(10))];
    for reading in [AgingNow::Held(time(DAY_1 + 5 * DAY)), AgingNow::Unavailable] {
        let applied = checked(&zone, &repeat, reading);
        assert!(applied.change.is_empty(), "{reading:?}");
        assert_eq!(times(&applied.zone), [nas_at(DAY_1)]);
    }
}

/// A time in the future stays: the last moment of a mark is never past its interval, even at the
/// last moment of the clock. A static record re-added stays static and writes nothing. Break: the
/// gate read as the distance between the two times.
#[test]
fn a_time_in_the_future_and_a_static_record_stay() {
    let text = format!("{AGED}far TXT \"f\" ;refreshed=9999-12-31T23:59:59Z\n");
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text)
        .unwrap()
        .with_policy(Some(policy(Some(intervals()))));
    let far = [data(
        "far",
        Class::IN,
        300,
        RData::Txt(TxtData::new(b"\x01f").unwrap()),
    )];
    let late = AgingNow::Running(time(DAY_1 + 400 * DAY));
    assert!(checked(&zone, &far, late).change.is_empty());
    assert!(
        checked(&zone, &far, AgingNow::Running(time(Refreshed::MAX)))
            .change
            .is_empty()
    );
    let static_ns = [data("ns", Class::IN, 300, a(1))];
    let applied = checked(&zone, &static_ns, late);
    assert!(applied.change.is_empty());
    assert_eq!(times(&applied.zone), times(&zone));
}

/// A refresh beside a change of records is one frame: the serial moves for the new record, and the
/// change holds the time change of the refreshed one. Break: the refresh left out of a change of
/// records.
#[test]
fn a_refresh_beside_a_change_of_records_is_one_frame() {
    let zone = aged();
    let both = [
        data("nas", Class::IN, 300, a(10)),
        data("printer", Class::IN, 300, a(40)),
    ];
    let now = DAY_1 + 2 * DAY;
    let applied = checked(&zone, &both, AgingNow::Running(time(now)));
    assert_ne!(applied.zone.soa().serial, zone.soa().serial);
    assert_eq!(
        times(&applied.zone),
        [
            nas_at(now),
            format!("printer.home.arpa. A 192.0.2.40 {now}")
        ]
    );
}

/// A repeat add of an old timed record and then its delete in the same update, past the interval:
/// the record and its time are gone, and the frame replays without them. Review found a refresh
/// that could bring a deleted record back (A3C-001). Break: refresh a record that the sets no
/// longer hold.
#[test]
fn a_repeat_add_then_a_delete_moves_nothing() {
    let zone = aged();
    let updates = [
        data("nas", Class::IN, 300, a(10)),
        data("nas", Class::NONE, 0, a(10)),
    ];
    let applied = checked(&zone, &updates, AgingNow::Running(time(DAY_1 + 2 * DAY)));
    assert!(set(&applied.zone, "nas", RecordType::A).is_empty());
    assert!(times(&applied.zone).is_empty());
    assert!(applied.change.times().is_empty());
}

/// A repeat add in another case of the owner, past the interval, is a change of times alone of the
/// record as the zone writes it (A3N-005). Break: the time change of the add as sent.
#[test]
fn a_repeat_add_in_another_case_moves_the_record_of_the_zone() {
    let zone = aged();
    let applied = checked(
        &zone,
        &[data("NAS", Class::IN, 300, a(10))],
        AgingNow::Running(time(DAY_1 + DAY)),
    );
    assert!(applied.change.changes_times_alone(&zone));
    assert_eq!(applied.change.added, set(&zone, "nas", RecordType::A));
    assert_eq!(
        applied.change.added[0].name.wire(),
        set(&zone, "nas", RecordType::A)[0].name.wire()
    );
    assert_eq!(times(&applied.zone), [nas_at(DAY_1 + DAY)]);
}

/// The keys of an aged update with 1,000 refreshes at a name of 50,000 timed TXT records, each a
/// group of its own, grow with the adds and the records, not with their product (A3N-001). Breaks:
/// the scan of the name for each refresh; the search of `added` for each moved record.
#[test]
fn an_aged_refresh_costs_its_adds_and_not_their_product() {
    let mut text = String::from(AGED);
    for at in 0..50_000 {
        text.push_str(&format!(
            "big TXT \"t{at}\" ;refreshed=2026-10-01T00:00:00Z\n"
        ));
    }
    let zone = Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text)
        .unwrap()
        .with_policy(Some(policy(Some(intervals()))));
    let updates: Vec<Vec<u8>> = (0..1_000)
        .map(|at| {
            let text = format!("t{at}");
            let mut bytes = vec![u8::try_from(text.len()).unwrap()];
            bytes.extend_from_slice(text.as_bytes());
            let txt = TxtData::new(&bytes).unwrap().into_owned();
            data("big", Class::IN, 300, RData::Txt(txt))
        })
        .collect();
    crate::RECORD_KEYS.with(|count| count.set(0));
    let applied = aged_update(&zone, &updates, AgingNow::Running(time(DAY_1 + 2 * DAY)));
    let keys = crate::RECORD_KEYS.with(core::cell::Cell::get);
    assert_eq!(applied.change.times().len(), 1_000);
    assert!(applied.change.changes_times_alone(&zone));
    assert!(keys < 10 * 51_000, "{keys} keys");
}

/// The zone of [`AGED`] with `lines` after it, and the policy with aging.
fn aged_with_lines(lines: &str) -> Zone {
    let text = format!("{AGED}{lines}");
    Zone::read(ZoneId::new("home-arpa").unwrap(), name("home.arpa"), &text)
        .unwrap()
        .with_policy(Some(policy(Some(intervals()))))
}

/// The times of `zone` at the owner `h`, as `type data time`.
fn at_h(zone: &Zone) -> Vec<String> {
    times(zone)
        .into_iter()
        .filter_map(|line| line.strip_prefix("h.home.arpa. ").map(str::to_owned))
        .collect()
}

/// A mark of `seconds` after the start of 2026-10-01.
fn mark_at(seconds: u64) -> String {
    let days = seconds / DAY;
    let hours = seconds % DAY / 3_600;
    format!(" ;refreshed=2026-10-{:02}T{hours:02}:00:00Z", 1 + days)
}

/// The A, AAAA, PTR and DHCID records of one name are one group (ADR-156 point 7, RFC 4703): with
/// an old A beside a fresh one, a repeat add of the old one moves neither, because the newest
/// member keeps the gate closed. Break: each record a group of its own.
#[test]
fn a_fresh_member_keeps_its_group_inside_the_interval() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh A 192.0.2.6{}\n",
        mark_at(0),
        mark_at(DAY + 12 * 3_600)
    ));
    let now = DAY_1 + 2 * DAY;
    let applied = checked(
        &zone,
        &[data("h", Class::IN, 300, a(5))],
        AgingNow::Running(time(now)),
    );
    assert!(applied.change.is_empty());
    assert_eq!(at_h(&applied.zone), at_h(&zone));
}

/// The snapshot is taken after the removals: with an old A and an old DHCID beside a fresh A, a
/// delete of the A set and an add of the old A again leaves the fresh A out of the snapshot, so
/// the old A and the DHCID move. Break: the snapshot of the zone before, the removals left in.
#[test]
fn the_snapshot_is_taken_after_the_removals() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh A 192.0.2.6{}\n\
         h DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(DAY + 12 * 3_600),
        mark_at(0)
    ));
    let now = DAY_1 + 2 * DAY;
    let updates = [
        bare("h", RecordType::A, Class::ANY),
        data("h", Class::IN, 300, a(5)),
    ];
    let applied = checked(&zone, &updates, AgingNow::Running(time(now)));
    assert_eq!(
        at_h(&applied.zone),
        [
            format!("A 192.0.2.5 {now}"),
            format!("DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {now}"),
        ]
    );
}

/// A static member is a trigger: a repeat add of a static A, or a delete and an add of it, moves
/// the old DHCID beside it, and the A stays static (A3P-001). Break: a static trigger ignored.
#[test]
fn a_static_member_moves_its_group() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0)
    ));
    let now = DAY_1 + 2 * DAY;
    let moved = [format!(
        "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {now}"
    )];
    for updates in [
        vec![data("h", Class::IN, 300, a(5))],
        vec![
            data("h", Class::NONE, 0, a(5)),
            data("h", Class::IN, 300, a(5)),
        ],
    ] {
        let applied = checked(&zone, &updates, AgingNow::Running(time(now)));
        assert_eq!(at_h(&applied.zone), moved);
        assert!(applied.change.changes_times_alone(&zone));
    }
}

/// A new member joins an old group: an AAAA and a second A, past the interval, in both orders of
/// the adds. Every timed member takes the same time, and the two changes are equal. Inside the
/// interval only the new members take the time. Breaks: the snapshot after the adds; a new member
/// that triggers nothing.
#[test]
fn a_new_member_joins_an_old_group() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    ));
    let aaaa = || {
        data(
            "h",
            Class::IN,
            300,
            RData::Aaaa(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
        )
    };
    let now = DAY_1 + 2 * DAY;
    let one = checked(
        &zone,
        &[aaaa(), data("h", Class::IN, 300, a(6))],
        AgingNow::Running(time(now)),
    );
    let other = checked(
        &zone,
        &[data("h", Class::IN, 300, a(6)), aaaa()],
        AgingNow::Running(time(now)),
    );
    assert_eq!(one.change, other.change);
    assert_eq!(
        at_h(&one.zone),
        [
            format!("A 192.0.2.5 {now}"),
            format!("A 192.0.2.6 {now}"),
            format!("AAAA 2001:db8::5 {now}"),
            format!("DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {now}"),
        ]
    );
    let early = DAY_1 + DAY / 2;
    let inside = checked(&zone, &[aaaa()], AgingNow::Running(time(early)));
    assert_eq!(
        at_h(&inside.zone),
        [
            format!("A 192.0.2.5 {DAY_1}"),
            format!("AAAA 2001:db8::5 {early}"),
            format!("DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {DAY_1}"),
        ]
    );
}

/// The renewal of RFC 4703 day by day over eight days: each day the client deletes the A set and
/// adds its A again, with the condition that its DHCID exists. With a no-refresh interval of seven
/// days, only the seventh day writes a transaction, a change of times alone, and the DHCID keeps
/// pace with the A. Break: the DHCID out of the group.
#[test]
fn a_renewal_day_by_day_writes_one_transaction() {
    let week = Duration::from_secs(7 * DAY);
    let mut zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    ))
    .with_policy(Some(policy(Some(Aging::new(week, week).unwrap()))));
    let mut written = Vec::new();
    for day in 1..=8 {
        let bytes = message(
            &[bare("h", RecordType::DHCID, Class::ANY)],
            &[
                bare("h", RecordType::A, Class::ANY),
                data("h", Class::IN, 300, a(5)),
            ],
        );
        let update = Update::parse(&bytes).unwrap();
        let reading = AgingNow::Running(time(DAY_1 + day * DAY));
        let applied = zone
            .update_aged(
                &update,
                SerialScheme::Increment,
                now(),
                reading,
                SENDER,
                false,
            )
            .unwrap();
        if !applied.change.is_empty() {
            assert!(applied.change.changes_times_alone(&zone));
            written.push(day);
        }
        zone = applied.zone;
    }
    assert_eq!(written, [7]);
    let seventh = DAY_1 + 7 * DAY;
    assert_eq!(
        at_h(&zone),
        [
            format!("A 192.0.2.5 {seventh}"),
            format!("DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {seventh}"),
        ]
    );
}

/// Another type at the name refreshes alone, with its own record as its snapshot: a repeat add of
/// an old TXT record at `h` moves the TXT and not the old A, and a repeat add of the A moves the A
/// and not the TXT. Break: a group of the whole name.
#[test]
fn another_type_at_the_name_refreshes_alone() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh TXT \"t\"{}\n",
        mark_at(0),
        mark_at(0)
    ));
    let now = DAY_1 + 2 * DAY;
    let txt = data(
        "h",
        Class::IN,
        300,
        RData::Txt(TxtData::new(b"\x01t").unwrap()),
    );
    let applied = checked(&zone, &[txt], AgingNow::Running(time(now)));
    assert_eq!(
        at_h(&applied.zone),
        [format!("A 192.0.2.5 {DAY_1}"), format!("TXT \"t\" {now}")]
    );
    let applied = checked(
        &zone,
        &[data("h", Class::IN, 300, a(5))],
        AgingNow::Running(time(now)),
    );
    assert_eq!(
        at_h(&applied.zone),
        [format!("A 192.0.2.5 {now}"), format!("TXT \"t\" {DAY_1}")]
    );
}

/// A policy for the sender of these tests of one rule: every name of the zone, the types `types`.
fn policy_of(types: UpdateTypes) -> UpdatePolicy {
    let rule = UpdateRule::new(
        vec![IpNet::parse("192.0.2.0/24").unwrap()],
        vec![NamePattern::parse("*.home.arpa").unwrap()],
        types,
        true,
    )
    .unwrap();
    UpdatePolicy::new(vec![rule])
        .unwrap()
        .with_aging(Some(intervals()))
}

/// A refresh moves only the members of its group that a rule of the sender covers at that name, by
/// type (ADR-167). With a rule for A alone, a repeat add of the A past the interval moves the A and
/// keeps the time of the DHCID, and with a rule for DHCID alone the other way round. The sweep
/// judges the group by its newest member, so it keeps both while the A is fresh (ADR-164). Review
/// found a refresh that moved a set the sender may not change (A3R-001). Break: move every member.
#[test]
fn a_refresh_moves_only_the_members_that_the_sender_may_change() {
    let lines = format!(
        "h A 192.0.2.5{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    );
    let dhcid = "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=";
    let now = DAY_1 + 2 * DAY;
    let only_a = aged_with_lines(&lines)
        .with_policy(Some(policy_of(UpdateTypes::Only(vec![RecordType::A]))));
    let applied = checked(
        &only_a,
        &[data("h", Class::IN, 300, a(5))],
        AgingNow::Running(time(now)),
    );
    assert_eq!(
        at_h(&applied.zone),
        [format!("A 192.0.2.5 {now}"), format!("{dhcid} {DAY_1}")]
    );
    let swept = applied
        .zone
        .expire(
            &intervals(),
            time(now + DAY),
            SerialScheme::Increment,
            now_system(),
        )
        .unwrap();
    assert_eq!(swept.outcome, crate::SweepOutcome::Nothing);
    let only_dhcid = aged_with_lines(&lines)
        .with_policy(Some(policy_of(UpdateTypes::Only(vec![RecordType::DHCID]))));
    let renew = [data(
        "h",
        Class::IN,
        300,
        record_of(&format!("h {dhcid}")).rdata,
    )];
    let applied = checked(&only_dhcid, &renew, AgingNow::Running(time(now)));
    assert_eq!(
        at_h(&applied.zone),
        [format!("A 192.0.2.5 {DAY_1}"), format!("{dhcid} {now}")]
    );
}

/// The time of the clock of these tests as a time of the system, for the serial of a sweep.
fn now_system() -> SystemTime {
    now()
}

/// A PTR is in the group (RFC 4703): an old timed PTR alone moves past the interval, and a repeat
/// add of a PTR moves the old DHCID beside it (A3R-003). Break: a PTR out of the group.
#[test]
fn a_ptr_refreshes_with_its_group() {
    let now = DAY_1 + 2 * DAY;
    let ptr = || data("h", Class::IN, 300, RData::Ptr(at("pc")));
    let alone = aged_with_lines(&format!("h PTR pc{}\n", mark_at(0)));
    let applied = checked(&alone, &[ptr()], AgingNow::Running(time(now)));
    assert_eq!(at_h(&applied.zone), [format!("PTR pc.home.arpa. {now}")]);
    let both = aged_with_lines(&format!(
        "h PTR pc{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    ));
    let applied = checked(&both, &[ptr()], AgingNow::Running(time(now)));
    assert_eq!(
        at_h(&applied.zone),
        [
            format!("PTR pc.home.arpa. {now}"),
            format!("DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {now}"),
        ]
    );
}

/// An add that a later change of the update deletes triggers nothing: with an old A and an old
/// DHCID, an add of the A and then its delete, past the interval, removes the A and keeps the time
/// of the DHCID (A3N2-001). Break: trigger the group of every traced record.
#[test]
fn an_add_deleted_again_triggers_nothing() {
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    ));
    let updates = [
        data("h", Class::IN, 300, a(5)),
        data("h", Class::NONE, 0, a(5)),
    ];
    let applied = checked(&zone, &updates, AgingNow::Running(time(DAY_1 + 2 * DAY)));
    assert!(applied.change.times().is_empty());
    assert_eq!(
        at_h(&applied.zone),
        [format!(
            "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= {DAY_1}"
        )]
    );
}

/// A fresh member that the update deletes and adds again counts as kept with its time, so it keeps
/// the gate closed beside old members. A member with a time in the future keeps it closed too
/// (A3N2-002). Breaks: the snapshot without the records removed and added again; a snapshot of
/// the times before the reading alone.
#[test]
fn a_kept_fresh_member_or_a_future_one_keeps_the_gate_closed() {
    let now = DAY_1 + 2 * DAY;
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh A 192.0.2.6{}\n\
         h DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(DAY + 12 * 3_600),
        mark_at(0)
    ));
    let again = [
        data("h", Class::NONE, 0, a(6)),
        data("h", Class::IN, 300, a(6)),
    ];
    let applied = checked(&zone, &again, AgingNow::Running(time(now)));
    assert!(applied.change.is_empty());
    let future = aged_with_lines(&format!(
        "h A 192.0.2.5{}\n\
         h DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= \
         ;refreshed=9999-12-31T23:59:59Z\n",
        mark_at(0)
    ));
    let applied = checked(
        &future,
        &[data("h", Class::IN, 300, a(5))],
        AgingNow::Running(time(now)),
    );
    assert!(applied.change.is_empty());
}

/// One repeat add at a name of 50,000 timed A records past the interval moves the whole group in
/// one frame, and the keys that it computes stay linear in the group. A frame of an update is
/// bounded by the zone, not by the bound of the sweep (A3N2-006). Break: a scan of the name for
/// each moved member.
#[test]
fn a_refresh_of_a_large_group_costs_the_group() {
    let zone = big(50_000);
    crate::RECORD_KEYS.with(|count| count.set(0));
    let applied = aged_update(
        &zone,
        &[data(
            "big",
            Class::IN,
            300,
            RData::A(Ipv4Addr::new(10, 0, 0, 0)),
        )],
        AgingNow::Running(time(DAY_1 + 2 * DAY)),
    );
    let keys = crate::RECORD_KEYS.with(core::cell::Cell::get);
    assert_eq!(applied.change.times().len(), 50_000);
    assert!(applied.change.changes_times_alone(&zone));
    assert!(keys < 10 * 51_000, "{keys} keys");
}

/// A rule of `from` for the types `types` at every name of the zone, over UDP where `udp` says so.
fn rule_of(from: &str, types: UpdateTypes, udp: bool) -> UpdateRule {
    UpdateRule::new(
        vec![IpNet::parse(from).unwrap()],
        vec![NamePattern::parse("*.home.arpa").unwrap()],
        types,
        udp,
    )
    .unwrap()
}

/// A refresh reads the rules of its own sender and its own transport (ADR-167). The sender has a
/// rule for A over UDP and a rule for DHCID over TCP alone, and another sender has a DHCID rule
/// over UDP. A renewal of the A over UDP moves the A and keeps the DHCID, over TCP it moves both,
/// and an IPv4 sender written as an IPv6 address mapped from it reads as itself (A3F-002). Breaks:
/// the sender of a rule not read; its transport not read.
#[test]
fn a_refresh_reads_the_rules_of_its_sender_and_its_transport() {
    let rules = vec![
        rule_of("192.0.2.1/32", UpdateTypes::Only(vec![RecordType::A]), true),
        rule_of(
            "192.0.2.1/32",
            UpdateTypes::Only(vec![RecordType::DHCID]),
            false,
        ),
        rule_of(
            "198.51.100.1/32",
            UpdateTypes::Only(vec![RecordType::DHCID]),
            true,
        ),
    ];
    let zone = aged_with_lines(&format!(
        "h A 192.0.2.5{}\nh DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA={}\n",
        mark_at(0),
        mark_at(0)
    ))
    .with_policy(Some(
        UpdatePolicy::new(rules)
            .unwrap()
            .with_aging(Some(intervals())),
    ));
    let dhcid = "DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=";
    let at = DAY_1 + 2 * DAY;
    let bytes = update_message(&[data("h", Class::IN, 300, a(5))]);
    let update = Update::parse(&bytes).unwrap();
    let mapped: std::net::IpAddr = "::ffff:192.0.2.1".parse().unwrap();
    for (sender, udp, moved) in [
        (SENDER, true, false),
        (SENDER, false, true),
        (mapped, false, true),
    ] {
        let applied = zone
            .update_aged(
                &update,
                SerialScheme::Increment,
                now(),
                AgingNow::Running(time(at)),
                sender,
                udp,
            )
            .unwrap();
        let other = if moved { at } else { DAY_1 };
        assert_eq!(
            at_h(&applied.zone),
            [format!("A 192.0.2.5 {at}"), format!("{dhcid} {other}")],
            "{sender} over UDP {udp}"
        );
    }
}

/// The rules of the sender are read once for an update, and the answer of each owner and type is
/// kept: a refresh of a group of 50,000 timed A records under a policy of 200 rules of the sender
/// visits the rules a few hundred times, not 50,000 times 200 (A3F-001). Break: ask the rules for
/// each member.
#[test]
fn a_refresh_reads_the_rules_once_for_each_owner_and_type() {
    let mut rules: Vec<UpdateRule> = (0..199)
        .map(|at| {
            UpdateRule::new(
                vec![IpNet::parse("192.0.2.0/24").unwrap()],
                vec![NamePattern::parse(&format!("n{at}.home.arpa")).unwrap()],
                UpdateTypes::Every,
                true,
            )
            .unwrap()
        })
        .collect();
    rules.push(rule_of("192.0.2.0/24", UpdateTypes::Every, true));
    let zone = big(50_000).with_policy(Some(
        UpdatePolicy::new(rules)
            .unwrap()
            .with_aging(Some(intervals())),
    ));
    crate::policy::RULE_VISITS.with(|visits| visits.set(0));
    let applied = aged_update(
        &zone,
        &[data(
            "big",
            Class::IN,
            300,
            RData::A(Ipv4Addr::new(10, 0, 0, 0)),
        )],
        AgingNow::Running(time(DAY_1 + 2 * DAY)),
    );
    let visits = crate::policy::RULE_VISITS.with(core::cell::Cell::get);
    assert_eq!(applied.change.times().len(), 50_000);
    assert!(visits <= 1_000, "{visits} rules visited");
}
