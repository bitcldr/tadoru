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
    zone.update_aged(&update, SerialScheme::Increment, now(), reading)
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
            Ttl::new(300).unwrap(),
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
