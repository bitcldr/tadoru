//! The stale groups and the protection of a sweep (A4a of `10-dynamic-updates-later.md`), each case
//! with its zone, its times and what goes and stays written out.

use super::*;
use crate::ZoneId;
use dns_proto::Name;
use std::time::Duration;

/// 2026-10-01T00:00:00Z and 2026-10-02T00:00:00Z, the old and the fresh mark of these tests.
const OLD: u64 = 1_790_812_800;
const FRESH: u64 = 1_790_899_200;
const OLD_MARK: &str = " ;refreshed=2026-10-01T00:00:00Z";
const FRESH_MARK: &str = " ;refreshed=2026-10-02T00:00:00Z";

/// Intervals of one hour each, so a record is stale two hours after its time.
fn aging() -> Aging {
    Aging::new(Duration::from_secs(3_600), Duration::from_secs(3_600)).unwrap()
}

/// One hour past the fresh mark: the old mark is past both intervals, the fresh one inside them.
fn now() -> Refreshed {
    Refreshed::new(FRESH + 3_600).unwrap()
}

/// The zone `home.arpa` of `lines`, after a SOA and the NS of the apex at `ns`.
fn zone(lines: &str) -> Zone {
    let text = format!("$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\n{lines}");
    let text = text
        .replace("{old}", OLD_MARK)
        .replace("{fresh}", FRESH_MARK);
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap()
}

/// What a sweep at `now` removes and keeps, every group together and sorted: `owner type`, and
/// the reason of a kept record after it.
fn swept(zone: &Zone, now: Refreshed) -> (Vec<String>, Vec<String>) {
    let text = |record: &Record<'static>| {
        format!(
            "{} {}",
            record.name.to_string().to_ascii_lowercase(),
            record.record_type()
        )
    };
    let (mut removes, mut kept) = (Vec::new(), Vec::new());
    for group in zone.stale(&aging(), now) {
        removes.extend(group.removes.iter().map(text));
        kept.extend(
            group
                .kept
                .iter()
                .map(|(record, why)| format!("{} {why:?}", text(record))),
        );
    }
    removes.sort();
    kept.sort();
    (removes, kept)
}

fn none() -> (Vec<String>, Vec<String>) {
    (Vec::new(), Vec::new())
}

/// The deadline is the time past both intervals, and an overflow is no deadline: tested at the
/// edge of a u64, which no time of a record reaches, so the check of the overflow can fail.
/// Break: add the intervals with `+` or `saturating_add`.
#[test]
fn a_deadline_that_overflows_is_never_reached() {
    assert_eq!(deadline(OLD, 3_600, 3_600), Some(OLD + 7_200));
    assert_eq!(deadline(u64::MAX - 10, 5, 5), Some(u64::MAX));
    assert_eq!(deadline(u64::MAX - 10, 6, 5), None);
    assert_eq!(deadline(u64::MAX, 1, 0), None);
}

/// A lone record is stale at its deadline exactly, and not one second before it. A time in the
/// future of `now` is not stale (ADR-156 point 6). Breaks: `>` for `>=`; a deadline of the
/// no-refresh interval alone.
#[test]
fn a_lone_record_is_stale_at_its_deadline_and_not_before() {
    let old = zone("note TXT \"a\"{old}\n");
    let at = |seconds: u64| Refreshed::new(seconds).unwrap();
    assert_eq!(
        swept(&old, at(OLD + 7_200)),
        (vec!["note.home.arpa. TXT".to_owned()], Vec::new())
    );
    assert_eq!(swept(&old, at(OLD + 7_199)), none());
    assert_eq!(swept(&old, at(OLD + 3_600)), none());
    let future = zone("note TXT \"a\"{fresh}\n");
    assert_eq!(swept(&future, at(OLD + 7_200)), none());
}

/// A group of RFC 4703 is stale by its newest member: an old A beside a fresh AAAA stays, and two
/// old members go together. A static DHCID beside two old A records stays, and the A records go.
/// Another type at the owner is a group of its own. A PTR is in the group: an old PTR beside a
/// fresh A stays, and an old PTR beside an old A goes with it. Breaks: judge a group by its oldest
/// member; a group of the whole owner; a PTR out of the group.
#[test]
fn a_group_is_stale_by_its_newest_member() {
    let ptr = zone("h PTR x.example.{old}\nh A 192.0.2.7{fresh}\n");
    assert_eq!(swept(&ptr, now()), none());
    let ptr_old = zone("h PTR x.example.{old}\nh A 192.0.2.7{old}\n");
    assert_eq!(
        swept(&ptr_old, now()),
        (
            vec!["h.home.arpa. A".to_owned(), "h.home.arpa. PTR".to_owned()],
            Vec::new()
        )
    );
    let mixed = zone("h A 192.0.2.5{old}\nh AAAA 2001:db8::5{fresh}\nh TXT \"t\"{old}\n");
    assert_eq!(
        swept(&mixed, now()),
        (vec!["h.home.arpa. TXT".to_owned()], Vec::new())
    );
    let both = zone("h A 192.0.2.5{old}\nh AAAA 2001:db8::5{old}\n");
    assert_eq!(
        swept(&both, now()),
        (
            vec!["h.home.arpa. A".to_owned(), "h.home.arpa. AAAA".to_owned()],
            Vec::new()
        )
    );
    let dhcid = "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=";
    let with_static = zone(&format!(
        "h A 192.0.2.5{{old}}\nh A 192.0.2.6{{old}}\nh DHCID {dhcid}\n"
    ));
    assert_eq!(
        swept(&with_static, now()),
        (
            vec!["h.home.arpa. A".to_owned(), "h.home.arpa. A".to_owned()],
            Vec::new()
        )
    );
}

/// The address of a server of the apex stays, and the rest of its stale group goes: an old timed A
/// of `ns` stays, kept as `NsAddress`, and the old DHCID beside it goes. With a static A the DHCID
/// goes too. A fresh protected member keeps its whole group: a fresh A of `ns` keeps the old DHCID.
/// An old AAAA of `ns` stays as its A does. Review found the protection of one member read as the
/// protection of its group (A4P-004). Breaks: protect a whole group for one member; leave the
/// protected members out of the newest; protect the A records of a server alone.
#[test]
fn an_address_of_a_server_of_the_apex_stays_and_its_group_goes() {
    let dhcid = "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=";
    let ns_dhcid = vec!["ns.home.arpa. DHCID".to_owned()];
    let old = zone(&format!(
        "ns A 192.0.2.1{{old}}\nns AAAA 2001:db8::1{{old}}\nns DHCID {dhcid}{{old}}\n"
    ));
    assert_eq!(
        swept(&old, now()),
        (
            ns_dhcid.clone(),
            vec![
                "ns.home.arpa. A NsAddress".to_owned(),
                "ns.home.arpa. AAAA NsAddress".to_owned()
            ]
        )
    );
    let fixed = zone(&format!("ns A 192.0.2.1\nns DHCID {dhcid}{{old}}\n"));
    assert_eq!(swept(&fixed, now()), (ns_dhcid, Vec::new()));
    let fresh = zone(&format!(
        "ns A 192.0.2.1{{fresh}}\nns DHCID {dhcid}{{old}}\n"
    ));
    assert_eq!(swept(&fresh, now()), none());
}

/// A server outside the zone protects no record of it: with the NS of the apex at
/// `ns.example.org.`, an old timed A at `ns` goes. Break: protect every address at the owner of a
/// target, inside the zone or not.
#[test]
fn a_server_outside_the_zone_protects_nothing() {
    let text = format!(
        "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns.example.org.\n\
         ns A 192.0.2.1{OLD_MARK}\n"
    );
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    assert_eq!(
        swept(&zone, now()),
        (vec!["ns.home.arpa. A".to_owned()], Vec::new())
    );
}

/// A delegation stays whole: the NS records of a cut and its glue stay, kept as `Glue`, and its DS
/// record goes (D2 of the plan). An address of a server of a cut elsewhere in the zone stays too.
/// An address that the apex and a cut both name is `NsAddress`. An AAAA glue record stays as its A
/// does (ADR-164). Breaks: drop the protection of the glue; protect the DS; take `Glue` before
/// `NsAddress`; protect the A records of a server alone.
#[test]
fn a_delegation_keeps_its_ns_records_and_its_glue() {
    let digest = "0000000000000000000000000000000000000000000000000000000000000000";
    let cut = zone(&format!(
        "lab NS ns.lab{{old}}\nlab DS 12345 13 2 {digest}{{old}}\nns.lab A 192.0.2.53{{old}}\n\
         ns.lab AAAA 2001:db8::53{{old}}\n"
    ));
    assert_eq!(
        swept(&cut, now()),
        (
            vec!["lab.home.arpa. DS".to_owned()],
            vec![
                "lab.home.arpa. NS Glue".to_owned(),
                "ns.lab.home.arpa. A Glue".to_owned(),
                "ns.lab.home.arpa. AAAA Glue".to_owned()
            ]
        )
    );
    let elsewhere = zone("lab NS www\nwww A 192.0.2.80{old}\n");
    assert_eq!(
        swept(&elsewhere, now()),
        (Vec::new(), vec!["www.home.arpa. A Glue".to_owned()])
    );
    let both = zone("lab NS ns\nns A 192.0.2.1{old}\n");
    assert_eq!(
        swept(&both, now()),
        (Vec::new(), vec!["ns.home.arpa. A NsAddress".to_owned()])
    );
}

/// Two cuts whose servers sit below each other, each with its glue (RFC 9471 section 2.3), keep
/// their NS records and both glue records. Break: protect only the glue below the cut that names
/// it.
#[test]
fn cuts_in_a_cycle_keep_their_glue() {
    let zone =
        zone("a NS ns.b{old}\nb NS ns.a{old}\nns.a A 192.0.2.1{old}\nns.b A 192.0.2.2{old}\n");
    assert_eq!(
        swept(&zone, now()),
        (
            Vec::new(),
            vec![
                "a.home.arpa. NS Glue".to_owned(),
                "b.home.arpa. NS Glue".to_owned(),
                "ns.a.home.arpa. A Glue".to_owned(),
                "ns.b.home.arpa. A Glue".to_owned(),
            ]
        )
    );
}

/// The SOA and the NS records of the apex never go: the NS of the apex with an old mark is kept as
/// `NsAddress`. Break: protect no NS record of the apex.
#[test]
fn the_ns_records_of_the_apex_stay() {
    let text =
        format!("$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns.example.org.{OLD_MARK}\n");
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    assert_eq!(
        swept(&zone, now()),
        (Vec::new(), vec!["home.arpa. NS NsAddress".to_owned()])
    );
}
