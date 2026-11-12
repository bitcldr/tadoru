//! The stale groups and the protection of a sweep (A4a of `10-dynamic-updates-later.md`), each case
//! with its zone, its times and what goes and stays written out.

use super::*;
use crate::ZoneId;
use dns_proto::Name;
use std::time::{Duration, SystemTime};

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

/// One sweep of `zone` at `now`, with the scheme `Increment`.
fn sweep(zone: &Zone, now: Refreshed) -> Sweep {
    zone.expire(
        &aging(),
        now,
        SerialScheme::Increment,
        SystemTime::UNIX_EPOCH,
    )
    .unwrap()
}

/// The change and the zone after of a sweep that removes records.
fn removes(sweep: &Sweep) -> (&Change, &Zone) {
    match &sweep.outcome {
        SweepOutcome::Removes { change, zone } => (change, &**zone),
        other => panic!("a sweep that removes records: {other:?}"),
    }
}

/// The owners of the records that a change removes, past its SOA, in the order of the change.
fn owners(change: &Change) -> Vec<String> {
    change.removed[1..]
        .iter()
        .map(|record| record.name.to_string().to_ascii_lowercase())
        .collect()
}

/// `count` A records at `owner` with the time `mark`, one line each.
fn addresses(owner: &str, count: usize, mark: &str) -> String {
    (0..count)
        .map(|at| {
            format!(
                "{owner} A 10.{}.{}.{}{mark}\n",
                at / 65_536,
                at / 256 % 256,
                at % 256
            )
        })
        .collect()
}

/// A mark of the day `day` of October 2026.
fn mark(day: u32) -> String {
    format!(" ;refreshed=2026-10-{day:02}T00:00:00Z")
}

/// Ten days after the marks of these tests, so every mark of October up to the 9th is stale.
fn later() -> Refreshed {
    Refreshed::new(OLD + 10 * 86_400).unwrap()
}

/// The frame of a sweep is the SOA as the zone holds it, a SOA TTL of 300 with a minimum of 30 kept
/// as written, then the SOA with its serial moved once, by the scheme and the time of the serial,
/// not the time of the clock of aging (A4P-011, A4P-012). It replays onto the zone before to the
/// zone after, and the bound of the text that it carries is the bound of the zone after. The header
/// that the sweep counts is the header that `Transaction::write` writes. Breaks: the SOA of a
/// negative answer; the serial from the time of the clock; a header of another size. The count
/// of each record is held by `the_bound_of_one_mib_counts_the_frame_exactly` (A4N-003).
#[test]
fn a_sweep_writes_the_soa_as_held_and_moves_its_serial_once() {
    let text = format!(
        "$TTL 300\n@ 300 SOA ns admin 1 3600 600 604800 30\n@ NS ns\nns A 192.0.2.53{OLD_MARK}\n\
         note TXT \"a\"{OLD_MARK}\n"
    );
    let zone = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text,
    )
    .unwrap();
    let serial_now = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    let swept = zone
        .expire(&aging(), now(), SerialScheme::UnixTime, serial_now)
        .unwrap();
    let (change, after) = removes(&swept);
    assert_eq!(change.removed[0].ttl.seconds(), 300);
    assert_eq!(change.added.len(), 1);
    assert_eq!(change.added[0].ttl.seconds(), 300);
    assert_eq!(
        swept.kept,
        Kept {
            ns_address: 1,
            ..Kept::default()
        }
    );
    assert_eq!(after.soa().serial, 2_000_000_000);
    assert_eq!(owners(change), ["note.home.arpa."]);
    let frame =
        crate::journal::Transaction::change(1, (1, 2_000_000_000), 0, [0; 16], change).unwrap();
    assert_eq!(&zone.replay(&frame).unwrap(), after);
    assert_eq!(
        change.text_bound_after(&zone, zone.text_bound()),
        Some(after.text_bound())
    );
    let mut bytes = Vec::new();
    frame.write(&mut bytes).unwrap();
    let counted = FRAME_FIXED
        + change
            .removed
            .iter()
            .map(|record| record_octets(record).unwrap() + 1)
            .sum::<u64>()
        + change
            .added
            .iter()
            .map(|record| record_octets(record).unwrap() + 9)
            .sum::<u64>();
    assert_eq!(counted, u64::try_from(bytes.len()).unwrap());
}

/// The change lists the records that a sweep removes in the order of the zone: the owner, the
/// type, the canonical data. The keys of the groups put the address group at `z` before the TXT
/// records at `a` and `m`, and the order of the lines is another again. Break: the records in the
/// order of the groups.
#[test]
fn a_sweep_removes_in_the_order_of_the_zone() {
    let zone =
        zone("z AAAA 2001:db8::1{old}\nm TXT \"m\"{old}\nz A 192.0.2.1{old}\na TXT \"a\"{old}\n");
    let swept = sweep(&zone, now());
    let (change, _) = removes(&swept);
    assert_eq!(
        owners(change),
        [
            "a.home.arpa.",
            "m.home.arpa.",
            "z.home.arpa.",
            "z.home.arpa."
        ]
    );
    assert_eq!(change.removed[3].record_type(), RecordType::A);
}

/// The bound of a sweep holds 1,000 removed records and a frame of 1 MiB, both taken in. The
/// journal format holds a count of a u32, and the writer a whole frame of `MAX_FRAME` (A4P-013,
/// SW-002). Breaks: `<` for `<=`; the hard limit one less; the limit of a u32 for the length.
#[test]
fn the_bounds_take_their_edges() {
    assert!(LIMITS.within(1_000, 1 << 20));
    assert!(!LIMITS.within(1_000, (1 << 20) + 1));
    assert!(!LIMITS.within(1_001, 1 << 20));
    let most = u64::try_from(crate::journal::MAX_FRAME).unwrap();
    assert!(LIMITS.representable(usize::try_from(u32::MAX).unwrap(), most));
    assert!(!LIMITS.representable(usize::try_from(u32::MAX).unwrap() + 1, 100));
    assert!(!LIMITS.representable(1, most + 1));
}

/// A group that the journal format cannot hold, even in a frame of its own, is kept as `bound`, and
/// the sweep goes on to the groups after it. A first group past the bound goes alone, and the rest
/// waits. The limits of the format here are small, as no zone of this build reaches them (A4C-005,
/// A4N-007). Breaks: the limit of the format judged after the bound; no first group alone; a group
/// past the format taken.
#[test]
fn a_group_past_the_format_is_kept_and_the_sweep_goes_on() {
    let small = Limits {
        records: 1_000,
        octets: 1_000,
        format_records: 10,
        format_length: 500,
    };
    let selection = |taken: Vec<usize>, bound: usize, left: usize| Selection { taken, bound, left };
    assert_eq!(
        select(&[(1, 10), (5, 1_000), (1, 10)], 100, small),
        selection(vec![0, 2], 5, 0)
    );
    assert_eq!(
        select(&[(10, 10), (1, 10)], 100, small),
        selection(vec![1], 10, 0)
    );
    let few = Limits {
        records: 2,
        octets: 1_000,
        format_records: 100,
        format_length: 5_000,
    };
    assert_eq!(
        select(&[(3, 10), (1, 10)], 100, few),
        selection(vec![0], 0, 1)
    );
    assert_eq!(
        select(&[(1, 10), (3, 10), (1, 10)], 100, few),
        selection(vec![0], 0, 4)
    );
}

/// `count` DHCID records at `owner`, each of its own data, with the time `mark`.
fn dhcids(owner: &str, count: usize, mark: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let base64 = |bytes: [u8; 3]| -> String {
        let n = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        (0..4)
            .rev()
            .map(|at| char::from(ALPHABET[usize::try_from(n >> (6 * at) & 63).unwrap()]))
            .collect()
    };
    (0..count)
        .map(|at| {
            let [high, low] = u16::try_from(at).unwrap().to_be_bytes();
            format!(
                "{owner} DHCID {}{}{mark}\n",
                base64([0, 2, 1]),
                base64([high, low, 0])
            )
        })
        .collect()
}

/// Groups of one age go by the least record of the whole group, its protected members included.
/// The group of RFC 4703 at `ns` holds its protected A and 1,000 DHCID records, and a TXT record at
/// `ns` is a group of its own. The A orders before the TXT, so the 1,000 DHCID records go and the
/// TXT waits. Review found the least record that a group removes in that place, which took the TXT
/// and left the 1,000 (A4C-003). Break: the least record that the group removes.
#[test]
fn groups_of_one_age_go_by_the_least_record_of_the_whole_group() {
    let zone = zone(&format!(
        "ns A 192.0.2.1{}\n{}ns TXT \"t\"{}\n",
        mark(1),
        dhcids("ns", 1_000, &mark(1)),
        mark(1)
    ));
    let swept = sweep(&zone, later());
    let (change, _) = removes(&swept);
    assert_eq!(change.removed.len(), 1_001);
    assert!(
        change.removed[1..]
            .iter()
            .all(|record| record.record_type() == RecordType::DHCID)
    );
    assert_eq!(
        swept.kept,
        Kept {
            ns_address: 1,
            left: 1,
            ..Kept::default()
        }
    );
}

/// Groups go whole and the oldest first, where the bound takes part of the list. A group of 999
/// records at `z`, the oldest, goes with the lone TXT at `a`, and the TXT at `b`, the newest, waits
/// (left 1), though the zone holds `a` and `b` before `z`. With all three of one age, and `b`
/// written first, `a` and `b` go by canonical order and the group at `z` waits (left 999), where
/// the order of the keys of the groups puts the group at `z` first. The frame lists the records in
/// the order of the zone. Review found an order test that every order passed (A4P-005). Breaks:
/// the zone order for the age order; the order of the keys of the groups for the canonical order;
/// a group split at the bound; the frame in the order of the ages.
#[test]
fn groups_go_whole_and_oldest_first_within_the_bound() {
    let by_age = zone(&format!(
        "{}b TXT \"b\"{}\na TXT \"a\"{}\n",
        addresses("z", 999, &mark(1)),
        mark(3),
        mark(2)
    ));
    let swept = sweep(&by_age, later());
    let (change, _) = removes(&swept);
    let taken = owners(change);
    assert_eq!(taken.len(), 1_000);
    assert_eq!(taken[0], "a.home.arpa.");
    assert!(taken[1..].iter().all(|owner| owner == "z.home.arpa."));
    assert_eq!(swept.kept.left, 1);
    let same_age = zone(&format!(
        "{}b TXT \"b\"{}\na TXT \"a\"{}\n",
        addresses("z", 999, &mark(2)),
        mark(2),
        mark(2)
    ));
    let swept = sweep(&same_age, later());
    assert_eq!(owners(removes(&swept).0), ["a.home.arpa.", "b.home.arpa."]);
    assert_eq!(swept.kept.left, 999);
    let together = zone(&format!(
        "{}a TXT \"a\"{}\n",
        addresses("z", 999, &mark(1)),
        mark(2)
    ));
    let swept = sweep(&together, later());
    assert_eq!(owners(removes(&swept).0).len(), 1_000);
    assert_eq!(swept.kept.left, 0);
}

/// A group of 1,001 records goes alone in a sweep of its own where it is the first. Where an older
/// record goes first, the group waits for the next sweep, and goes alone then. Breaks: take no
/// group past the bound; split a group at the bound.
#[test]
fn a_group_of_1001_records_goes_alone() {
    let big = zone(&addresses("z", 1_001, &mark(2)));
    let swept = sweep(&big, later());
    assert_eq!(owners(removes(&swept).0).len(), 1_001);
    assert_eq!(swept.kept, Kept::default());
    let behind = zone(&format!(
        "{}a TXT \"a\"{}\n",
        addresses("z", 1_001, &mark(2)),
        mark(1)
    ));
    let swept = sweep(&behind, later());
    let (change, after) = removes(&swept);
    assert_eq!(owners(change), ["a.home.arpa."]);
    assert_eq!(swept.kept.left, 1_001);
    let next = sweep(after, later());
    assert_eq!(owners(removes(&next).0).len(), 1_001);
    assert_eq!(next.kept.left, 0);
}

/// A group past 1 MiB by its octets alone, twenty DHCID records of 60,000 octets at one name, goes
/// alone where it is the first, and waits behind an older record. Break: the bound by records
/// alone.
#[test]
fn a_group_past_one_mib_goes_alone() {
    let dhcid = |at: usize| format!("{at:04}{}", "A".repeat(79_996));
    let group: String = (0..20)
        .map(|at| format!("h DHCID {}{}\n", dhcid(at), mark(2)))
        .collect();
    let first = zone(&group);
    let swept = sweep(&first, later());
    assert_eq!(owners(removes(&swept).0).len(), 20);
    let behind = zone(&format!("{group}a TXT \"a\"{}\n", mark(1)));
    let swept = sweep(&behind, later());
    assert_eq!(owners(removes(&swept).0), ["a.home.arpa."]);
    assert_eq!(swept.kept.left, 20);
}

/// The sweep is all or nothing: where the zone after breaks a rule of a zone, it removes nothing
/// and gives the change that it meant to make. An MX names `mail`, whose one A
/// record is stale, and a wildcard CNAME covers `mail` once that record goes, so the MX names an
/// alias (A4P-009). The kept counts stay those of the sweep. Break: return the zone after whatever
/// its rules say.
#[test]
fn a_sweep_whose_zone_after_breaks_a_rule_removes_nothing() {
    let zone = zone(&format!(
        "@ MX 10 mail\nmail A 192.0.2.25{OLD_MARK}\n* CNAME elsewhere.example.\n\
         lab NS ns.lab{OLD_MARK}\nns.lab A 192.0.2.53\n"
    ));
    let swept = sweep(&zone, now());
    let SweepOutcome::Refused { error, change } = &swept.outcome else {
        panic!("{:?}", swept.outcome);
    };
    assert!(matches!(error, ZoneError::TargetIsAlias { .. }), "{error}");
    assert_eq!(owners(change), ["mail.home.arpa."]);
    assert_eq!(swept.kept.glue, 1);
}

/// Nothing stale gives `Nothing` and no serial move, and a zone that no sweep takes is refused: a
/// zone that this build makes itself, one turned off, one stopped and one frozen (A4P-010). Breaks:
/// drop any of the four checks.
#[test]
fn a_zone_that_no_sweep_takes_is_refused() {
    let fresh = zone("note TXT \"a\"{fresh}\n");
    assert_eq!(sweep(&fresh, now()).outcome, SweepOutcome::Nothing);
    let old = zone("note TXT \"a\"{old}\n");
    let refused = |zone: &Zone| {
        zone.expire(
            &aging(),
            now(),
            SerialScheme::Increment,
            SystemTime::UNIX_EPOCH,
        )
        .unwrap_err()
    };
    let mut built_in = old.clone();
    built_in.origin = Origin::BuiltIn;
    assert_eq!(refused(&built_in), NotSwept::BuiltIn);
    assert_eq!(refused(&old.clone().with_enabled(false)), NotSwept::Off);
    assert_eq!(
        refused(&old.clone().with_stopped("damaged".into())),
        NotSwept::Stopped
    );
    let frozen = old.clone().with_frozen(Some(crate::journal::Frozen {
        sequence: 1,
        serial: 1,
        since: 0,
    }));
    assert_eq!(refused(&frozen), NotSwept::Frozen);
}

/// A sweep gives one change for one text, whatever the zone value and the order of its lines: two
/// zones read apart from one text, and from its lines in the other order, give the same change and
/// the same frame (A4P-007). The bound takes part of the groups: 995 old A records at `z`, five old
/// TXT records and five newer ones. The five old TXT records order before `z` and go with it, and
/// the five newer wait. Review found a test of the order of the lines that no bound reached
/// (A4N-003). Breaks: the sort of the groups dropped, which takes them in the order of their keys.
#[test]
fn a_sweep_gives_one_change_for_one_text() {
    let lines: Vec<String> = addresses("z", 995, &mark(1))
        .lines()
        .map(|line| format!("{line}\n"))
        .chain((0..10).map(|at| {
            let day = if at < 5 { 2 } else { 1 };
            format!("t{at} TXT \"x\"{}\n", mark(day))
        }))
        .collect();
    let forward: String = lines.concat();
    let backward: String = lines.iter().rev().cloned().collect();
    let frame = |text: &str| {
        let swept = sweep(&zone(text), later());
        let (change, _) = removes(&swept);
        let mut bytes = Vec::new();
        crate::journal::Transaction::change(1, (1, 2), 0, [0; 16], change)
            .unwrap()
            .write(&mut bytes)
            .unwrap();
        (change.clone(), swept.kept, bytes)
    };
    let one = frame(&forward);
    assert_eq!(one.0.removed.len(), 1_001);
    let txt: Vec<String> = owners(&one.0)
        .into_iter()
        .filter(|owner| owner.starts_with('t'))
        .collect();
    assert_eq!(
        txt,
        ["t5", "t6", "t7", "t8", "t9"].map(|owner| format!("{owner}.home.arpa."))
    );
    assert_eq!(one.1.left, 5);
    assert_eq!(frame(&forward), one);
    assert_eq!(frame(&backward), one);
}

/// Seventeen TXT records of 58,880 octets each, and one at `zz` past them in canonical order whose
/// strings carry `extra` octets more than one empty string, all of one age.
fn near_one_mib(extra: usize) -> Zone {
    let full = format!("\"{}\" ", "x".repeat(255)).repeat(230);
    let mut lines: String = (0..17)
        .map(|at| format!("t{at:02} TXT {full}{}\n", mark(1)))
        .collect();
    let (strings, rest) = (extra / 256, extra % 256);
    let tail = format!("\"{}\" ", "y".repeat(255)).repeat(strings);
    lines.push_str(&format!(
        "zz TXT {tail}\"{}\"{}\n",
        "z".repeat(rest),
        mark(1)
    ));
    zone(&lines)
}

/// The frame of `change` as the journal writes it.
fn frame_octets(change: &Change) -> usize {
    let mut bytes = Vec::new();
    crate::journal::Transaction::change(1, (1, 2), 0, [0; 16], change)
        .unwrap()
        .write(&mut bytes)
        .unwrap();
    bytes.len()
}

/// The bound of 1 MiB counts the frame as the journal writes it, octet for octet: a sweep whose
/// frame is 1 MiB exactly takes the last record, and one octet more leaves it for a later sweep
/// (A4P-013). Breaks: `<` for `<=`; one octet less or more per record, or in the header; the
/// SOA after left out of the count.
#[test]
fn the_bound_of_one_mib_counts_the_frame_exactly() {
    let small = sweep(&near_one_mib(0), later());
    let (change, _) = removes(&small);
    assert_eq!(change.removed.len(), 19);
    let need = (1 << 20) - frame_octets(change);
    let edge = sweep(&near_one_mib(need), later());
    let (change, _) = removes(&edge);
    assert_eq!(frame_octets(change), 1 << 20);
    assert_eq!(edge.kept.left, 0);
    let past = sweep(&near_one_mib(need + 1), later());
    let (change, _) = removes(&past);
    assert_eq!(change.removed.len(), 18);
    assert_eq!(past.kept.left, 1);
}

/// The zone of most seeds of `zone_expire`: a server of the apex and a delegation with its glue and
/// a DS, all timed in September 2026, each server with an A and an AAAA record, a second server
/// of the delegation that the apex names too, a
/// host with an A, an AAAA and a DHCID record of three times, a lone TXT record, one at its
/// deadline in the seed `early`, and a static address. The SOA has a minimum below its TTL, so its
/// negative form is another record.
const SEED_ZONE: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 30\n@ NS ns\n\
    ns A 192.0.2.53 ;refreshed=2026-09-02T00:00:00Z\n\
    ns AAAA 2001:db8::53 ;refreshed=2026-09-02T00:00:00Z\n\
    lab NS ns.lab ;refreshed=2026-09-02T00:00:00Z\n\
    lab DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF \
    ;refreshed=2026-09-02T00:00:00Z\n\
    ns.lab A 192.0.2.54 ;refreshed=2026-09-02T00:00:00Z\n\
    ns.lab AAAA 2001:db8::54 ;refreshed=2026-09-02T00:00:00Z\n\
    lab NS ns ;refreshed=2026-09-02T00:00:00Z\n\
    pc A 192.0.2.10 ;refreshed=2026-09-03T00:00:00Z\n\
    pc AAAA 2001:db8::10 ;refreshed=2026-09-20T00:00:00Z\n\
    pc DHCID AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA= ;refreshed=2026-09-10T00:00:00Z\n\
    note TXT \"x\" ;refreshed=2026-09-05T00:00:00Z\n\
    edge TXT \"e\" ;refreshed=2026-09-10T22:00:00Z\n\
    static A 192.0.2.99\n";

/// A zone of a seed of `zone_expire` whose sweep a rule refuses: an MX names `mail`, whose one A
/// record is stale, and a wildcard CNAME covers `mail` once that record goes.
const SEED_REFUSED: &str = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\n\
    ns A 192.0.2.53\n@ MX 10 mail\nmail A 192.0.2.25 ;refreshed=2026-09-02T00:00:00Z\n\
    * CNAME elsewhere.example.\n";

/// The seeds of the fuzz target `zone_expire`: thirteen bytes of choices, then a zone. The choices
/// are the scheme and the two intervals, the time of the clock of aging, the time of the serial,
/// and the count and the pattern of the generated lines. Here a sweep that takes the groups of the
/// zone, one at a time before most deadlines, each scheme, a sweep past the bound of 1,000 records
/// by generated lines, of many ages and of one, a first group past it alone, a sweep past the bound
/// of 1 MiB, a sweep that a rule refuses, one with intervals that keep everything, one at a time
/// far from the marks, and groups of one age that the least record of a whole group orders. Written
/// by `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds`, and held to that writer here.
#[test]
fn seeds_for_the_zone_expire_target() {
    let autumn = |days: u32| (days * 86_400) << 1 | 1;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/zone_expire");
    // A zone with no time, so the generated lines alone age.
    let bare = "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.53\n";
    // The choices are the scheme, the two intervals, and the count and the pattern of the
    // generated lines.
    // Groups of one age at the bound, where the protected A of `ns` orders its group of 1,000
    // DHCID records before the TXT record at `ns` (A4C-003).
    let mark = " ;refreshed=2026-09-15T00:00:00Z";
    let least = format!(
        "$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1{mark}\n{}\
         ns TXT \"t\"{mark}\n",
        dhcids("ns", 1_000, mark)
    );
    let seeds: [(&str, [u8; 5], u32, u32, &str); 13] = [
        ("sweep", [0, 0, 0, 0, 0], autumn(30), 0, SEED_ZONE),
        ("early", [0, 0, 0, 0, 0], autumn(10), 0, SEED_ZONE),
        (
            "unix-time",
            [1, 1, 1, 0, 0],
            autumn(60),
            2_000_000_000,
            SEED_ZONE,
        ),
        (
            "date",
            [2, 0, 0, 0, 0],
            autumn(60),
            1_790_812_800,
            SEED_ZONE,
        ),
        ("bound", [0, 0, 0, 200, 3], autumn(120), 0, SEED_ZONE),
        ("owners", [0, 0, 0, 255, 40], autumn(45), 0, SEED_ZONE),
        ("one-age", [0, 0, 0, 200, 0x83], autumn(45), 0, SEED_ZONE),
        ("octets", [0, 0, 0, 30, 0x45], autumn(120), 0, SEED_ZONE),
        ("alone", [0, 0, 0, 255, 0x80], autumn(45), 0, bare),
        ("refused", [0, 0, 0, 0, 0], autumn(30), 0, SEED_REFUSED),
        ("kept", [0, 255, 255, 4, 7], autumn(30), 0, SEED_ZONE),
        ("far", [0, 0, 0, 2, 1], 0x2000_0000, 0, SEED_ZONE),
        ("least", [0, 0, 0, 0, 0], autumn(45), 0, &least),
    ];
    for (label, choices, now, serial, text) in seeds {
        let mut bytes = choices[..3].to_vec();
        bytes.extend_from_slice(&now.to_be_bytes());
        bytes.extend_from_slice(&serial.to_be_bytes());
        bytes.extend_from_slice(&choices[3..]);
        bytes.extend_from_slice(text.as_bytes());
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(label), &bytes).unwrap();
        }
        assert_eq!(
            std::fs::read(dir.join(label)).unwrap(),
            bytes,
            "{label} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p zone seeds"
        );
    }
}
