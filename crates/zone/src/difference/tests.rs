//! The tests of [`Zone::difference`]: each kind of change with its control, the limit, the
//! refusals in their order, and the owners that a journal names.

use std::sync::Arc;

use super::*;
use crate::ZoneId;
use crate::digest::wire_form;

/// The SOA of these zones at `serial`, its NS, and the address of `ns`.
fn text(serial: u32, body: &str) -> String {
    format!(
        "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
         ns IN A 192.0.2.1\n{body}"
    )
}

fn zone(serial: u32, body: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &text(serial, body),
    )
    .unwrap()
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

/// The exact form of the one record of `line` that is no record of the head, read in a zone of
/// its own: the expected value of a test, written by hand.
fn exact(line: &str) -> Vec<u8> {
    exact_in(line, "")
}

/// [`exact`] for a line that needs `context` beside it, such as an NS set that needs its glue.
fn exact_in(line: &str, context: &str) -> Vec<u8> {
    let head = zone(1, context);
    let read = zone(1, &format!("{context}{line}\n"));
    let record = read
        .holds()
        .find(|record| {
            !head
                .holds()
                .any(|held| wire_form(held) == wire_form(record))
        })
        .unwrap_or_else(|| panic!("{line} reads as no new record"));
    wire_form(record)
}

fn forms(records: &[Record<'static>]) -> Vec<Vec<u8>> {
    records.iter().map(wire_form).collect()
}

/// The deleted and the added records of the difference of `before` and `after` over every
/// owner, with no limit.
fn lists(before: &Zone, after: &Zone) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let difference = before.difference(after, Owners::All, usize::MAX).unwrap();
    (forms(difference.deleted()), forms(difference.added()))
}

const NONE: Vec<Vec<u8>> = Vec::new();

/// A record that the version after does not hold is deleted, and nothing else changes. The
/// control, the same records under the next serial, changes nothing.
#[test]
fn a_record_that_goes_is_deleted() {
    let before = zone(1, "a IN A 192.0.2.10\nb IN A 192.0.2.11\n");
    let after = zone(2, "b IN A 192.0.2.11\n");
    assert_eq!(
        lists(&before, &after),
        (vec![exact("a IN A 192.0.2.10")], NONE)
    );
    let same = zone(2, "a IN A 192.0.2.10\nb IN A 192.0.2.11\n");
    assert_eq!(lists(&before, &same), (NONE, NONE));
}

/// A record that the version before does not hold is added.
#[test]
fn a_record_that_comes_is_added() {
    let before = zone(1, "b IN A 192.0.2.11\n");
    let after = zone(2, "a IN A 192.0.2.10\nb IN A 192.0.2.11\n");
    assert_eq!(
        lists(&before, &after),
        (NONE, vec![exact("a IN A 192.0.2.10")])
    );
}

/// A new lifetime is a deletion of the record at the old one and an addition at the new one.
/// `Record ==` with the lifetime, or the identity of a set without it, would see no change.
#[test]
fn a_new_lifetime_is_a_deletion_and_an_addition() {
    let before = zone(1, "h 300 IN A 192.0.2.10\n");
    let after = zone(2, "h 60 IN A 192.0.2.10\n");
    assert_eq!(
        lists(&before, &after),
        (
            vec![exact("h 300 IN A 192.0.2.10")],
            vec![exact("h 60 IN A 192.0.2.10")]
        )
    );
}

/// A new case of an owner, and a new case of a name in the data, are each a deletion and an
/// addition, because a transfer keeps the case of a name. `Name ==` and `Record ==` fold it.
#[test]
fn a_new_case_of_a_name_is_a_deletion_and_an_addition() {
    let before = zone(1, "www IN A 192.0.2.10\n");
    let after = zone(2, "WWW IN A 192.0.2.10\n");
    assert_eq!(
        lists(&before, &after),
        (
            vec![exact("www IN A 192.0.2.10")],
            vec![exact("WWW IN A 192.0.2.10")]
        )
    );
    let before = zone(1, "@ IN MX 10 mail\nmail IN A 192.0.2.25\n");
    let after = zone(2, "@ IN MX 10 MAIL\nmail IN A 192.0.2.25\n");
    assert_eq!(
        lists(&before, &after),
        (
            vec![exact("@ IN MX 10 mail")],
            vec![exact("@ IN MX 10 MAIL")]
        )
    );
}

/// A record turned off leaves what a transfer sends, so it is deleted, and one turned on is
/// added. The control: a record held off that another record held off joins changes nothing.
#[test]
fn a_record_turned_off_is_deleted_and_one_turned_on_is_added() {
    let served = zone(1, "h IN A 192.0.2.10\n");
    let off = zone(2, ";off h IN A 192.0.2.10\n");
    let deleted = (vec![exact("h IN A 192.0.2.10")], NONE);
    assert_eq!(lists(&served, &off), deleted);
    let on = zone(3, "h IN A 192.0.2.10\n");
    assert_eq!(lists(&off, &on), (NONE, vec![exact("h IN A 192.0.2.10")]));
    let more_off = zone(3, ";off h IN A 192.0.2.10\n;off g IN A 192.0.2.11\n");
    assert_eq!(lists(&off, &more_off), (NONE, NONE));
}

/// A time of aging that moves alone is no change of what a transfer sends. The control, the same
/// pair with one more record, adds that record alone.
#[test]
fn a_time_of_aging_changed_alone_is_no_change() {
    let before = zone(1, "h IN A 192.0.2.10 ;refreshed=2026-10-01T00:00:00Z\n");
    let after = zone(2, "h IN A 192.0.2.10 ;refreshed=2026-10-02T00:00:00Z\n");
    let record = before
        .holds()
        .find(|r| r.name == name("h.home.arpa"))
        .unwrap();
    assert_ne!(
        before.time_of(record),
        after.time_of(record),
        "the times differ"
    );
    assert_eq!(lists(&before, &after), (NONE, NONE));
    let grown = zone(
        2,
        "h IN A 192.0.2.10 ;refreshed=2026-10-02T00:00:00Z\ng IN A 192.0.2.11\n",
    );
    assert_eq!(
        lists(&before, &grown),
        (NONE, vec![exact("g IN A 192.0.2.11")])
    );
}

/// A cut made adds its NS set alone. The address of its server moves from the names of the zone
/// to its glue, and a transfer still sends it, so it does not change. The cut removed deletes the
/// NS set alone. Both hold for the owners of the change alone, as a journal names them.
#[test]
fn a_cut_made_or_removed_changes_its_ns_set_alone() {
    let plain = zone(1, "ns.sub IN A 192.0.2.53\n");
    let cut = zone(2, "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n");
    assert!(cut.cut_at(&name("sub.home.arpa")).is_some(), "a cut");
    assert_eq!(
        cut.cut_at(&name("sub.home.arpa")).unwrap().glue().count(),
        1
    );
    let ns = vec![exact_in("sub IN NS ns.sub", "ns.sub IN A 192.0.2.53\n")];
    assert_eq!(lists(&plain, &cut), (NONE, ns.clone()));
    let owners = [name("sub.home.arpa")];
    let of = plain
        .difference(&cut, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!((forms(of.deleted()), forms(of.added())), (NONE, ns.clone()));
    let removed = zone(3, "ns.sub IN A 192.0.2.53\n");
    assert_eq!(lists(&cut, &removed), (ns.clone(), NONE));
    let of = cut
        .difference(&removed, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!((forms(of.deleted()), forms(of.added())), (ns, NONE));
}

/// A new address of glue is a deletion and an addition at its owner. The control names the cut
/// alone, which a journal of that change would not: the glue then does not change, so a journal
/// that names the wrong owners gives the wrong difference.
#[test]
fn glue_changes_at_its_own_owner() {
    let before = zone(1, "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n");
    let after = zone(2, "sub IN NS ns.sub\nns.sub IN A 192.0.2.54\n");
    let expected = (
        vec![exact("ns.sub IN A 192.0.2.53")],
        vec![exact("ns.sub IN A 192.0.2.54")],
    );
    assert_eq!(lists(&before, &after), expected);
    let glue = [name("ns.sub.home.arpa")];
    let of = before
        .difference(&after, Owners::Of(&glue), usize::MAX)
        .unwrap();
    assert_eq!((forms(of.deleted()), forms(of.added())), expected);
    let cut = [name("sub.home.arpa")];
    let of = before
        .difference(&after, Owners::Of(&cut), usize::MAX)
        .unwrap();
    assert_eq!((forms(of.deleted()), forms(of.added())), (NONE, NONE));
}

/// The SOA records are the ends of the difference and in no list, each the record that the
/// version sends, in the case of its file.
#[test]
fn the_soa_records_are_the_ends_in_the_case_of_their_files() {
    let before = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        name("home.arpa"),
        "$TTL 300\n@ IN SOA NS admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let after = zone(2, "h IN A 192.0.2.10\n");
    let difference = before.difference(&after, Owners::All, usize::MAX).unwrap();
    let soa = |zone: &Zone| {
        wire_form(
            zone.holds()
                .find(|record| record.record_type() == RecordType::SOA)
                .unwrap(),
        )
    };
    assert_eq!(wire_form(difference.older()), soa(&before));
    assert_eq!(wire_form(difference.newer()), soa(&after));
    assert_ne!(soa(&before), soa(&zone(1, "")), "the case of MNAME is kept");
    assert!(
        difference
            .deleted()
            .iter()
            .chain(difference.added())
            .all(|record| record.record_type() != RecordType::SOA)
    );
}

/// A difference of exactly the limit is given, and one octet less stops the walk. The octets:
/// each SOA record is 72 (the apex 11, the fixed 10, `ns.home.arpa` 14, `admin.home.arpa` 17 and
/// five times 4), and `b IN A` is 27 (`b.home.arpa` 13, the fixed 10, the address 4): 171.
#[test]
fn a_difference_of_exactly_the_limit_is_given_and_one_octet_less_stops() {
    let before = zone(1, "a IN A 192.0.2.10\n");
    let after = zone(2, "a IN A 192.0.2.10\nb IN A 192.0.2.11\n");
    for owners in [Owners::All, Owners::Of(&[name("b.home.arpa")])] {
        let difference = before.difference(&after, owners, 171).unwrap();
        assert_eq!(difference.wire_len(), 171);
        assert_eq!(
            before.difference(&after, owners, 170),
            Err(DifferenceError::TooLarge)
        );
    }
}

/// Each refusal, with the pair that passes it, and in the order of the checks: another apex
/// before a stopped version, a stopped version before the serial, and the serial before the limit.
#[test]
fn each_refusal_comes_in_the_order_of_the_checks() {
    let before = zone(1, "a IN A 192.0.2.10\n");
    let after = zone(2, "a IN A 192.0.2.11\n");
    assert!(before.difference(&after, Owners::All, usize::MAX).is_ok());
    let other = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        name("example.org"),
        "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n",
    )
    .unwrap();
    let stopped = after.clone().with_stopped(Arc::from("damaged"));
    let refused = |one: &Zone, other: &Zone, limit| one.difference(other, Owners::All, limit);
    assert_eq!(refused(&before, &other, 0), Err(DifferenceError::OtherApex));
    assert_eq!(
        refused(&before, &other.clone().with_stopped(Arc::from("x")), 0),
        Err(DifferenceError::OtherApex)
    );
    assert_eq!(refused(&before, &stopped, 0), Err(DifferenceError::Stopped));
    assert_eq!(
        refused(&stopped, &before, usize::MAX),
        Err(DifferenceError::Stopped)
    );
    for serial in [1, 0, 1 + (1 << 31)] {
        assert_eq!(
            refused(&before, &zone(serial, "a IN A 192.0.2.11\n"), 0),
            Err(DifferenceError::NotAhead),
            "{serial}"
        );
    }
    assert_eq!(refused(&before, &after, 0), Err(DifferenceError::TooLarge));
}

/// The owners of a journal compare in any case, an owner outside the apex and an owner named
/// twice change nothing, and the apex is always walked. The control names no owner and misses
/// the change of `a`, which shows that only the named owners are walked.
#[test]
fn the_owners_of_a_journal_give_the_difference_of_every_owner() {
    let before = zone(1, "a IN A 192.0.2.10\n");
    let after = Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        name("home.arpa"),
        "$TTL 300\n@ IN SOA ns admin 2 3600 600 604800 300\n@ IN NS ns\n@ IN NS ns2\n\
         ns IN A 192.0.2.1\nns2 IN A 192.0.2.2\na IN A 192.0.2.11\n",
    )
    .unwrap();
    let all = before.difference(&after, Owners::All, usize::MAX).unwrap();
    let owners = [
        name("A.home.arpa"),
        name("a.home.arpa"),
        name("ns2.home.arpa"),
        name("x.example.org"),
    ];
    let of = before
        .difference(&after, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!(forms(of.deleted()), forms(all.deleted()));
    assert_eq!(forms(of.added()), forms(all.added()));
    assert!(
        forms(all.added()).contains(&exact("@ IN NS ns2")),
        "the apex is walked"
    );
    let none = before
        .difference(&after, Owners::Of(&[]), usize::MAX)
        .unwrap();
    assert_eq!(forms(none.added()), vec![exact("@ IN NS ns2")]);
    assert!(none.deleted().is_empty());
}

/// Each list is in canonical DNS order, whatever the order of the file or of the owners named.
#[test]
fn each_list_is_in_canonical_order() {
    let before = zone(1, "");
    let after = zone(
        2,
        "c IN A 192.0.2.3\na IN TXT \"t\"\nb IN A 192.0.2.2\na IN A 192.0.2.1\n",
    );
    let expected = vec![
        exact("a IN A 192.0.2.1"),
        exact("a IN TXT \"t\""),
        exact("b IN A 192.0.2.2"),
        exact("c IN A 192.0.2.3"),
    ];
    assert_eq!(lists(&before, &after).1, expected);
    let owners = [
        name("c.home.arpa"),
        name("b.home.arpa"),
        name("a.home.arpa"),
    ];
    let of = before
        .difference(&after, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!(forms(of.added()), expected);
}

/// An owner whose records differ on both sides in more than 32 places is compared through an
/// index, which the walk charges before it builds it and beside each record that it finds there: 8
/// octets for each of the 80 records of the middle. The difference and the index give it exactly,
/// and one octet less stops the walk. The
/// control: a set of three in another order needs no index, and a limit of the difference alone
/// gives it.
#[test]
fn a_large_middle_is_compared_through_an_index_that_the_limit_charges() {
    let set = |count: usize, changed: usize, reversed: bool| {
        let mut lines: Vec<String> = (0..count)
            .map(|at| match at == changed {
                true => format!("t IN TXT \"changed {at}\"\n"),
                false => format!("t IN TXT \"r{at}\"\n"),
            })
            .collect();
        if reversed {
            lines.reverse();
        }
        lines.concat()
    };
    let before = zone(1, &set(40, usize::MAX, false));
    let after = zone(2, &set(40, 7, true));
    let owners = [name("t.home.arpa")];
    let difference = before
        .difference(&after, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!(forms(difference.deleted()), vec![exact("t IN TXT \"r7\"")]);
    assert_eq!(
        forms(difference.added()),
        vec![exact("t IN TXT \"changed 7\"")]
    );
    let exact_limit = difference.wire_len();
    assert_eq!(
        before.difference(&after, Owners::Of(&owners), exact_limit),
        Err(DifferenceError::TooLarge)
    );
    // The index of 80 records is charged beside every record that the walk finds at `t`.
    let needed = exact_limit + 80 * 8;
    assert!(
        before
            .difference(&after, Owners::Of(&owners), needed)
            .is_ok()
    );
    assert_eq!(
        before.difference(&after, Owners::Of(&owners), needed - 1),
        Err(DifferenceError::TooLarge)
    );
    let small_before = zone(1, &set(3, usize::MAX, false));
    let small_after = zone(2, &set(3, 1, true));
    let small = small_before
        .difference(&small_after, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert!(
        small_before
            .difference(&small_after, Owners::Of(&owners), small.wire_len())
            .is_ok()
    );
    assert_eq!(forms(small.deleted()), vec![exact("t IN TXT \"r1\"")]);
}

/// A cut that the version after adds with its own glue: both records come from owners that only
/// the version after holds, so the walk of every owner reaches them by the keys of that version,
/// its cuts and its glue. The owners of the change give the same.
#[test]
fn a_new_cut_and_its_new_glue_are_added_from_the_version_after() {
    let before = zone(1, "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n");
    let after = zone(
        2,
        "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\nnew IN NS ns.new\nns.new IN A 192.0.2.54\n",
    );
    let context = "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\nns.new IN A 192.0.2.54\n";
    let expected = (
        NONE,
        vec![
            exact_in("new IN NS ns.new", context),
            exact("ns.new IN A 192.0.2.54"),
        ],
    );
    assert_eq!(lists(&before, &after), expected);
    let owners = [name("new.home.arpa"), name("ns.new.home.arpa")];
    let of = before
        .difference(&after, Owners::Of(&owners), usize::MAX)
        .unwrap();
    assert_eq!((forms(of.deleted()), forms(of.added())), expected);
}

/// A cut that names itself as its server holds its glue at its own key, in the cuts and in the
/// glue. A new address of it is one deletion and one addition, not two of each: the walk of every
/// owner reads that key once.
#[test]
fn the_glue_of_a_cut_that_names_itself_is_walked_once() {
    let before = zone(1, "sub IN NS sub\nsub IN A 192.0.2.53\n");
    let after = zone(2, "sub IN NS sub\nsub IN A 192.0.2.54\n");
    assert!(before.cut_at(&name("sub.home.arpa")).is_some(), "a cut");
    assert_eq!(
        lists(&before, &after),
        (
            vec![exact("sub IN A 192.0.2.53")],
            vec![exact("sub IN A 192.0.2.54")]
        )
    );
}

/// The owners of `Owners::Of` cost compares that grow as n log n, far below n squared: one key for
/// each owner, a sort and a dedup of the keys, and each key walked once in both passes (R-IX9A-001
/// and R-IX10-001 of the review). Each run changes every host and names each owner twice, in two
/// cases. The test counter counts each compare of two keys and each key walked. The count stays
/// under n (log2 n + 5) for n owners named, and the count for each owner less than doubles from
/// 400 owners to 4,000. The control: the run of 4 owners. The difference over the owners equals
/// the difference over every owner. Break: a dedup that scans the keys kept for each owner, which
/// counts each compare, grows about tenfold for each owner from 400 to 4,000.
#[test]
fn the_owners_of_a_walk_cost_work_of_n_log_n() {
    let mut each = Vec::new();
    for hosts in [2usize, 200, 2_000] {
        let body = |last: u8| -> String {
            (0..hosts)
                .map(|host| format!("h{host} IN A 192.0.2.{last}\n"))
                .collect()
        };
        let (before, after) = (zone(1, &body(10)), zone(2, &body(11)));
        let owners: Vec<Name<'static>> = (0..hosts)
            .flat_map(|host| {
                [
                    name(&format!("h{host}.home.arpa")),
                    name(&format!("H{host}.HOME.ARPA")),
                ]
            })
            .collect();
        OWNER_WORK.with(|count| count.set(0));
        let of = before
            .difference(&after, Owners::Of(&owners), usize::MAX)
            .unwrap();
        let work = OWNER_WORK.with(core::cell::Cell::get);
        let named = owners.len();
        let bound = named * (usize::try_from(named.ilog2()).unwrap() + 5);
        assert!(work >= named, "{named} owners: {work}");
        assert!(
            work <= bound,
            "{named} owners: {work} compares, past {bound}"
        );
        each.push(work as f64 / named as f64);
        let all = before.difference(&after, Owners::All, usize::MAX).unwrap();
        assert_eq!(forms(of.deleted()), forms(all.deleted()), "{hosts} hosts");
        assert_eq!(forms(of.added()), forms(all.added()), "{hosts} hosts");
        assert_eq!(of.added().len(), hosts);
    }
    assert!(each[2] < 2.0 * each[1], "for each owner: {each:?}");
}
