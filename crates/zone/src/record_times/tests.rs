//! What a change does to the times of the records: the identity and its encoding, the
//! rows of a frame against the replay, and the diff of two zones.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::num::NonZeroU64;

use dns_proto::{Name, Record, RecordType};

use super::*;
use crate::journal::{Added, Addition, Removal, Removed};
use crate::testing::{Draw, drawn_zone};
use crate::{Change, ZoneId};

const HEAD: &str =
    "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.1\n";

fn zone_at(apex: &str, text: &str) -> Zone {
    Zone::read(
        ZoneId::new("z").unwrap(),
        Name::from_text(apex).unwrap(),
        text,
    )
    .unwrap()
}

/// A zone at home.arpa of the head and `lines`.
fn zone(lines: &str) -> Zone {
    zone_at("home.arpa", &format!("{HEAD}{lines}"))
}

/// The one record of `line` other than the head, served or turned off, in a zone at `apex`.
fn record_at(apex: &str, line: &str) -> Record<'static> {
    let zone = zone_at(apex, &format!("{HEAD}{line}\n"));
    let mut records: Vec<Record<'static>> = zone
        .holds()
        .chain(zone.turned_off())
        .filter(|record| {
            !matches!(record.record_type(), RecordType::SOA | RecordType::NS)
                && record.name != Name::from_text(&format!("ns.{apex}")).unwrap()
        })
        .cloned()
        .collect();
    assert_eq!(records.len(), 1, "{line}");
    records.remove(0)
}

fn record(line: &str) -> Record<'static> {
    record_at("home.arpa", line)
}

fn identity(line: &str) -> RecordIdentity {
    RecordIdentity::of(&record(line))
}

/// The bytes of the encoding, written out: the tag, then each part after its length as four bytes
/// in network order.
fn by_hand(owner: &[u8], rtype: [u8; 2], data: &[u8]) -> [u8; 32] {
    let mut bytes = b"tadoru/record-times/1".to_vec();
    bytes.extend_from_slice(&[0, 0, 0, u8::try_from(owner.len()).unwrap()]);
    bytes.extend_from_slice(owner);
    bytes.extend_from_slice(&[0, 0, 0, 2]);
    bytes.extend_from_slice(&rtype);
    bytes.extend_from_slice(&[0, 0, 0, u8::try_from(data.len()).unwrap()]);
    bytes.extend_from_slice(data);
    *blake3::hash(&bytes).as_bytes()
}

/// An address record by its bytes written out: the owner key is each label after its length in
/// lower case with no root byte, the type 1 in two bytes, and the data its four bytes. Breaks: the
/// lengths in little-endian order; the tag after the parts.
#[test]
fn the_identity_of_an_address_is_its_bytes_written_out() {
    let expected = by_hand(b"\x01a\x07example", [0, 1], &[192, 0, 2, 1]);
    assert_eq!(
        RecordIdentity::of(&record_at("example", "a 300 IN A 192.0.2.1")).octets(),
        expected
    );
}

/// The owner at the root of the zone is the key of the apex, and a label that holds a dot keeps it
/// as a byte of the label: one label `a.b`, not two.
#[test]
fn an_escaped_label_is_one_label_of_the_key() {
    assert_eq!(
        RecordIdentity::of(&record_at("example", "a\\.b 300 IN A 192.0.2.1")).octets(),
        by_hand(b"\x03a.b\x07example", [0, 1], &[192, 0, 2, 1])
    );
    assert_eq!(
        RecordIdentity::of(&record_at("example", "@ 300 IN A 192.0.2.1")).octets(),
        by_hand(b"\x07example", [0, 1], &[192, 0, 2, 1])
    );
}

/// A type of RFC 3597 is its code and its bytes; two codes with the same bytes are two
/// identities, and data that differs in the case of a byte alone is two as well. Break: take the
/// text of the record.
#[test]
fn an_unknown_type_is_its_code_and_its_bytes() {
    let one = RecordIdentity::of(&record("x 300 IN TYPE65280 \\# 3 41bcde"));
    assert_eq!(
        one.octets(),
        by_hand(b"\x01x\x04home\x04arpa", [0xff, 0x00], &[0x41, 0xbc, 0xde])
    );
    assert_ne!(one, identity("x 300 IN TYPE65281 \\# 3 41bcde"));
    assert_ne!(one, identity("x 300 IN TYPE65280 \\# 3 61bcde"));
}

/// Where one part ends is in the encoding: an owner `\x01a` of type 1 with no data, and an owner
/// `\x01` of type 0x6100 with the data `\x01`, run together, are the same bytes, and give two
/// identities. The control: the parts run together are equal. Break: drop the lengths.
#[test]
fn two_encodings_that_end_a_part_elsewhere_are_apart() {
    let run_together =
        |owner: &[u8], rtype: u16, data: &[u8]| [owner, &rtype.to_be_bytes(), data].concat();
    assert_eq!(
        run_together(b"\x01a", 1, b""),
        run_together(b"\x01", 0x6100, b"\x01"),
        "control"
    );
    assert_ne!(digest(b"\x01a", 1, b""), digest(b"\x01", 0x6100, b"\x01"));
}

/// The identity holds what tells two records apart and nothing else: the lifetime and the off flag
/// are outside it, the case of the owner and of a name in MX data folds, a Punycode label folds as
/// a name does, and a wildcard is its own owner. Breaks: the owner as written; the data of MX as
/// written.
#[test]
fn the_identity_keeps_the_record_and_not_its_lifetime_or_case() {
    assert_eq!(
        identity("www 300 IN A 192.0.2.8"),
        identity("www 60 IN A 192.0.2.8")
    );
    assert_eq!(
        identity("www IN A 192.0.2.8"),
        identity(";off www IN A 192.0.2.8")
    );
    assert_eq!(
        identity("WWW IN A 192.0.2.8"),
        identity("www IN A 192.0.2.8")
    );
    assert_eq!(
        identity("@ IN MX 10 Mail.Example."),
        identity("@ IN MX 10 mail.example.")
    );
    assert_eq!(
        identity("XN--BCHER-KVA IN A 192.0.2.8"),
        identity("xn--bcher-kva IN A 192.0.2.8")
    );
    assert_ne!(identity("* IN A 192.0.2.8"), identity("x IN A 192.0.2.8"));
}

/// MX data and the SOA by their bytes written out: the name in MX data in lower case, and the SOA
/// with its serial and its timers, each name in lower case wire form. Break: the data as written.
#[test]
fn mx_data_and_the_soa_are_their_canonical_bytes() {
    assert_eq!(
        identity("@ IN MX 10 Mail.Example.").octets(),
        by_hand(
            b"\x04home\x04arpa",
            [0, 15],
            b"\x00\x0a\x04mail\x07example\x00"
        )
    );
    let soa = soa_of(&zone(""));
    let data = [
        b"\x02ns\x04home\x04arpa\x00\x05admin\x04home\x04arpa\x00".as_slice(),
        &1u32.to_be_bytes(),
        &3600u32.to_be_bytes(),
        &600u32.to_be_bytes(),
        &604_800u32.to_be_bytes(),
        &300u32.to_be_bytes(),
    ]
    .concat();
    assert_eq!(
        RecordIdentity::of(&soa).octets(),
        by_hand(b"\x04home\x04arpa", [0, 6], &data)
    );
}

/// An ANAME line takes the type 65535, which no record of a zone has: a zone file refuses it.
/// Its identity is the owner key, the mark and the target in canonical form, in any case.
#[test]
fn an_aname_takes_the_type_that_no_record_has() {
    let read = |rtype: u16| {
        Zone::read(
            ZoneId::new("z").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("{HEAD}x IN TYPE{rtype} \\# 0\n"),
        )
    };
    assert!(
        matches!(
            read(65535),
            Err(crate::ZoneError::Line {
                problem: crate::Problem::NotRecordData { rtype },
                ..
            }) if rtype == RecordType::new(65535)
        ),
        "{:?}",
        read(65535)
    );
    assert!(read(65534).is_ok(), "control: the type below it reads");
    let owner = Name::from_text("home.arpa").unwrap();
    assert_eq!(
        RecordIdentity::of_aname(&owner, &Name::from_text("Target.Example").unwrap()).octets(),
        by_hand(
            b"\x04home\x04arpa",
            [0xff, 0xff],
            b"\x06target\x07example\x00"
        )
    );
}

/// The SOA record of `zone`.
fn soa_of(zone: &Zone) -> Record<'static> {
    zone.holds()
        .find(|record| record.record_type() == RecordType::SOA)
        .unwrap()
        .clone()
}

/// The SOA of `zone` with its serial one on.
fn next_soa(zone: &Zone) -> Record<'static> {
    let mut soa = soa_of(zone);
    if let dns_proto::RData::Soa(fields) = &mut soa.rdata {
        fields.serial = fields.serial.plus(1);
    }
    soa
}

/// A frame of `removed` and `added`, as they are given, with the SOA moved on first.
fn frame(zone: &Zone, removed: Vec<Removed>, added: Vec<Added>) -> Transaction {
    let serial = zone.soa().serial;
    let mut all_removed = vec![Removed {
        record: soa_of(zone),
        how: Removal::Deleted,
    }];
    all_removed.extend(removed);
    let mut all_added = vec![Added {
        record: next_soa(zone),
        refreshed: None,
        how: Addition::New,
    }];
    all_added.extend(added);
    Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: serial,
        serial_after: serial.plus(1),
        time: 1_000,
        command: [0; 16],
        removed: all_removed,
        added: all_added,
        noted: Vec::new(),
    }
}

fn removed(line: &str, how: Removal) -> Removed {
    Removed {
        record: record(line),
        how,
    }
}

fn added(line: &str, how: Addition) -> Added {
    Added {
        record: record(line),
        refreshed: None,
        how,
    }
}

/// The rows of `frame` on `zone`, beside the diff of the zones before and after it, which they
/// must equal.
fn rows(zone: &Zone, frame: &Transaction) -> RecordTimesChange {
    let after = zone.replay(frame).unwrap();
    let change = zone.record_times_change(&after, frame).unwrap();
    assert_eq!(
        change,
        zone.record_times_difference(&after),
        "the rows of the frame are not the diff"
    );
    change
}

/// The rows of the frame other than those of the SOA.
fn without_soa(zone: &Zone, change: RecordTimesChange) -> RecordTimesChange {
    let soas = [
        RecordIdentity::of(&soa_of(zone)),
        RecordIdentity::of(&next_soa(zone)),
    ];
    RecordTimesChange::new(
        change
            .set()
            .iter()
            .copied()
            .filter(|set| !soas.contains(&set.identity))
            .collect(),
        change
            .deleted()
            .iter()
            .copied()
            .filter(|identity| !soas.contains(identity))
            .collect(),
    )
}

fn set(line: &str, ttl: u32, off: bool) -> RecordTimesSet {
    RecordTimesSet {
        identity: identity(line),
        ttl: dns_proto::Ttl::new(ttl).unwrap(),
        off,
    }
}

/// A change of the serial deletes the identity of the old SOA and sets the new one.
#[test]
fn a_new_serial_moves_the_time_of_the_soa() {
    let zone = zone("www 60 IN A 192.0.2.80\n");
    let change = rows(&zone, &frame(&zone, vec![], vec![]));
    assert_eq!(change.deleted(), [RecordIdentity::of(&soa_of(&zone))]);
    assert_eq!(change.set().len(), 1);
    assert_eq!(
        change.set()[0].identity,
        RecordIdentity::of(&next_soa(&zone))
    );
}

/// A new lifetime, as a removal and an add of one identity, sets it with the new lifetime, and does
/// not delete it. Turning off sets the off flag, and turning on clears it. Break: delete on the
/// removal of the pair.
#[test]
fn a_new_lifetime_and_turning_off_or_on_set_the_row() {
    let zone = zone("www 60 IN A 192.0.2.80\n;off old IN A 192.0.2.9\n");
    let lifetime = frame(
        &zone,
        vec![removed("www 60 IN A 192.0.2.80", Removal::Deleted)],
        vec![added("www 120 IN A 192.0.2.80", Addition::New)],
    );
    let change = without_soa(&zone, rows(&zone, &lifetime));
    assert_eq!(change.set(), [set("www IN A 192.0.2.80", 120, false)]);
    assert!(change.deleted().is_empty());

    let off = frame(
        &zone,
        vec![removed("www 60 IN A 192.0.2.80", Removal::TurnedOff)],
        vec![],
    );
    assert_eq!(
        without_soa(&zone, rows(&zone, &off)).set(),
        [set("www IN A 192.0.2.80", 60, true)]
    );
    let on = frame(
        &zone,
        vec![],
        vec![added("old IN A 192.0.2.9", Addition::TurnedOn)],
    );
    assert_eq!(
        without_soa(&zone, rows(&zone, &on)).set(),
        [set("old IN A 192.0.2.9", 300, false)]
    );
}

/// A refresh alone, an add of a served record as written at an equal serial with a time, gives no
/// row. The zones before and after judge it, and no row of the store is read, so a record that has
/// no row takes no time from a refresh. Break: take every `New` as a set.
#[test]
fn a_refresh_alone_gives_no_row() {
    let zone = zone("www 60 IN A 192.0.2.80\n");
    let serial = zone.soa().serial;
    let refresh = Transaction {
        kind: Kind::Change,
        sequence: 1,
        serial_before: serial,
        serial_after: serial,
        time: 1_000,
        command: [0; 16],
        removed: vec![],
        added: vec![Added {
            record: record("www 60 IN A 192.0.2.80"),
            refreshed: NonZeroU64::new(1_000),
            how: Addition::New,
        }],
        noted: Vec::new(),
    };
    assert!(rows(&zone, &refresh).is_empty());
}

/// An add of a record held off changes nothing, at its lifetime or another, and a turn
/// off then an add of one record in one frame leaves it off. Breaks: read the state of
/// an add from its kind, and the first sets a served row; pair the removal and the add, and the
/// second gives no row.
#[test]
fn an_add_of_a_record_held_off_changes_nothing() {
    let zone = zone("www 60 IN A 192.0.2.80\n;off old IN A 192.0.2.9\n");
    for line in ["old IN A 192.0.2.9", "old 120 IN A 192.0.2.9"] {
        let again = frame(&zone, vec![], vec![added(line, Addition::New)]);
        assert!(without_soa(&zone, rows(&zone, &again)).is_empty(), "{line}");
    }
    let off_then_add = frame(
        &zone,
        vec![removed("www 60 IN A 192.0.2.80", Removal::TurnedOff)],
        vec![added("www 60 IN A 192.0.2.80", Addition::New)],
    );
    assert_eq!(
        without_soa(&zone, rows(&zone, &off_then_add)).set(),
        [set("www IN A 192.0.2.80", 60, true)]
    );
}

/// One identity can take more than one list entry: turned off and then deleted while off, it is
/// gone; added off and then added again, it stays off. Break: keep the first entry of
/// an identity alone.
#[test]
fn one_identity_can_take_more_than_one_entry() {
    let zone = zone("www 60 IN A 192.0.2.80\n");
    let gone = frame(
        &zone,
        vec![
            removed("www 60 IN A 192.0.2.80", Removal::TurnedOff),
            removed("www 60 IN A 192.0.2.80", Removal::DeletedWhileOff),
        ],
        vec![],
    );
    let change = without_soa(&zone, rows(&zone, &gone));
    assert_eq!(change.deleted(), [identity("www IN A 192.0.2.80")]);
    assert!(change.set().is_empty());

    let off = frame(
        &zone,
        vec![],
        vec![
            added("new IN A 192.0.2.7", Addition::AddedOff),
            added("new IN A 192.0.2.7", Addition::New),
        ],
    );
    assert_eq!(
        without_soa(&zone, rows(&zone, &off)).set(),
        [set("new IN A 192.0.2.7", 300, true)]
    );
}

/// An add of a served record at another lifetime with no removal is refused by the replay, so no
/// zone after it exists and it has no rows.
#[test]
fn an_add_at_another_lifetime_alone_does_not_apply() {
    let zone = zone("www 60 IN A 192.0.2.80\n");
    let refused = frame(
        &zone,
        vec![],
        vec![added("www 120 IN A 192.0.2.80", Addition::New)],
    );
    assert!(
        matches!(zone.replay(&refused), Err(crate::ReplayError::Held { rtype, .. }) if rtype == RecordType::A),
        "{:?}",
        zone.replay(&refused)
    );
}

/// A freeze changes no record, and a thaw and a base are one diff with their generation.
#[test]
fn a_freeze_is_empty_and_a_thaw_or_a_base_is_no_frame_of_its_own() {
    let zone = zone("www 60 IN A 192.0.2.80\n");
    let mut mark = frame(&zone, vec![], vec![]);
    mark.kind = Kind::Freeze;
    assert_eq!(
        zone.record_times_change(&zone, &mark),
        Ok(RecordTimesChange::default())
    );
    for kind in [Kind::Thaw, Kind::Base] {
        mark.kind = kind;
        assert_eq!(
            zone.record_times_change(&zone, &mark),
            Err(RecordTimesError::NotAChange(kind))
        );
    }
}

/// The diff of a new zone sets every record, served, turned off and each ANAME line; the diff of a
/// zone that lost a record deletes it; two zones that differ in the case of an owner alone give no
/// row. Break: leave the records turned off out of the states.
#[test]
fn the_diff_of_two_zones() {
    let first = zone("www 60 IN A 192.0.2.80\n;off old IN A 192.0.2.9\n@ ANAME target.example.\n");
    let new = first.record_times_whole();
    assert!(new.deleted().is_empty());
    assert_eq!(new.set().len(), first.holds().count() + 2);
    assert!(
        new.set()
            .contains(&set(";off old IN A 192.0.2.9", 300, true))
    );
    let aname = RecordIdentity::of_aname(
        &Name::from_text("home.arpa").unwrap(),
        &Name::from_text("target.example").unwrap(),
    );
    assert!(new.set().iter().any(|set| set.identity == aname));

    let second = zone(";off old IN A 192.0.2.9\n@ ANAME target.example.\n");
    let lost = first.record_times_difference(&second);
    assert!(lost.set().is_empty());
    assert_eq!(lost.deleted(), [identity("www IN A 192.0.2.80")]);

    let upper = zone("WWW 60 IN A 192.0.2.80\n;off old IN A 192.0.2.9\n@ ANAME target.example.\n");
    assert!(first.record_times_difference(&upper).is_empty());
}

/// An ANAME line has the lifetime of the ANAME set of its owner, the smallest of its lines. So a
/// new lifetime of a line above the smallest moves no time, and a line with a smaller lifetime sets
/// every line of the owner at that lifetime. Break: give each line the lifetime of its own line.
#[test]
fn an_aname_line_has_the_smallest_lifetime_of_its_set() {
    let lines = |second: u32, third: &str| {
        zone(&format!(
            "@ 60 ANAME a.example.\n@ {second} ANAME b.example.\n{third}"
        ))
    };
    let aname = |target: &str| {
        RecordIdentity::of_aname(
            &Name::from_text("home.arpa").unwrap(),
            &Name::from_text(target).unwrap(),
        )
    };
    let first = lines(300, "");
    assert!(first.record_times_difference(&lines(600, "")).is_empty());
    let smaller = lines(300, "@ 30 ANAME c.example.\n");
    let change = first.record_times_difference(&smaller);
    let mut set: Vec<(RecordIdentity, u32)> = change
        .set()
        .iter()
        .map(|set| (set.identity, set.ttl.seconds()))
        .collect();
    set.sort_unstable();
    let mut expected = vec![
        (aname("a.example"), 30),
        (aname("b.example"), 30),
        (aname("c.example"), 30),
    ];
    expected.sort_unstable();
    assert_eq!(set, expected);
    assert!(change.deleted().is_empty());
}

/// A zone with a cut: its NS, its DS and the glue below it are records of the zone, and a frame
/// that changes the glue and the DS gives the rows of the diff. Break: leave the cuts out of the
/// records that a frame reads.
#[test]
fn a_frame_that_changes_a_cut_gives_the_rows_of_the_diff() {
    let cut = |digest: &str, glue: &str| {
        zone(&format!(
            "sub IN NS ns.sub\nsub IN DS 12345 8 2 {}\nns.sub IN A {glue}\n",
            digest.repeat(64)
        ))
    };
    // The DS and the glue of a zone, which a DS needs its cut to read.
    let of = |zone: &Zone| -> Vec<Record<'static>> {
        let mut records: Vec<Record<'static>> = zone
            .holds()
            .filter(|record| {
                record.record_type() == RecordType::DS
                    || record.name == Name::from_text("ns.sub.home.arpa").unwrap()
            })
            .cloned()
            .collect();
        records.sort_by_cached_key(RecordIdentity::of);
        records
    };
    let (zone, then) = (cut("a", "192.0.2.53"), cut("b", "192.0.2.54"));
    let (old, new) = (of(&zone), of(&then));
    assert_eq!(
        (old.len(), new.len()),
        (2, 2),
        "control: a DS and a glue record"
    );
    let change = frame(
        &zone,
        old.iter()
            .map(|record| Removed {
                record: record.clone(),
                how: Removal::Deleted,
            })
            .collect(),
        new.iter()
            .map(|record| Added {
                record: record.clone(),
                refreshed: None,
                how: Addition::New,
            })
            .collect(),
    );
    let rows = without_soa(&zone, rows(&zone, &change));
    let mut deleted: Vec<RecordIdentity> = old.iter().map(RecordIdentity::of).collect();
    deleted.sort_unstable();
    assert_eq!(rows.deleted(), deleted);
    assert_eq!(rows.set().len(), 2);
}

/// The rows of a frame read the records at the owners of the frame and the list of records turned
/// off once each: a deletion of 1000 records at one owner, and of 1000 records turned off, each
/// compute a few keys a record, not one for each pair. Break: read the owner for each key.
#[test]
fn the_rows_of_a_frame_read_each_owner_once() {
    let many: String = (0..1000)
        .map(|at| format!("big IN TXT \"t{at}\"\n"))
        .collect();
    let offs: String = (0..1000)
        .map(|at| format!(";off o{at} IN TXT \"t{at}\"\n"))
        .collect();
    let zone = zone(&format!("{many}{offs}"));
    let big: Vec<Removed> = zone
        .holds()
        .filter(|record| record.record_type() == RecordType::TXT)
        .map(|record| Removed {
            record: record.clone(),
            how: Removal::Deleted,
        })
        .chain(zone.turned_off().iter().map(|record| Removed {
            record: record.clone(),
            how: Removal::DeletedWhileOff,
        }))
        .collect();
    let deletion = frame(&zone, big, vec![]);
    let after = zone.replay(&deletion).unwrap();
    crate::RECORD_KEYS.with(|count| count.set(0));
    let change = zone.record_times_change(&after, &deletion).unwrap();
    let keys = crate::RECORD_KEYS.with(std::cell::Cell::get);
    assert_eq!(change.deleted().len(), 2001);
    assert!(keys < 20_000, "{keys} keys for 2002 records");
}

/// A drawn change of `zone`, as the fold tests draw one: removals, adds, records turned off and on,
/// deletions while off and adds off, with the serial moved on by one.
fn drawn_frame(draw: &mut Draw, zone: &Zone, sequence: u64, time: u64) -> Transaction {
    let mut served: Vec<Record<'static>> = zone
        .holds()
        .filter(|record| {
            !matches!(record.record_type(), RecordType::SOA | RecordType::NS)
                && record.name != Name::from_text("ns.home.arpa").unwrap()
        })
        .cloned()
        .collect();
    served.sort_by_cached_key(RecordIdentity::of);
    let pick = |draw: &mut Draw, records: &[Record<'static>]| {
        (!records.is_empty()).then(|| records[draw.below(records.len())].clone())
    };
    let new = |draw: &mut Draw| record(draw.line().trim_start_matches(";off "));
    let mut change = Change::default();
    for _ in 0..=draw.below(3) {
        match draw.below(8) {
            // A new lifetime of a whole set: every record of one owner and type, again at
            // another lifetime.
            6 => {
                if let Some(one) = pick(draw, &served) {
                    let lifetime = dns_proto::Ttl::new(one.ttl.seconds() + 60).unwrap();
                    for record in served.iter().filter(|record| {
                        record.name == one.name && record.record_type() == one.record_type()
                    }) {
                        change.removed.push(record.clone());
                        change.added.push(Record {
                            ttl: lifetime,
                            ..record.clone()
                        });
                    }
                }
            }
            // The owner of one record in upper case: the same identity.
            7 => {
                if let Some(one) = pick(draw, &served) {
                    let upper =
                        Name::from_text(&one.name.to_string().to_ascii_uppercase()).unwrap();
                    change.removed.push(one.clone());
                    change.added.push(Record { name: upper, ..one });
                }
            }
            0 => change.removed.extend(pick(draw, &served)),
            1 => change.added.push(new(draw)),
            2 => {
                if let Some(record) = pick(draw, &served) {
                    change.removed.push(record.clone());
                    change.off_added.push(record);
                }
            }
            3 => {
                if let Some(record) = pick(draw, zone.turned_off()) {
                    change.off_removed.push(record.clone());
                    change.added.push(record);
                }
            }
            4 => change.off_removed.extend(pick(draw, zone.turned_off())),
            _ => change.off_added.push(new(draw)),
        }
    }
    let serial = zone.soa().serial;
    change.removed.insert(0, soa_of(zone));
    change.added.insert(0, next_soa(zone));
    let Ok(mut transaction) =
        Transaction::change(sequence, (serial, serial.plus(1)), time, [0; 16], &change)
    else {
        // A drawn change that the writer refuses, such as one record twice: a frame of the SOA
        // alone in its place.
        let mut soa_alone = Change::default();
        soa_alone.removed.push(soa_of(zone));
        soa_alone.added.push(next_soa(zone));
        return Transaction::change(
            sequence,
            (serial, serial.plus(1)),
            time,
            [0; 16],
            &soa_alone,
        )
        .unwrap();
    };
    transaction.sequence = sequence;
    transaction
}

/// For each drawn zone and drawn frame that the replay applies, the rows of the frame are the diff
/// of the zones before and after it (300 rounds). Break: drop the off list from the states of a
/// frame.
#[test]
fn the_rows_of_a_frame_are_the_diff_of_its_zones() {
    let mut draw = Draw(0x7e57_7173);
    let mut applied = 0;
    for _ in 0..300 {
        let (zone, _) = drawn_zone(&mut draw);
        let frame = drawn_frame(&mut draw, &zone, 1, 1_000);
        let Ok(after) = zone.replay(&frame) else {
            continue;
        };
        applied += 1;
        assert_eq!(
            zone.record_times_change(&after, &frame).unwrap(),
            zone.record_times_difference(&after)
        );
    }
    assert!(applied > 150, "only {applied} of 300 frames applied");
}

/// The rows of a zone after a run of changes, each applied at its time: (lifetime, off, time).
type Rows = HashMap<RecordIdentity, (u32, bool, u64)>;

fn apply(rows: &mut Rows, change: &RecordTimesChange, at: u64) {
    for identity in change.deleted() {
        rows.remove(identity);
    }
    for set in change.set() {
        rows.insert(set.identity, (set.ttl.seconds(), set.off, at));
    }
}

/// Over a run of drawn frames, the rows that each frame gives at its own time are the rows that
/// each diff of the zones on both sides of it gives at that time: not the diff of the ends, which
/// loses a change and its undoing. Break: drop the list of records turned off from the
/// states of a frame.
#[test]
fn a_run_of_frames_gives_the_rows_of_its_diffs() {
    let mut draw = Draw(0x0bad_cafe);
    for _ in 0..60 {
        let (mut zone, _) = drawn_zone(&mut draw);
        let start = zone.record_times_whole();
        let (mut by_frames, mut by_diffs) = (Rows::new(), Rows::new());
        apply(&mut by_frames, &start, 1);
        apply(&mut by_diffs, &start, 1);
        for step in 1..=8u64 {
            let at = 1_000 + step;
            let frame = drawn_frame(&mut draw, &zone, step, at);
            let Ok(after) = zone.replay(&frame) else {
                continue;
            };
            apply(
                &mut by_frames,
                &zone.record_times_change(&after, &frame).unwrap(),
                frame.time,
            );
            apply(&mut by_diffs, &zone.record_times_difference(&after), at);
            zone = after;
        }
        assert_eq!(by_frames, by_diffs);
    }
}

/// A change and its undoing keep the time of the undoing: a lifetime 60 to 120 to 60, off then
/// on, and a deletion then the add again, each at its own time. Break: the diff of the ends, which
/// is empty and keeps the first time.
#[test]
fn a_change_undone_keeps_the_time_of_the_undoing() {
    let start = zone("www 60 IN A 192.0.2.80\n");
    let mut zone = start.clone();
    let mut rows = Rows::new();
    apply(&mut rows, &zone.record_times_whole(), 1);
    let steps: [(Vec<Removed>, Vec<Added>); 6] = [
        (
            vec![removed("www 60 IN A 192.0.2.80", Removal::Deleted)],
            vec![added("www 120 IN A 192.0.2.80", Addition::New)],
        ),
        (
            vec![removed("www 120 IN A 192.0.2.80", Removal::Deleted)],
            vec![added("www 60 IN A 192.0.2.80", Addition::New)],
        ),
        (
            vec![removed("www 60 IN A 192.0.2.80", Removal::TurnedOff)],
            vec![],
        ),
        (
            vec![],
            vec![added("www 60 IN A 192.0.2.80", Addition::TurnedOn)],
        ),
        (
            vec![removed("www 60 IN A 192.0.2.80", Removal::Deleted)],
            vec![],
        ),
        (vec![], vec![added("www 60 IN A 192.0.2.80", Addition::New)]),
    ];
    for (at, (removals, additions)) in (2..).zip(steps) {
        let mut step = frame(&zone, removals, additions);
        step.time = at;
        let after = zone.replay(&step).unwrap();
        apply(
            &mut rows,
            &zone.record_times_change(&after, &step).unwrap(),
            step.time,
        );
        zone = after;
        let www = rows.get(&identity("www IN A 192.0.2.80")).copied();
        match at {
            6 => assert_eq!(www, None, "deleted at {at}"),
            _ => assert_eq!(www.map(|row| row.2), Some(at), "the time at {at}"),
        }
    }
    assert!(
        start
            .record_times_difference(&zone)
            .set
            .iter()
            .all(|set| set.identity != identity("www IN A 192.0.2.80"))
    );
}
