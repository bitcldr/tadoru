//! The tests of the records that a set leaves free for the copy of a local root: the count in a
//! check, the cell that every derived set shares, the room for a new copy, and the equality of two
//! sets.

use std::sync::Arc;

use super::*;
use crate::{MAX_SET_RECORDS, Served, Zone, ZoneId, journal};

fn id(text: &str) -> ZoneId {
    ZoneId::new(text).unwrap()
}

/// A zone of three records: its SOA, its NS and the address of its server.
fn zone(name: &str, address: u8) -> Zone {
    let text = format!(
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.{address}\n"
    );
    Zone::read(
        id(name),
        dns_proto::Name::from_text(&format!("{name}.test")).unwrap(),
        &text,
    )
    .unwrap()
}

/// Two zones, six records of an operator.
fn set() -> Zones {
    Zones::new(vec![zone("one", 1), zone("two", 2)], Served::Upstream).unwrap()
}

const SET_RECORDS: usize = 6;

/// A set that shares a cell counts what the cell leaves free in each check: up to the bound it
/// builds, one record past it refuses with the records of the copy of the root named. With the
/// cell at 0, the same set builds, and a refusal past the bound names no root. Break: the budget
/// of a set starts from 0.
#[test]
fn a_set_that_shares_a_reserve_counts_it() {
    let reserve = RecordReserve::new();
    let base = set().with_reserve(&reserve);
    reserve.set(MAX_SET_RECORDS - SET_RECORDS);
    assert!(base.with_zone(zone("one", 9)).is_ok());
    let unchecked = Zones::unchecked(vec![zone("one", 1), zone("two", 2)], Served::Upstream)
        .unwrap()
        .with_reserve(&reserve);
    assert!(unchecked.clone().check().is_ok());
    reserve.set(MAX_SET_RECORDS - SET_RECORDS + 1);
    let past = ZoneError::TooManySetRecordsWithRoot {
        records: MAX_SET_RECORDS + 1,
        root: MAX_SET_RECORDS - SET_RECORDS + 1,
        limit: MAX_SET_RECORDS,
    };
    assert_eq!(base.with_zone(zone("one", 9)).err(), Some(past.clone()));
    assert_eq!(unchecked.check().err(), Some(past.clone()));
    assert_eq!(
        past.to_string(),
        format!(
            "the zones hold {} records together with the {} records of the local root copy, and \
             this build holds {MAX_SET_RECORDS} in all",
            MAX_SET_RECORDS + 1,
            MAX_SET_RECORDS - SET_RECORDS + 1
        )
    );
    reserve.set(0);
    assert!(base.with_zone(zone("one", 9)).is_ok());
    let mut full = Budget::default();
    assert!(matches!(
        full.spend(MAX_SET_RECORDS + 1, 0),
        Err(ZoneError::TooManySetRecords { .. })
    ));
}

/// Every set that derives from another shares its cell, the sets that an unchecked set gives
/// included, and a count set after the build is the count that the next check reads. A set built
/// from no other takes a cell of its own. Break: one derived set takes a new cell.
#[test]
fn every_derived_set_shares_the_reserve() {
    let reserve = RecordReserve::new();
    let base = set().with_reserve(&reserve);
    let shares = |derived: &Zones, how: &str| {
        assert!(derived.reserve().is(&reserve), "{how}");
    };
    shares(&base.with_zone(zone("one", 9)).unwrap(), "with_zone");
    shares(
        &base.with_zones(vec![zone("two", 9)]).unwrap(),
        "with_zones",
    );
    shares(
        &base
            .with_shared_zones(vec![Arc::new(zone("two", 8))])
            .unwrap(),
        "with_shared_zones",
    );
    let other = set();
    shares(
        &base.with_zones_from(&other, &[id("one")]).unwrap(),
        "with_zones_from",
    );
    shares(
        &base.with_stopped(&[(id("one"), Arc::from("stopped"))]),
        "with_stopped",
    );
    let freeze = journal::Frozen {
        sequence: 1,
        serial: dns_proto::Serial::new(1),
        since: 1,
    };
    shares(&base.with_frozen(&[(id("two"), freeze)]), "with_frozen");
    shares(
        &base.with_published(&base, &[]).unwrap().zones,
        "with_published",
    );
    let unchecked = Zones::unchecked(vec![zone("one", 1), zone("two", 2)], Served::Upstream)
        .unwrap()
        .with_reserve(&reserve);
    let checked = |set: UncheckedZones, how: &str| {
        assert!(set.reserve().is(&reserve), "{how}");
        shares(&set.check().unwrap(), how);
    };
    checked(unchecked.clone(), "check");
    checked(
        unchecked.with_stopped(&[(id("one"), Arc::from("stopped"))]),
        "unchecked with_stopped",
    );
    checked(
        unchecked.with_zones(vec![zone("one", 7)]).unwrap(),
        "unchecked with_zones",
    );
    checked(
        unchecked
            .with_shared_zones(vec![Arc::new(zone("one", 6))])
            .unwrap(),
        "unchecked with_shared_zones",
    );
    assert!(!set().reserve().is(&reserve));
    assert!(
        !Zones::unchecked(Vec::new(), Served::Upstream)
            .unwrap()
            .reserve()
            .is(&reserve)
    );
    let derived = base.with_zone(zone("one", 9)).unwrap();
    reserve.set(MAX_SET_RECORDS);
    assert!(derived.with_zone(zone("one", 5)).is_err());
}

/// The room for a new copy of the root counts the records of the copy in place of what the cell
/// leaves free, so a copy that replaces the one before counts once. Break: the count of the cell
/// added to the room.
#[test]
fn room_for_counts_the_records_in_place_of_the_reserve() {
    let reserve = RecordReserve::new();
    let base = set().with_reserve(&reserve);
    reserve.set(MAX_SET_RECORDS - SET_RECORDS);
    assert_eq!(base.room_for(MAX_SET_RECORDS - SET_RECORDS), Ok(()));
    assert_eq!(
        base.room_for(MAX_SET_RECORDS - SET_RECORDS + 1),
        Err(ZoneError::TooManySetRecordsWithRoot {
            records: MAX_SET_RECORDS + 1,
            root: MAX_SET_RECORDS - SET_RECORDS + 1,
            limit: MAX_SET_RECORDS,
        })
    );
}

/// The room for a new version of a zone counts it in place of what the zone serves, beside the other
/// zones and what the cell leaves free.
/// Breaks: the zone counts twice. The cell counts nothing.
#[test]
fn room_for_a_version_counts_it_in_place_of_its_zone() {
    let reserve = RecordReserve::new();
    let base = set().with_reserve(&reserve);
    let one = SET_RECORDS / 2;
    for left in [0, 10] {
        reserve.set(left);
        let most = MAX_SET_RECORDS - left - one;
        assert_eq!(base.room_for_version(&id("one"), most), Ok(()), "{left}");
        assert!(base.room_for_version(&id("one"), most + 1).is_err());
        assert!(base.room_for_version(&id("one"), 1).is_ok());
    }
}

/// What the pending versions add counts beside the copy of the root in each check, and the refusal
/// says that a signed zone waits.
/// Breaks: one count takes the place of the other. The room of a copy leaves out the versions.
#[test]
fn a_pending_version_counts_beside_the_root() {
    let reserve = RecordReserve::new();
    let base = set().with_reserve(&reserve);
    reserve.set(10);
    reserve.set_pending(MAX_SET_RECORDS - SET_RECORDS - 10);
    assert!(base.with_zone(zone("one", 9)).is_ok());
    assert_eq!(base.room_for(10), Ok(()));
    assert!(base.room_for(11).is_err());
    assert_eq!(base.room_for_version(&id("one"), SET_RECORDS / 2), Ok(()));
    reserve.set_pending(reserve.pending() + 1);
    let refused = ZoneError::TooManySetRecordsWithPending {
        records: MAX_SET_RECORDS + 1,
        pending: MAX_SET_RECORDS - SET_RECORDS - 9,
        limit: MAX_SET_RECORDS,
    };
    assert_eq!(base.with_zone(zone("one", 9)).err(), Some(refused));
    reserve.set_pending(0);
    assert!(base.with_zone(zone("one", 9)).is_ok());
}

/// Two sets that serve the same compare equal whatever cell they share, and the debug form names
/// the count. Break: an equality of the cell by its count.
#[test]
fn two_sets_with_other_reserves_compare_equal() {
    let reserve = RecordReserve::new();
    reserve.set(5);
    assert_eq!(set().with_reserve(&reserve), set());
    assert_eq!(format!("{reserve:?}"), "RecordReserve(5)");
}
