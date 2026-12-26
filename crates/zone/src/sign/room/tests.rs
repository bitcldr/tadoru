//! The count of a set before its signatures against the check of the set that has them.

use std::sync::Arc;

use dns_proto::Name;

use super::*;
use crate::sign::KeysProblem;
use crate::sign::tests::{TestKey, first_of};
use crate::{RecordReserve, Served};

const DENIALS: [Denial; 2] = [Denial::Nsec, Denial::Nsec3];

/// The zone `<id>.test` with three records and `names` addresses.
fn zone(id: &str, names: usize) -> Arc<Zone> {
    let body: String = (0..names).map(|n| format!("n{n} A 192.0.2.7\n")).collect();
    let text =
        format!("$TTL 300\n@ SOA ns admin 1 3600 600 604800 300\n@ NS ns\nns A 192.0.2.1\n{body}");
    let apex = Name::from_text(&format!("{id}.test")).unwrap();
    Arc::new(Zone::read(ZoneId::new(id).unwrap(), apex, &text).unwrap())
}

fn set(zones: &[&Arc<Zone>], reserve: &RecordReserve) -> Result<Zones, ZoneError> {
    let zones = zones.iter().map(|zone| Arc::clone(zone)).collect();
    Zones::from_shared(zones, Served::Upstream, reserve)
}

fn one() -> [TestKey; 1] {
    [TestKey::csk(1)]
}

fn shape() -> KeyShape {
    KeyShape::of(&one()).unwrap()
}

/// The shape counts each key once and each signer in its own set, and a list that signs nothing
/// has none. Break: a key that signs one of the two sets counts in both.
#[test]
fn a_shape_is_the_one_of_the_keys() {
    let split = [
        TestKey::csk(1).answers(true, false),
        TestKey::csk(2).answers(true, false),
        TestKey::csk(3).answers(false, true),
    ];
    let shape = KeyShape::of(&split).unwrap();
    assert_eq!((shape.keys, shape.sign_keys, shape.sign_rest), (3, 2, 1));
    assert_eq!(KeyShape::of::<TestKey>(&[]), Err(KeysProblem::None));
}

/// The set with the forms that `room_signed` counts is taken at the last record that fits, and is
/// refused with the same words one record past it. Break: the source of a signed zone counts twice,
/// or the count leaves out the reserve.
#[test]
fn the_count_before_the_signatures_is_the_one_after_them() {
    for denial in DENIALS {
        let (signed, plain) = (zone("signed", 5), zone("plain", 9));
        let made = first_of(&signed, &one(), 2, denial);
        let reserve = RecordReserve::new();
        let before = set(&[&signed, &plain], &reserve).unwrap();
        let form = |zone: &Zone| match zone.id() == signed.id() {
            true => SignedForm::Made(shape(), denial),
            false => SignedForm::Held,
        };
        let records = before.room_signed(form).unwrap();
        reserve.set(MAX_SET_RECORDS - records);
        assert_eq!(before.room_signed(form), Ok(MAX_SET_RECORDS));
        set(&[&made, &plain], &reserve).unwrap();
        reserve.set(MAX_SET_RECORDS - records + 1);
        let refused = before.room_signed(form).unwrap_err();
        assert_eq!(set(&[&made, &plain], &reserve).unwrap_err(), refused);
    }
}

/// A form that is made takes the place of the one of now, and a version that waits for its row
/// counts beside both. Break: the form that is served counts too, or the waiting one does not.
#[test]
fn a_new_form_replaces_the_one_that_is_served() {
    let source = zone("signed", 5);
    let held = first_of(&source, &one(), 2, Denial::Nsec);
    let reserve = RecordReserve::new();
    let zones = set(&[&held], &reserve).unwrap();
    let with = |form| zones.room_signed(|_| form).unwrap();
    let now = source.records() + held.signed_records();
    assert_eq!(with(SignedForm::Held), now);
    assert_eq!(with(SignedForm::Made(shape(), Denial::Nsec)), now);
    reserve.set_pending(4);
    assert_eq!(with(SignedForm::Made(shape(), Denial::Nsec)), now + 4);
}

/// Two zones that fit alone and not together are refused with the count of both.
#[test]
fn two_zones_that_fit_alone_are_refused_together() {
    let (one, two) = (zone("one", 5), zone("two", 5));
    let reserve = RecordReserve::new();
    let zones = set(&[&one, &two], &reserve).unwrap();
    let made = SignedForm::Made(shape(), Denial::Nsec);
    let alone = |id: &ZoneId| {
        zones.room_signed(|zone| match zone.id() == id {
            true => made,
            false => SignedForm::Held,
        })
    };
    let first = alone(one.id()).unwrap();
    reserve.set(MAX_SET_RECORDS - first);
    assert_eq!(alone(one.id()), Ok(MAX_SET_RECORDS));
    assert_eq!(alone(two.id()), Ok(MAX_SET_RECORDS));
    assert!(matches!(
        zones.room_signed(|_| made),
        Err(ZoneError::TooManySetRecordsWithRoot { records, .. }) if records > MAX_SET_RECORDS
    ));
}

/// A set that fits with one key and not in a rollover is taken, and the warning names each signed
/// zone with the count of its own peak. Break: the count of now takes two keys.
#[test]
fn a_set_can_fit_and_have_no_room_for_a_rollover() {
    for denial in DENIALS {
        let source = zone("signed", 5);
        let keys = [TestKey::csk(1), TestKey::csk(2)];
        let peak = first_of(&source, &keys, 2, denial).signed_records();
        let held = first_of(&source, &one(), 2, denial);
        let plain = zone("plain", 9);
        let reserve = RecordReserve::new();
        let zones = set(&[&held, &plain], &reserve).unwrap();
        let of = |zone: &Zone| (zone.id() == held.id()).then(|| (shape(), denial));
        let at_peak = source.records() + peak + plain.records();
        reserve.set(MAX_SET_RECORDS - at_peak);
        assert_eq!(zones.rollover_room(of), []);
        reserve.set(MAX_SET_RECORDS - at_peak + 1);
        assert!(zones.room_signed(|_| SignedForm::Held).is_ok());
        assert_eq!(
            zones.rollover_room(of),
            [(held.id().clone(), MAX_SET_RECORDS + 1)]
        );
    }
}

/// The served DNSKEY set gives the peak that the keys themselves give, for one key, for two that
/// share the work, and for two that sign each set. A zone with no signature has no peak.
/// Breaks: each record at the apex is a key. The count of the keys is always one. The chain is NSEC.
#[test]
fn the_served_keys_give_the_peak() {
    let split = [
        TestKey::csk(1).answers(true, false),
        TestKey::csk(2).answers(false, true),
    ];
    let both = [TestKey::csk(1), TestKey::csk(2)];
    let source = zone("signed", 5);
    for denial in DENIALS {
        assert_eq!(source.peak_in_a_rollover(denial), None);
        for keys in [&one()[..], &split, &both] {
            let held = first_of(&source, keys, 2, denial);
            let shape = KeyShape::of(keys).unwrap().in_a_rollover();
            let peak = SignedForm::Made(shape, denial).records(&held);
            assert!(peak > held.own_records() + held.signed_records());
            assert_eq!(held.peak_in_a_rollover(denial), Some(peak), "{denial:?}");
        }
    }
}
