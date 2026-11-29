//! The tests of [`apply_strict`]: each refusal with its control.

use dns_proto::{Name, RecordType, Serial};

use super::*;
use crate::{Owners, ZoneId};

fn zone(serial: u32, body: &str) -> Zone {
    Zone::read(
        ZoneId::new("home-arpa").unwrap(),
        Name::from_text("home.arpa").unwrap(),
        &format!(
            "$TTL 300\n@ IN SOA ns admin {serial} 3600 600 604800 300\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{body}"
        ),
    )
    .unwrap()
}

/// The records of `zone` at `owner` that are not SOA records.
fn at(zone: &Zone, owner: &str) -> Vec<Record<'static>> {
    let owner = Name::from_text(owner).unwrap();
    zone.holds()
        .filter(|record| record.name == owner && record.record_type() != RecordType::SOA)
        .cloned()
        .collect()
}

fn soa(zone: &Zone) -> Record<'static> {
    zone.soa_record().unwrap().clone()
}

/// The difference from `before` to `after` with these lists, made by hand.
fn by_hand(
    before: &Zone,
    after: &Zone,
    deleted: Vec<Record<'static>>,
    added: Vec<Record<'static>>,
) -> Difference {
    Difference::new(soa(before), soa(after), deleted, added).unwrap()
}

/// The copy of a zone is its transferable records.
#[test]
fn a_copy_holds_what_a_transfer_sends() {
    let zone = zone(
        1,
        "sub IN NS ns.sub\nns.sub IN A 192.0.2.53\n;off h IN A 192.0.2.9\n",
    );
    assert_eq!(Secondary::of(&zone).forms(), zone.transferable());
}

/// The difference of two versions turns the copy of one into the copy of the other.
#[test]
fn the_difference_of_two_versions_applies() {
    let before = zone(1, "a 300 IN A 192.0.2.10\nb IN A 192.0.2.11\n");
    let after = zone(2, "a 60 IN A 192.0.2.10\nc IN A 192.0.2.12\n");
    let difference = before.difference(&after, Owners::All, usize::MAX).unwrap();
    assert_eq!(
        apply_strict(&Secondary::of(&before), [&difference]),
        Ok(Secondary::of(&after))
    );
}

/// A deletion of a record that the copy does not hold is refused by the rule of a secondary, and
/// one of a record that it holds at another lifetime, or in another case, by the exact form. The
/// control deletes the record as held.
#[test]
fn a_deletion_of_a_record_not_held_in_that_form_is_refused() {
    let before = zone(1, "a 300 IN A 192.0.2.10\n");
    let after = zone(2, "");
    let other = zone(1, "a 60 IN A 192.0.2.10\nz IN A 192.0.2.99\n");
    let copy = Secondary::of(&before);
    let missing = by_hand(&before, &after, at(&other, "z.home.arpa"), Vec::new());
    assert!(
        matches!(
            apply_strict(&copy, [&missing]),
            Err(StrictError::Copy(CopyApplyError::Missing { at: 0, .. }))
        ),
        "{missing:?}"
    );
    let spelled = Record {
        name: Name::from_text("A.home.arpa").unwrap(),
        ..at(&before, "a.home.arpa")[0].clone()
    };
    for record in [at(&other, "a.home.arpa")[0].clone(), spelled] {
        let wrong = by_hand(&before, &after, vec![record], Vec::new());
        assert!(
            matches!(
                apply_strict(&copy, [&wrong]),
                Err(StrictError::Form { at: 0, .. })
            ),
            "{wrong:?}"
        );
    }
    let right = by_hand(&before, &after, at(&before, "a.home.arpa"), Vec::new());
    assert_eq!(apply_strict(&copy, [&right]), Ok(Secondary::of(&after)));
}

/// An addition of a record that the copy holds, in another case of its owner or at another
/// lifetime, is refused. The control deletes the record first, which a new lifetime does.
#[test]
fn an_addition_of_a_record_held_in_any_form_is_refused() {
    let before = zone(1, "www 300 IN A 192.0.2.10\n");
    let other = zone(2, "WWW 60 IN A 192.0.2.10\n");
    let copy = Secondary::of(&before);
    let wrong = by_hand(&before, &other, Vec::new(), at(&other, "www.home.arpa"));
    assert!(matches!(
        apply_strict(&copy, [&wrong]),
        Err(StrictError::Copy(CopyApplyError::Present { at: 0, .. }))
    ));
    let right = by_hand(
        &before,
        &other,
        at(&before, "www.home.arpa"),
        at(&other, "www.home.arpa"),
    );
    assert_eq!(apply_strict(&copy, [&right]), Ok(Secondary::of(&other)));
}

/// One record deleted and added in the same form is kept, which no change is. The control adds
/// it at another lifetime.
#[test]
fn a_record_deleted_and_added_in_one_form_is_refused() {
    let before = zone(1, "a IN A 192.0.2.10\n");
    let after = zone(2, "a IN A 192.0.2.10\n");
    let same = at(&before, "a.home.arpa");
    let wrong = by_hand(&before, &after, same.clone(), same);
    assert!(matches!(
        apply_strict(&Secondary::of(&before), [&wrong]),
        Err(StrictError::Kept { at: 0, .. })
    ));
    let longer = zone(2, "a 60 IN A 192.0.2.10\n");
    let right = by_hand(
        &before,
        &longer,
        at(&before, "a.home.arpa"),
        at(&longer, "a.home.arpa"),
    );
    assert_eq!(
        apply_strict(&Secondary::of(&before), [&right]),
        Ok(Secondary::of(&longer))
    );
}

/// Each difference applies to the copy that the one before it left, so a chain applies in its
/// order and fails swapped, at its first difference, whose older serial is not the serial of the
/// copy, and twice, at its second, which starts where no difference ended.
#[test]
fn a_chain_applies_in_its_order_alone() {
    let one = zone(1, "a IN A 192.0.2.10\n");
    let two = zone(2, "a IN A 192.0.2.11\n");
    let three = zone(3, "a IN A 192.0.2.12\n");
    let first = one.difference(&two, Owners::All, usize::MAX).unwrap();
    let second = two.difference(&three, Owners::All, usize::MAX).unwrap();
    let copy = Secondary::of(&one);
    assert_eq!(
        apply_strict(&copy, [&first, &second]),
        Ok(Secondary::of(&three))
    );
    assert_eq!(
        apply_strict(&copy, [&second, &first]),
        Err(StrictError::Copy(CopyApplyError::Start {
            serial: Serial::new(1),
            starts: Serial::new(2),
        }))
    );
    assert_eq!(
        apply_strict(&copy, [&first, &first]),
        Err(StrictError::Copy(CopyApplyError::Gap {
            at: 1,
            ended: Serial::new(2),
            starts: Serial::new(1),
        }))
    );
}
