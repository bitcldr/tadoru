//! The tests of the zones that the health report names frozen.

/// A day to the second is no note, and a second more is. A freeze before the floor of the
/// clock carries none, because the clock that wrote it was wrong. A zone that the list names
/// already, such as one at its files, keeps that entry alone, and takes the note.
#[test]
fn a_freeze_is_noted_after_a_day() {
    let (_dir, _router, manager) = crate::zones::tests::four_zones_as(tadoru_core::Role::Operator);
    let view = manager.zones().zone_view().unwrap();
    let noted = |now: u64, floor: Option<u64>| {
        let listed = super::super::with_frozen(&view.snapshot.zones, Vec::new(), now, floor);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].zone, "frozen-zone");
        listed[0].note.is_some()
    };
    assert!(!noted(300 + super::super::FROZEN_LONG, None));
    assert!(noted(300 + super::super::FROZEN_LONG + 1, None));
    assert!(noted(300 + super::super::FROZEN_LONG + 1, Some(300)));
    assert!(!noted(300 + super::super::FROZEN_LONG + 1, Some(301)));
    let at_files = super::super::ZoneHealth {
        zone: String::from("frozen-zone"),
        state: super::super::ZoneHealthState::AtFiles,
        reason: String::from("r"),
        witness_stop: None,
        key_change: None,
        note: None,
    };
    let listed = super::super::with_frozen(&view.snapshot.zones, vec![at_files], 1_000_000, None);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].state, super::super::ZoneHealthState::AtFiles);
    assert!(listed[0].note.is_some(), "{listed:?}");
}
