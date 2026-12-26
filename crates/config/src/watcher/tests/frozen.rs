//! The tests of a pass of the watcher over a frozen zone.

use super::*;

/// After the thaw, the files of the zone take changes again: the watcher makes a revision of
/// a later edit, and the projection after a command writes the zone's files, keeping a copy of
/// an edit it overwrites.
#[test]
fn after_the_thaw_the_files_of_the_zone_take_changes_again() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 2)).unwrap();
    manager
        .zones()
        .thaw(
            &home_arpa(),
            CommandId::new("thaw-home").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(300),
            crate::ThawSerial::AsWritten,
        )
        .unwrap();
    assert_eq!(manager.files_held(&home_arpa()), Held::Free);
    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 3)).unwrap();
    let done = reconciler.reconcile(UnixSeconds::new(400)).unwrap();
    assert_eq!(done.applied.len(), 1, "{done:?}");
    assert!(done.waiting.is_empty(), "{done:?}");

    std::fs::write(home.join("records.zone"), zone_records("home.arpa", 4)).unwrap();
    api_edit(&manager, "api-1", 500);
    assert_eq!(
        std::fs::read_to_string(home.join("records.zone")).unwrap(),
        zone_records("home.arpa", 3),
        "the projection writes the zone again"
    );
    assert_eq!(rescued(&dir), 1);
}

/// A new zone whose `zone.toml` names the apex of a frozen zone that is still there waits for
/// that zone, though another frozen directory is gone, and the log names no move of it.
#[test]
fn a_new_zone_with_the_apex_of_a_frozen_zone_waits_for_that_zone() {
    let (dir, manager, reconciler, home) = frozen_beside_thawed();
    manager
        .zones()
        .freeze(
            &ZoneId::new("lab-arpa").unwrap(),
            CommandId::new("freeze-lab").unwrap(),
            (
                ChangeOrigin::Api {
                    user: "test".into(),
                },
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(260),
        )
        .unwrap();
    renamed(&dir, &home, "new-arpa", "new.arpa");
    let copy = config(&dir).join("zones/lab-copy");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("zone.toml"), "name = \"lab.arpa\"\n").unwrap();
    std::fs::write(copy.join("records.zone"), zone_records("lab.arpa", 2)).unwrap();
    let said = logged(|| {
        let done = reconciler.reconcile(UnixSeconds::new(300)).unwrap();
        assert!(done.applied.is_empty(), "{done:?}");
        assert_eq!(
            done.waiting,
            [home_arpa(), ZoneId::new("lab-arpa").unwrap()]
        );
    });
    assert!(!said.contains("lab-copy"), "{said}");
}
