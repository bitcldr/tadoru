//! The tests of an ACME record against the room of its zone and of the set.

use super::*;

/// An add past the room of its zone is refused for good, and holds nothing.
#[test]
fn an_add_past_the_room_of_its_zone_is_refused_for_good() {
    let (_dir, manager, live) = serving();
    let bound = live
        .load()
        .zones
        .iter()
        .find(|zone| zone.id() == &example_test())
        .unwrap()
        .text_bound();
    manager.set_room_for_tests(bound, u64::MAX);
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let refused = acme_id();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record, refused.clone(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedFinal(reason) = outcome else {
        panic!("an add past the room is refused for good: {outcome:?}");
    };
    assert!(reason.contains("one zone file holds"), "{reason}");
    assert!(!held(&manager, &refused), "a refused add wrote nothing");
    assert!(txt(&live).is_empty());
}

/// An add whose own zone fills the set, with no other zone past its base, promises no
/// checkpoint: nothing is due, and the reason says to make room. Review found the checkpoints
/// promised where none came.
#[test]
fn an_add_that_fills_the_set_alone_promises_no_checkpoint() {
    let (_dir, manager, live) = serving();
    manager.set_room_for_tests(u64::MAX, 1);
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(record, acme_id(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("an add past the room of the set waits: {outcome:?}");
    };
    assert!(reason.contains("Remove records"), "{reason}");
    assert!(!reason.contains("noted due"), "{reason}");
    assert!(!reason.contains("checkpoint gives back"), "{reason}");
    assert!(manager.checkpoints.lock().unwrap().due.is_empty());
}

/// An add past the room of the set waits, the zones with updates are noted due, and once a
/// checkpoint of one frees its room, the add applies.
#[test]
fn an_add_past_the_room_of_the_set_waits_for_a_checkpoint() {
    use super::super::super::updates::tests::{add_room_zone, other_command};
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    manager
        .zones()
        .submit_update(other_command("o1", 7), UnixSeconds::new(150))
        .unwrap();
    let other = zone::ZoneId::new("other-test").unwrap();
    let snapshot = live.load();
    let record = manager
        .recorded_generation(snapshot.revision)
        .unwrap()
        .unwrap();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    let served = |id: &zone::ZoneId| {
        snapshot
            .zones
            .iter()
            .find(|zone| zone.id() == id)
            .unwrap()
            .text_bound()
    };
    let size = |zone: &str| {
        let path = std::path::PathBuf::from(format!("zones/{zone}/records.zone"));
        record
            .manifest
            .iter()
            .find(|entry| entry.path == path)
            .unwrap()
            .bytes
    };
    // Room for the add with the other zone checkpointed, and none while it waits.
    let set = total - size("example-test") + served(&example_test()) + 200;
    assert!(served(&other) - size("other-test") > 400);
    manager.set_room_for_tests(u64::MAX, set);
    let record_of = || AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let waiting = acme_id();
    let outcome =
        manager
            .zones()
            .submit_acme_record(record_of(), waiting.clone(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("an add past the room of the set waits: {outcome:?}");
    };
    // The zone, the reason and the way out.
    for words in [
        "This change of zone example-test needs that room",
        "a whole configuration holds",
        "Remove records, or make the configuration smaller",
        "These zones are noted due, and each checkpoint gives back the room past its file: \
         other-test",
        "Once there is room, the next order puts the record in",
    ] {
        assert!(reason.contains(words), "{words}: {reason}");
    }
    assert!(!held(&manager, &waiting));
    assert!(
        manager.checkpoints.lock().unwrap().due.contains_key(&other),
        "the other zone is due"
    );
    manager
        .zones()
        .checkpoint(
            &other,
            (
                crate::command::tests::by_hand(),
                tadoru_core::rights::Authority::Socket,
                tadoru_core::Acting::server(),
            ),
            UnixSeconds::new(210),
        )
        .unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(record_of(), acme_id(), UnixSeconds::new(220));
    assert_eq!(outcome, AcmeOutcome::Applied);
}
