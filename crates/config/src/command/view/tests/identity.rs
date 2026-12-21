//! The tests of the identity of a record, from the view of the zones or from the ledger.

use super::*;

/// The identity of the record of the running revision comes from the view, and it is the one
/// that the ledger gives. A record that changed under the view, which no code writes, is read
/// again only by a view built again. A revision with no record has none.
#[cfg(debug_assertions)]
#[test]
fn the_identity_of_a_record_comes_from_the_view_or_the_ledger() {
    let (_dir, manager) = serving();
    let revision = manager.generations.current().unwrap().unwrap();
    manager.view.store(None);
    manager.locked_for_tests(|locked| locked.publish_view());
    let ledger = manager
        .recorded_identity(revision)
        .unwrap()
        .expect("a record");
    assert_eq!(
        manager.record_identity(revision.value()).unwrap(),
        Some(ledger)
    );

    let mut record = manager.recorded_generation(revision).unwrap().unwrap();
    record.nonce = Some([0x5a; 16]);
    set_record(&manager, revision.value(), Some(record.to_bytes().unwrap()));
    assert_eq!(
        manager.record_identity(revision.value()).unwrap(),
        Some(ledger),
        "the view answers for its revision"
    );
    manager.view.store(None);
    assert_ne!(
        manager.record_identity(revision.value()).unwrap(),
        Some(ledger),
        "with no view, the ledger answers"
    );
    manager.locked_for_tests(|locked| locked.publish_view());
    assert!(manager.zones().zone_view().is_some());
    assert_eq!(
        manager.record_identity(revision.value() + 1).unwrap(),
        None,
        "the view answers for its own revision alone"
    );
}
