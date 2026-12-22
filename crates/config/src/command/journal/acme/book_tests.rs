//! The tests of an ACME record that set or read the book of the zones of the applier.

use super::tests::*;
use super::*;
use crate::command::ConfigManager;
use tadoru_core::UnixSeconds;
use tadoru_core::acme::acme_id;

/// The record of a challenge takes a row at the time of its add, and its removal deletes the
/// row. Break: skip the writer of an ACME record.
#[test]
fn a_challenge_record_takes_a_row_and_its_removal_deletes_it() {
    let (_dir, manager, live) = serving();
    manager.zones().start_record_times_as_a_start();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let add = acme_id();
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(record, add.clone(), UnixSeconds::new(200)),
        AcmeOutcome::Applied
    );
    let set = txt(&live);
    let digest = zone::RecordIdentity::of(&set[0]).octets();
    let row = |manager: &ConfigManager| {
        manager.locked_for_tests(|locked| {
            locked
                .times_known(&example_test())
                .flatten()
                .expect("the zone is known")
                .rows
                .get(&digest)
                .map(|timed| timed.at())
        })
    };
    assert_eq!(row(&manager), Some(UnixSeconds::new(200)));
    let removing = acme_id();
    assert_eq!(
        manager
            .zones()
            .submit_acme_record(removal(VALUE, &add), removing, UnixSeconds::new(220)),
        AcmeOutcome::Applied
    );
    assert_eq!(row(&manager), None);
}

/// A zone held stopped counts one whole master file, and no checkpoint comes for it: the
/// refusal names it, with its way out, and promises it no checkpoint.
#[test]
fn an_add_past_a_held_zone_names_it_and_its_way_out() {
    use super::super::updates::tests::add_room_zone;
    let (_dir, manager, live) = serving();
    add_room_zone(&manager);
    let other = zone::ZoneId::new("other-test").unwrap();
    manager.locked_for_tests(|locked| {
        locked
            .zone_book()
            .stop_for_tests(other.clone(), std::sync::Arc::from("held for the test"))
    });
    let record = manager
        .recorded_generation(live.load().revision)
        .unwrap()
        .unwrap();
    let total: u64 = record.manifest.iter().map(|entry| entry.bytes).sum();
    manager.set_room_for_tests(1 << 20, total + (1 << 19));
    let add = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let outcome = manager
        .zones()
        .submit_acme_record(add, acme_id(), UnixSeconds::new(200));
    let AcmeOutcome::RefusedRetry(reason) = outcome else {
        panic!("an add past a held zone waits: {outcome:?}");
    };
    for words in [
        "These zones count one whole master file, and no checkpoint comes for them on its own: \
         other-test",
        "`tadoru zone journal remake <zone-id>` binds a zone",
    ] {
        assert!(reason.contains(words), "{words}: {reason}");
    }
    assert!(!reason.contains("noted due"), "{reason}");
}
