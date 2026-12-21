//! The tests of an ACME record held to the lifetime and the values that stand.

use super::*;

/// The add refuses for good an owner whose TXT set has another lifetime than 60 seconds, and a
/// value that stands there already. A set of 60 seconds takes the record beside its own values.
#[test]
fn an_add_is_held_to_the_lifetime_and_the_values_that_stand() {
    let (_dir, manager, live) = serving();
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let records = format!("{ZONE_RECORDS}_acme-challenge 300 IN TXT \"old\"\n");
    let zone_file = "zones/example-test/records.zone";
    let replace = Payload::ReplaceFile {
        path: std::path::PathBuf::from(zone_file),
        content: records,
    };
    change(&manager, "longer-set", replace);
    let AcmeOutcome::RefusedFinal(reason) =
        manager
            .zones()
            .submit_acme_record(record, acme_id(), UnixSeconds::new(200))
    else {
        panic!("a set of 300 seconds is refused for good");
    };
    assert!(reason.contains("a lifetime of 300 seconds"), "{reason}");

    let standing = format!("{ZONE_RECORDS}_acme-challenge 60 IN TXT \"{VALUE}\"\n");
    let (_dir, manager, live) = serving_with(&standing);
    let record = AcmeRecord::add(&live.load(), "example.test", VALUE).unwrap();
    let AcmeOutcome::RefusedFinal(reason) =
        manager
            .zones()
            .submit_acme_record(record, acme_id(), UnixSeconds::new(200))
    else {
        panic!("a value that stands is refused for good");
    };
    assert!(reason.contains("stands at _acme-challenge.example.test. already"));

    let beside = format!("{ZONE_RECORDS}_acme-challenge 60 IN TXT \"old\"\n");
    let (_dir, manager, live) = serving_with(&beside);
    added(&manager, &live, VALUE);
    assert_eq!(txt(&live).len(), 2);
}
