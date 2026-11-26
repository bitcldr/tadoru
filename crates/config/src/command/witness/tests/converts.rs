//! A change of the kind of a zone with the serial witness held: the freeze state of a primary that
//! is in doubt or not read yet refuses it with the words of the check of a frozen zone, the row of
//! the apex stays through a move, and a primary that a convert makes meets the gate as a new zone.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::freeze::{example_journal, seeded_pair};
use super::*;
use crate::command::convert::{ConvertZone, Target};

/// The convert of the zone `id` into `target`, to the new id `to` where one is named, with the
/// files that the running revision records for it.
fn convert_of(manager: &ConfigManager, id: &str, target: Target, to: Option<&str>) -> Payload {
    let revision = manager.generations.current().unwrap().unwrap();
    let record = manager.recorded_generation(revision).unwrap().unwrap();
    let directory = std::path::Path::new("zones").join(id);
    let files = record
        .manifest
        .iter()
        .map(|entry| entry.path.clone())
        .filter(|path| path.starts_with(&directory))
        .collect();
    let apex = id.trim_end_matches("-test");
    let records = match &target {
        Target::Primary { .. } => Some(format!(
            "$TTL 300\n@ IN SOA ns.{apex}.test. admin.{apex}.test. (1 3600 600 604800 300)\n\
             @ IN NS ns.{apex}.test.\nns IN A 192.0.2.7\n"
        )),
        Target::StaticStub => Some(format!(
            "{apex}.test. 300 IN NS ns.{apex}.test.\nns.{apex}.test. 300 IN A 192.0.2.9\n"
        )),
        Target::LearnedStub { .. } => None,
    };
    Payload::ConvertZone(ConvertZone {
        zone: zone::ZoneId::new(id).unwrap(),
        to: to.map(|to| zone::ZoneId::new(to).unwrap()),
        target,
        records,
        files,
    })
}

fn learned() -> Target {
    Target::LearnedStub {
        primaries: vec![String::from("192.0.2.53")],
    }
}

/// A primary whose freeze state is in doubt, here with its journal gone, is refused with the words
/// of the check of a frozen zone and "takes no change of its kind", at its id and with a new id.
/// Break: the arm of a freeze state in doubt left out of the step, so the state is left to the
/// trace, which answers `zone-journal` at the id and lets the move through.
#[test]
fn a_primary_in_doubt_takes_no_convert() {
    for to in [None, Some("example-two")] {
        let dir = seeded_pair();
        std::fs::remove_file(example_journal(&dir)).unwrap();
        let (manager, _live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
        replayed.unwrap();
        let refused = manager
            .submit(
                crate::command::tests::command(
                    "convert",
                    convert_of(&manager, "example-test", learned(), to),
                ),
                NOW + 110,
            )
            .unwrap_err();
        let words = refused.to_string();
        assert!(
            words.contains("takes no change of its kind while its freeze state is not certain"),
            "{to:?}: {words}"
        );
        assert!(
            matches!(&refused, CommandError::Invalid(error) if error.rule.is_none()),
            "{refused:?}"
        );
    }
}

/// Before the replay of a start that holds the witness, a primary whose journal is not read yet is
/// refused with the words of the check of a frozen zone, at its id and with a new id. Break: the arm
/// of a state not read yet with the witness left out of the step.
#[test]
fn a_primary_not_read_yet_takes_no_convert_before_the_replay() {
    for to in [None, Some("example-two")] {
        let dir = seeded_pair();
        let (_manager, _live, _witness, replayed) = started(&dir, NOW + 100, |manager| {
            let refused = manager
                .submit(
                    crate::command::tests::command(
                        "convert",
                        convert_of(manager, "example-test", learned(), to),
                    ),
                    NOW + 110,
                )
                .unwrap_err()
                .to_string();
            assert!(
                refused.contains("takes no change of its kind before the replay of the start"),
                "{to:?}: {refused}"
            );
        });
        replayed.unwrap();
    }
}

/// The row of the serial witness belongs to the apex, so a move of a primary to a stub at a new id
/// leaves it as it was. A static primary turned into a stub and back into a primary at its id meets
/// the gate as a new zone: its serial of 1 moves past the row of its apex, and the zone serves.
/// Break: the class of the convert in the gate a bystander, which leaves the serial in its text and
/// holds the zone for a move.
#[test]
fn the_row_of_the_apex_stays_and_a_primary_made_meets_the_gate() {
    let dir = seeded_pair();
    let (manager, live, _witness, replayed) = started(&dir, NOW + 100, |_| {});
    replayed.unwrap();
    let before = rows_of(&dir);
    let moved = convert_of(
        &manager,
        "example-test",
        Target::StaticStub,
        Some("example-two"),
    );
    manager
        .submit(crate::command::tests::command("moved", moved), NOW + 110)
        .unwrap();
    assert_eq!(
        row(&rows_of(&dir), "example.test"),
        row(&before, "example.test"),
        "the row of the apex"
    );
    let lab_row = row(&before, "lab.test").unwrap().serial.value();
    for (name, target) in [
        ("stub", Target::StaticStub),
        ("primary", Target::Primary { serial: None }),
    ] {
        let payload = convert_of(&manager, "lab-test", target, None);
        manager
            .submit(crate::command::tests::command(name, payload), NOW + 120)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
    assert_eq!(stop_in(&live, "lab-test"), Some(None));
    let (serial, _) = served(&live, "lab-test");
    assert!(
        dns_proto::Serial::new(serial).is_ahead_of(dns_proto::Serial::new(lab_row)),
        "{serial} after the row {lab_row}"
    );
}
