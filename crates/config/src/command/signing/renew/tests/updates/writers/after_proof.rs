//! A zone whose proof waited for the disk, and what stood beside that proof: a change of records that is
//! not at its end, a damaged file, another revision, and a journal that is gone.

use zone_store::journal::FILE;
use zone_store::signed_zones::Which;

use super::*;
use crate::command::journal::updates::tests::generation;
use crate::command::signing::start::STOP_FILES;
use crate::command::signing::start::tests::{let_writes, stop_writes};

/// Stop the change of records `k1` of a signed zone right after `step`.
fn left_at(step: Step) -> (Fixture, Vec<u8>, u32) {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    STOP_AFTER.set(Some(step));
    let _ = catch_unwind(AssertUnwindSafe(|| server.write(Records, "k1")));
    assert_eq!(STOP_AFTER.get(), None);
    assert_eq!(server.ends(Records), ["received"]);
    drop(server);
    (fixture, keys, serial)
}

/// A start of `fixture` while the disk takes no write for a proof.
fn stopped(fixture: &Fixture, keys: &[u8]) -> Updated {
    stop_writes(fixture, "WHEN OLD.name LIKE 'example.test%'");
    let server = Updated::of(fixture, keys);
    assert_eq!(server.run.serves(), Err(String::from(STOP_FILES)));
    server
}

fn try_again(server: &Updated, offset: i64) {
    (server.run.manager).settle_signing(UnixSeconds::new(NOW + offset));
}

/// Change another part of the configuration, so a later revision runs.
fn note(server: &Updated) {
    let note = Payload::CreateFile {
        path: std::path::PathBuf::from("notes/n1.md"),
        content: "x".into(),
    };
    generation(&server.run.manager, "n1", note, NOW + 80);
}

/// Put the version that serves at the name of the next one, as a crash before the rename leaves it.
fn unnamed(fixture: &Fixture) {
    std::fs::rename(fixture.path(Which::Committed), fixture.path(Which::Next)).unwrap();
}

/// A change of records waits beside the proof of its zone: one whose frame is in the journal, and one
/// that has none. It gets its end with the zone, or before it, or in a pass after it where the ledger
/// failed first. The zone takes the next update then, with no restart, also where a later revision came
/// in between.
/// Breaks: the change waits for the next start, because the zone is stopped. The place in the journal
/// does not come back with its last change. The stop for the signing counts as another stop later. The
/// place that comes back is the one of the revision of the start.
#[test]
fn a_change_of_records_comes_back_with_its_zone() {
    for step in [Step::Frame, Step::Begun] {
        for (fails, is_later) in [
            ("never", false),
            ("before the try", false),
            ("after the try", false),
            ("after the try", true),
        ] {
            let says = format!("{step:?}, {fails}, {is_later}");
            let (fixture, keys, serial) = left_at(step);
            if step == Step::Begun {
                // With no new frame the start proves nothing, but for a file with no name yet.
                unnamed(&fixture);
            }
            stop_writes(&fixture, "WHEN OLD.name LIKE 'example.test%'");
            let no_end = |manager: &ConfigManager| {
                if fails != "never" {
                    manager
                        .control
                        .lock_for_tests()
                        .execute_batch(
                            "CREATE TEMP TRIGGER no_end BEFORE UPDATE ON record_changes
                             BEGIN SELECT RAISE(ABORT, 'no end, for a test'); END",
                        )
                        .unwrap();
                }
            };
            let server = Updated::with(&fixture, &keys, no_end);
            assert_eq!(server.run.serves(), Err(String::from(STOP_FILES)), "{says}");
            if fails == "before the try" {
                server.ledger("DROP TRIGGER no_end");
                try_again(&server, 80);
                assert_eq!(server.run.serves(), Err(String::from(STOP_FILES)), "{says}");
            }
            if is_later {
                note(&server);
            }
            let_writes(&fixture);
            try_again(&server, 90);
            let has_frame = step == Step::Frame;
            let now = serial + u32::from(has_frame);
            assert_eq!(server.run.serves(), Ok(now), "{says}");
            if fails == "after the try" {
                assert_eq!(server.ends(Records), ["received"], "{says}");
                server.ledger("DROP TRIGGER no_end");
                let zones = server.run.manager.zones();
                (zones.signing()).settle_open(UnixSeconds::new(NOW + 100));
            }
            let end = if has_frame { "activated" } else { "failed" };
            assert_eq!(server.ends(Records), [end], "{says}");
            assert!(server.run.manager.owed_barrier(&id()).is_none(), "{says}");
            assert_eq!(server.is_unsettled(), None, "{says}");
            assert_eq!(server.took(Records), has_frame, "{says}");
            let done = server.send("c", 9);
            assert!(matches!(done, Ok(UpdateDone::Applied)), "{says}: {done:?}");
            assert_eq!(server.run.serves(), Ok(now + 1), "{says}");
            drop(server);
            assert_eq!(
                Updated::of(&fixture, &keys).run.serves(),
                Ok(now + 1),
                "{says}"
            );
        }
    }
}

/// The committed file is damaged, and the prepared one is the version of the last frame. The damaged
/// file goes aside and the good one gets its name, so a second start serves it with no renewal.
/// Break: the good file gets its name first, and then goes aside in place of the damaged one.
#[test]
fn a_damaged_file_goes_aside_before_the_good_one_gets_its_name() {
    let (fixture, keys, serial) = left_at(Step::Frame);
    let good = std::fs::read(fixture.path(Which::Next)).unwrap();
    std::fs::write(fixture.path(Which::Committed), b"no version").unwrap();
    let server = stopped(&fixture, &keys);
    let_writes(&fixture);
    try_again(&server, 90);
    assert_eq!(server.run.serves(), Ok(serial + 1));
    drop(server);
    assert_eq!(fixture.files(), (true, false));
    assert!(std::fs::read(fixture.path(Which::Committed)).unwrap() == good);
    assert_eq!(Updated::of(&fixture, &keys).run.serves(), Ok(serial + 1));
}

/// Another part of the configuration changes while the zone waits for the disk. The zone then comes back
/// under a later revision than the one of the start, and it takes the next update.
/// Break: the place in the journal stays the one of the revision of the start.
#[test]
fn an_update_follows_under_a_later_revision() {
    let (fixture, keys, serial) = signed();
    let server = Updated::of(&fixture, &keys);
    assert!(server.send("b", 9).is_ok());
    drop(server);
    unnamed(&fixture);
    let server = stopped(&fixture, &keys);
    note(&server);
    assert_eq!(server.run.serves(), Err(String::from(STOP_FILES)));
    let_writes(&fixture);
    try_again(&server, 90);
    assert_eq!(server.run.serves(), Ok(serial + 1));
    let done = server.send("c", 9);
    assert!(matches!(done, Ok(UpdateDone::Applied)), "{done:?}");
    assert_eq!(server.run.serves(), Ok(serial + 2));
}

/// The files of the zone have each update of its journal, and the journal goes while the zone waits for
/// the disk. The start proved another state of the disk, so the zone does not serve, and it leaves the
/// list.
/// Break: a journal that is gone is not compared.
#[test]
fn a_journal_that_is_gone_brings_no_zone_back() {
    let (fixture, keys, _) = signed();
    let server = Updated::of(&fixture, &keys);
    assert!(server.send("b", 9).is_ok());
    checkpointed(&server.run.manager);
    server.settle();
    drop(server);
    unnamed(&fixture);
    let server = stopped(&fixture, &keys);
    let journal = fixture.root().join("zones/example-test").join(FILE);
    std::fs::rename(&journal, journal.with_extension("away")).unwrap();
    let_writes(&fixture);
    try_again(&server, 90);
    let says = answers(&server.run.live, APEX);
    assert!(says.contains("not the one that the start read"), "{says}");
    let owes = |locked: crate::command::Locked<'_>| locked.unsettled().owes();
    assert!(!server.run.manager.locked_for_tests(owes));
}

/// The start found no journal of the zone, and one is there when the zone is tried again. The start proved
/// nothing of it, so the zone does not serve.
/// Break: only a journal that the start read is compared.
#[test]
fn a_journal_that_came_later_brings_no_zone_back() {
    let fixture = Fixture::with_no_journal();
    let keys = key_octets(1);
    moved(&Run::of(&fixture, Some(&keys)).renew(T0));
    unnamed(&fixture);
    let server = stopped(&fixture, &keys);
    let header = zone::journal::Header {
        zone: id(),
        id: zone::journal::JournalId::new([5; 16]),
        base: 0,
        base_checksum: [0; 32],
        replacement: None,
    };
    let zones = fixture.root().join(crate::ZONES_DIR);
    zone_store::journal::Journal::write_new(&zones, &header).unwrap();
    zone_store::journal::Journal::place(&zones, &id()).unwrap();
    let_writes(&fixture);
    try_again(&server, 90);
    let says = answers(&server.run.live, APEX);
    assert_ne!(says, "serves");
    assert!(says.contains("not the one that the start read"), "{says}");
}
