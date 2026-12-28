//! The work of another zone while a zone comes back whose proof waited for the disk.

use zone_store::signed_zones::NEXT;

use super::*;
use crate::command::signing::start::STOP_FILES;
use crate::command::signing::start::tests::{ALPHA, let_writes, stop_writes, with_alpha};

/// The octets of each file of the zone, by its name.
fn octets(fixture: &Fixture) -> Vec<(String, Vec<u8>)> {
    let directory = fixture.root().join("zones/example-test");
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let octets = std::fs::read(entry.path()).unwrap();
            (entry.file_name().into_string().unwrap(), octets)
        })
        .collect();
    files.sort();
    files
}

/// `alpha.test` waits for the disk, and `example.test` has a write with no known end: an update whose row
/// the store refused, one whose append failed, or a freeze. `alpha.test` comes back, and the other zone,
/// its files, its row and its command stay as they are. The settlement of that write then ends it, and the
/// zone takes the next update. A file that a running transfer of a third zone writes stays too, and only a
/// restart takes it.
/// Break: the try reads and serves each zone again, as a start does.
#[test]
fn open_work_of_another_zone_stays_as_it_is() {
    for open in ["row", "append", "freeze"] {
        let (fixture, ..) = with_alpha(0);
        let keys = key_octets(1);
        let serial = moved(&Run::of(&fixture, Some(&keys)).renew(T0));
        let alpha = fixture.root().join("zones/alpha-test");
        std::fs::rename(alpha.join("signed.zone"), alpha.join(NEXT)).unwrap();
        stop_writes(&fixture, "WHEN OLD.name LIKE 'alpha.test%'");

        let server = Updated::of(&fixture, &keys);
        assert_eq!(word(&answers(&server.run.live, ALPHA)), STOP_FILES);
        assert_eq!(server.run.serves(), Ok(serial), "{open}");
        let transfer = fixture.root().join("zones/third-test");
        std::fs::create_dir(&transfer).unwrap();
        let transfer = transfer.join(".secondary.zone.1.1.tmp");
        std::fs::write(&transfer, "a part of a copy").unwrap();
        match open {
            "row" => {
                let done = send_with_no_row(&server, &fixture);
                assert!(is_not_known(&done), "{done:?}");
                let own = NO_ROW.replace(
                    "ON witness",
                    "ON witness WHEN OLD.name LIKE 'example.test%'",
                );
                state(&fixture, &format!("DROP TRIGGER no_row; {own}"));
            }
            "append" => {
                FAIL_NEXT_SYNC.set(true);
                RETRACT_FAILS_AT.set(Some(0));
                let done = server.send("b", 9);
                assert!(is_not_known(&done), "{done:?}");
            }
            _ => server.freeze_with_no_end("b"),
        }
        let zone = || {
            let zones = server.run.live.snapshot().zones.clone();
            Arc::clone(
                zones
                    .at_apex(&dns_proto::Name::from_text(APEX).unwrap())
                    .unwrap(),
            )
        };
        let (before, files, row) = (zone(), octets(&fixture), fixture.serial());
        let is_as_before = |says: &str| {
            assert!(Arc::ptr_eq(&before, &zone()), "{open}, {says}");
            assert!(octets(&fixture) == files, "{open}, {says}");
            assert_eq!(fixture.serial(), row, "{open}, {says}");
            assert_eq!(server.state("b"), CommandState::Received, "{open}, {says}");
            assert!(server.is_unsettled().is_some(), "{open}, {says}");
        };
        let_writes(&fixture);
        let at = |offset| UnixSeconds::new(NOW + offset);
        let manager = &server.run.manager;
        manager.locked_for_tests(|locked| locked.retry_unproven(at(80)));
        assert_eq!(answers(&server.run.live, ALPHA), "serves", "{open}");
        is_as_before("the try");
        assert!(transfer.exists(), "{open}");

        if open == "row" {
            state(&fixture, "DROP TRIGGER no_row");
        }
        manager.zones().signing().settle_open(at(90));
        let ends = match open {
            "row" => CommandState::Activated,
            _ => CommandState::Failed,
        };
        assert_eq!(server.state("b"), ends, "{open}");
        assert_eq!(server.is_unsettled(), None, "{open}");
        assert_eq!(server.has("b"), open == "row", "{open}");
        let done = server.send("e", 9);
        assert!(matches!(done, Ok(UpdateDone::Applied)), "{open}: {done:?}");
        let last = server.run.serves();
        drop(server);

        let server = Updated::of(&fixture, &keys);
        assert_eq!(server.run.serves(), last, "{open}");
        assert_eq!(answers(&server.run.live, ALPHA), "serves", "{open}");
        assert!(server.has("e") && !transfer.exists(), "{open}");
    }
}
