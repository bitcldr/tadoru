//! The serial witness of the built binary (`12-zone-replication/01-serial-witness.md`, task 7,
//! decision 91 BP-001). A first start makes `serials.sqlite`, and the zone serves. A start after
//! the file is deleted stops every zone of the operator: its SOA answers SERVFAIL, and the log says
//! that the witness is lost. Two tests hold the call of the start itself, and fail where it goes:
//! a command of the witness that a fresh state root refuses until one start, and a restore that
//! moves a zone past the serial that it served after the backup.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use witness::*;

#[test]
fn a_deleted_witness_stops_every_zone_and_a_kept_one_serves() {
    let dir = a_zone_at(7);
    let witness = dir.path().join("state").join("serials.sqlite");

    let (server, first) = started(dir.path(), 1);
    assert_eq!(soa(&first), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    assert!(witness.exists(), "the first start made the witness");
    assert!(
        logged(dir.path(), 1)
            .contains("made the serial witness, and the zones start their history"),
        "{}",
        logged(dir.path(), 1)
    );

    // The control: two restarts with nothing changed keep the serial, the rows and the revision.
    let (rows, pointer) = (listed(dir.path()), revision(dir.path()));
    assert!(rows.contains("lab.test"), "{rows}");
    for run in [2, 3] {
        let (server, listen) = started_on(dir.path(), run, Some(&first));
        assert_eq!(soa(&listen), (0, Some(7)), "{}", logged(dir.path(), run));
        stop(server);
        assert!(!logged(dir.path(), run).contains("the serial witness is lost"));
        assert_eq!(listed(dir.path()), rows, "the rows after run {run}");
        assert_eq!(
            revision(dir.path()),
            pointer,
            "the revision after run {run}"
        );
    }

    std::fs::remove_file(&witness).expect("the witness can be deleted");
    let (server, listen) = started(dir.path(), 4);
    assert_eq!(soa(&listen).0, 2, "SERVFAIL: {}", logged(dir.path(), 4));
    stop(server);
    let log = logged(dir.path(), 4);
    assert!(
        log.contains("the serial witness is lost, and every zone with no row stops"),
        "{log}"
    );
    assert!(witness.exists(), "the start made the witness again");
}

/// BP-001, test 1. On a fresh state root, `raise` refuses: no start made the witness. One start
/// and stop of the server makes it, and the same `raise` lands. Break: no call of the witness at
/// the start, and the second `raise` still refuses.
#[test]
fn a_fresh_state_root_takes_a_raise_after_one_start() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir_all(dir.path().join("config")).expect("the config root can be made");
    std::fs::create_dir_all(dir.path().join("run")).expect("the runtime root can be made");
    let raise = [
        "zone",
        "witness",
        "raise",
        "other.test",
        "40",
        "--max-expire",
        "3600",
    ];

    let refused = command(dir.path(), &raise);
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).contains("the serial witness does not exist yet: no start of the server"),
        "{}",
        said(&refused)
    );
    assert!(!dir.path().join("state/serials.sqlite").exists());

    let (server, _) = started(dir.path(), 1);
    stop(server);

    let landed = command(dir.path(), &raise);
    assert!(landed.status.success(), "{}", said(&landed));
    let rows = listed(dir.path());
    assert!(rows.contains("other.test"), "{rows}");
}

/// BP-001, test 2, and the first test of task 17f. A zone backed up at 100 serves 105 after a hand
/// edit that a start adopts. A restore of the archive puts back the records of 100, and the zone
/// then answers a serial past 105. The control: with no change after the backup, the restore
/// moves nothing, and the zone answers 100. Break: no call of the witness at the start, so no
/// witness exists to back up or to merge, and the zone answers 100.
#[test]
fn a_restore_answers_past_the_serial_that_the_zone_served_after_the_backup() {
    for changed in [true, false] {
        let dir = a_zone_at(100);
        let archive = dir.path().join("backup.tar.gz");
        let (server, listen) = started(dir.path(), 1);
        assert_eq!(soa(&listen), (0, Some(100)), "{}", logged(dir.path(), 1));
        stop(server);
        let backed = command(
            dir.path(),
            &["backup", "--output", archive.to_str().expect("a path")],
        );
        assert!(backed.status.success(), "{}", said(&backed));

        if changed {
            records_at(dir.path(), 105);
            let (server, listen) = started(dir.path(), 2);
            assert_eq!(soa(&listen), (0, Some(105)), "{}", logged(dir.path(), 2));
            stop(server);
        }

        let restored = command(
            dir.path(),
            &["restore", archive.to_str().expect("a path"), "--yes"],
        );
        assert!(restored.status.success(), "{}", said(&restored));
        let (server, listen) = started(dir.path(), 3);
        let (code, serial) = soa(&listen);
        stop(server);
        let serial = serial.expect("a serial");
        assert_eq!(code, 0, "{}", logged(dir.path(), 3));
        match changed {
            // Ahead of 105 in serial arithmetic, so a secondary that holds 105 takes it.
            true => assert!(
                serial.wrapping_sub(105) > 0 && serial.wrapping_sub(105) < 1 << 31,
                "serial {serial}: {}",
                said(&restored)
            ),
            false => assert_eq!(serial, 100, "{}", said(&restored)),
        }
    }
}
