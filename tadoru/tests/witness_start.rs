//! The serial witness of the built binary. A first start makes the part `serials` of
//! `state.sqlite`, and the zone serves. A start after the part is dropped stops every zone of the
//! operator: its SOA answers SERVFAIL, and the log says that the witness is lost. A start after the
//! whole file is gone marks the loss in a new file and refuses, because the ledger went with the
//! file. Two tests hold the call of the start itself, and fail where it goes: a command of the
//! witness that a fresh state root refuses until one start, and a restore that moves a zone past
//! the serial that it served after the backup.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

mod common;
mod witness;

use witness::*;

#[cfg(debug_assertions)]
#[test]
fn a_deleted_witness_stops_every_zone_and_a_kept_one_serves() {
    let dir = a_zone_at(7);
    let witness = dir.path().join("state").join("state.sqlite");

    let (server, first) = started(dir.path(), 1);
    assert_eq!(soa(&first), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    assert!(serials_stand(&witness), "the first start made the witness");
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

    // The ledger is a part of the same file, so the test drops the part of the witness alone.
    state::testing::witness_dropped(&dir.path().join("state")).expect("the witness can be dropped");
    let (server, listen) = started(dir.path(), 4);
    assert_eq!(soa(&listen).0, 2, "SERVFAIL: {}", logged(dir.path(), 4));
    stop(server);
    let log = logged(dir.path(), 4);
    assert!(
        log.contains("the serial witness is lost, and every zone with no row stops"),
        "{log}"
    );
    assert!(serials_stand(&witness), "the start made the witness again");
}

/// A start after the whole state file is gone, with its side files, beside the
/// `generations/current` of an earlier start. The ledger went with the file, so the step makes a
/// new file with the marks of a loss, `witness_since` in the ledger and a lost history in the
/// witness, and the start then refuses before it serves: the new ledger holds no record of the
/// running revision to check it against, and its words name a restore as the way back.
/// Break: read a root with no file as a first start, so the new file holds no mark.
#[cfg(debug_assertions)]
#[test]
fn a_start_after_the_state_file_is_gone_marks_the_loss_and_refuses() {
    let dir = a_zone_at(7);
    let state = dir.path().join("state");
    let (server, first) = started(dir.path(), 1);
    assert_eq!(soa(&first), (0, Some(7)), "{}", logged(dir.path(), 1));
    stop(server);
    for side in ["", "-wal", "-shm", "-journal"] {
        let path = state.join(format!("state.sqlite{side}"));
        if path.exists() {
            std::fs::remove_file(&path).expect("the file goes");
        }
    }
    let ended = run_to_its_end(dir.path(), 2);
    let log = logged(dir.path(), 2);
    assert!(!ended.success(), "the start went on: {log}");
    assert!(
        log.contains("there is no record of revision 1 to check it against"),
        "{log}"
    );
    assert!(log.contains("or restore from a backup"), "{log}");
    let file = state.join("state.sqlite");
    let connection =
        rusqlite::Connection::open_with_flags(&file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .expect("the new state file opens");
    let marked: i64 = connection
        .query_row("SELECT count(*) FROM witness_since", [], |row| row.get(0))
        .expect("the mark reads");
    assert_eq!(marked, 1, "the new ledger holds the mark of a loss");
    let lost: i64 = connection
        .query_row(
            "SELECT count(*) FROM store WHERE history_lost IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .expect("the store row reads");
    assert_eq!(lost, 1, "the new witness holds the mark of a lost history");
}

/// Run the binary on the roots of `dir` until it ends by itself, within 30 seconds, with what it
/// logs in `run-<run>.log`.
#[cfg(debug_assertions)]
fn run_to_its_end(dir: &std::path::Path, run: usize) -> std::process::ExitStatus {
    let log = std::fs::File::create(dir.join(format!("run-{run}.log"))).expect("a log file");
    let errors = log.try_clone().expect("the log file again");
    let mut process = std::process::Command::new(BINARY)
        .arg("--data-dir")
        .arg(dir)
        .arg("--runtime-dir")
        .arg(dir.join("run"))
        .env("TADORU_LOG", "info")
        .env_remove("TADORU_LOG_FORMAT")
        .env_remove("RUST_LOG")
        .stdout(log)
        .stderr(errors)
        .spawn()
        .expect("the server starts");
    let began = std::time::Instant::now();
    while began.elapsed() < std::time::Duration::from_secs(30) {
        if let Some(status) = process.try_wait().expect("a status") {
            return status;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = process.kill();
    let _ = process.wait();
    panic!("the start did not end:\n{}", logged(dir, run));
}

/// Whether the state file at `file` holds the part `serials`, read with no write.
#[cfg(debug_assertions)]
fn serials_stand(file: &std::path::Path) -> bool {
    rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("the state file opens")
        .query_row(
            "SELECT count(*) FROM schema_parts WHERE part = 'serials'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .expect("the parts read")
        > 0
}

/// On a fresh state root, `raise` refuses: no start made the witness. One start and stop of the
/// server makes it, and the same `raise` lands. Break: no call of the witness at the start, and the
/// second `raise` still refuses.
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
    assert!(!dir.path().join("state/state.sqlite").exists());

    let (server, _) = started(dir.path(), 1);
    stop(server);

    let landed = command(dir.path(), &raise);
    assert!(landed.status.success(), "{}", said(&landed));
    let rows = listed(dir.path());
    assert!(rows.contains("other.test"), "{rows}");
}

/// A zone backed up at 100 serves 105 after a hand edit that a start adopts. A restore of the
/// archive puts back the records of 100, and the zone then answers a serial past 105. The control:
/// with no change after the backup, the restore moves nothing, and the zone answers 100. Break: no
/// call of the witness at the start, so no witness exists to back up or to merge, and the zone
/// answers 100.
#[cfg(target_os = "linux")]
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
