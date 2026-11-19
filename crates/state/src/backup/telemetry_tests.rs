//! The query log in an archive only from the state root (task 18b of
//! `11-console-parity/04-logs-and-stats.md`, decision 720), and the names of the query log that no
//! archive holds (ADR-340 point 8, review LG-A-006).

use super::tests::{a_server, placed, rewrite_with, with_unlisted};
use super::*;
use crate::telemetry::place_file::{self, Recorded};
use crate::telemetry::{Place, Root, StoreId};

/// A state root of [`a_server`] with a query log of one row of the name `name`, and the archive
/// asks for it.
fn with_a_query_log(name: &str) -> (tempfile::TempDir, What) {
    let (dir, mut what) = a_server();
    let telemetry = crate::TelemetryStore::open(&what.state_root, Default::default()).unwrap();
    telemetry.store.reload(Default::default(), true, true);
    telemetry.log.record(crate::QueryRow {
        name: Some(name.to_string()),
        ..crate::QueryRow::new(1, 1, 0, crate::Source::Forwarded)
    });
    let reader = telemetry.store.reader().unwrap();
    let began = std::time::Instant::now();
    while reader.count().unwrap() < 1 && began.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(reader.count().unwrap(), 1);
    drop(reader);
    drop(telemetry);
    what.telemetry = true;
    (dir, what)
}

/// The names of the rows of the query log that `archive` carries, read from its staged copy, or
/// `None` where it carries no query log.
fn archived_names(archive: &Path, what: &What) -> Option<Vec<String>> {
    let staged = stage(archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let file = staged
        .directory
        .path()
        .join("state")
        .join(crate::telemetry::FILE);
    if !file.exists() {
        return None;
    }
    let connection = rusqlite::Connection::open(&file).unwrap();
    let mut statement = connection
        .prepare("SELECT name FROM queries ORDER BY name")
        .unwrap();
    let names = statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    Some(names)
}

/// `telemetry.place` in `state_root`, naming the root `root`.
fn place_naming(state_root: &Path, root: Root) {
    let metadata = std::fs::metadata(state_root).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    place_file::write(
        state_root,
        &Recorded {
            place: Place::new(root, StoreId::from_bytes([0x42; 16])),
            identity: (metadata.dev(), metadata.ino()),
            boot: None,
            runtime_root: None,
            state_root: (root == Root::Runtime).then_some((metadata.dev(), metadata.ino())),
            cleanup: None,
        },
    )
    .unwrap();
}

fn carries_the_log(backed: &Backed) -> bool {
    backed
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path == Path::new(crate::telemetry::FILE))
}

/// A backup that asks for the query log carries it where `telemetry.place` names the state root or
/// is missing, and leaves it out with why where the file names the runtime root, whose files in
/// the state root are then an old copy, or does not read. Break: copy the state root's file
/// whatever the place, as before, and the old copy goes into the archive.
#[test]
fn a_backup_carries_the_query_log_only_from_the_state_root() {
    let (dir, what) = with_a_query_log("zqcarriedvx.example.");
    let archive = dir.path().join("backup.tar.gz");
    let carried = Some(vec![String::from("zqcarriedvx.example.")]);

    let backed = write(&what, &archive).unwrap();
    assert!(carries_the_log(&backed));
    assert_eq!(backed.telemetry_left_out, None);
    assert_eq!(archived_names(&archive, &what), carried);

    place_naming(&what.state_root, Root::State);
    let backed = write(&what, &archive).unwrap();
    assert!(carries_the_log(&backed));
    assert_eq!(archived_names(&archive, &what), carried);

    // In memory mode the store of the state root, with its own row, is an old copy.
    place_naming(&what.state_root, Root::Runtime);
    let backed = write(&what, &archive).unwrap();
    assert!(!carries_the_log(&backed));
    assert_eq!(archived_names(&archive, &what), None);
    assert_eq!(
        backed.telemetry_left_out.as_deref(),
        Some("the query log is in memory, and a backup carries only a query log in the state root")
    );

    std::fs::write(what.state_root.join(place_file::PLACE_FILE), b"damaged\n").unwrap();
    let backed = write(&what, &archive).unwrap();
    assert!(!carries_the_log(&backed));
    assert!(
        backed
            .telemetry_left_out
            .as_deref()
            .is_some_and(|why| why.starts_with("telemetry.place is damaged")),
        "{:?}",
        backed.telemetry_left_out
    );

    // A backup that does not ask for the log says nothing of it.
    let mut quiet = what.clone();
    quiet.telemetry = false;
    assert_eq!(write(&quiet, &archive).unwrap().telemetry_left_out, None);
}

/// A record of a store in memory that is not bound to this state root: one written for another
/// state root, as in a copy (version 3), and one of version 2 or 1 that holds no state root, with
/// a runtime root and with none (review SB-Y-002). A backup still
/// reads the query log as in memory, leaves it out with why, and every file of the query log and
/// `telemetry.place` stay byte for byte (task 19a, review SB-X-103). Break: read a record that is
/// not bound as the state root, and the old copy goes into the archive.
#[test]
fn a_backup_leaves_out_the_query_log_under_a_record_in_memory_that_is_not_bound() {
    for (state_root, runtime_root, version) in [
        (Some((1, 1)), Some((1, 3)), 3),
        (None, Some((1, 3)), 2),
        (None, None, 1),
    ] {
        let (dir, what) = with_a_query_log("zqnotboundvx.example.");
        let archive = dir.path().join("backup.tar.gz");
        let record = Recorded {
            place: Place::new(Root::Runtime, StoreId::from_bytes([0x42; 16])),
            identity: (1, 2),
            boot: None,
            runtime_root,
            state_root,
            cleanup: None,
        };
        assert!(
            record.to_text().contains(&format!("version = {version}\n")),
            "{version}"
        );
        place_file::write(&what.state_root, &record).unwrap();
        let files = |root: &Path| -> Vec<(String, Vec<u8>)> {
            let mut all: Vec<(String, Vec<u8>)> = std::fs::read_dir(root)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("telemetry"))
                .map(|entry| {
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        std::fs::read(entry.path()).unwrap(),
                    )
                })
                .collect();
            all.sort();
            all
        };
        let before = files(&what.state_root);
        let backed = write(&what, &archive).unwrap();
        assert!(!carries_the_log(&backed), "{state_root:?}");
        assert_eq!(archived_names(&archive, &what), None, "{state_root:?}");
        assert_eq!(
            backed.telemetry_left_out.as_deref(),
            Some(
                "the query log is in memory, and a backup carries only a query log in the state root"
            ),
            "{state_root:?}"
        );
        assert_eq!(files(&what.state_root), before, "{state_root:?}");
    }
}

/// An archive that names the place of the query log, its `.new`, a file of `logs/`, the marker of
/// a reset or the directory of a store in memory, in any case, in its manifest or among the
/// entries that it unpacks, is refused. The control: the same names below `generations/`, and a
/// restore of an archive as the backup wrote it, which leaves `telemetry.place` and `logs/` byte
/// for byte. Break: drop the names of the query log from `reserved`, and these stage.
#[test]
fn an_archive_that_names_a_file_of_the_query_log_of_the_node_is_refused() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    let backed = write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    for (name, words) in [
        (
            "telemetry.place",
            "is the record of the place of the query log of the node",
        ),
        (
            "TELEMETRY.PLACE.NEW",
            "is the record of the place of the query log of the node",
        ),
        (
            "logs/tadoru-2026-11-17.log",
            "is the directory of the log files of the node",
        ),
        ("Logs/x", "is the directory of the log files of the node"),
        ("telemetry.reset", "is a file of the query log in memory"),
        (
            "telemetry-00000000000000000000000000000042/telemetry.reset",
            "is a file of the query log in memory",
        ),
    ] {
        let mut manifest = backed.manifest.clone();
        let mut planted = manifest.entries[0].clone();
        planted.path = PathBuf::from(name);
        manifest.entries.push(planted);
        rewrite_with(&archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(error.to_string().contains(words), "{name}: {error}");

        with_unlisted(&archive, &crafted, |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o600);
            header.set_cksum();
            writing
                .append_data(&mut header, format!("state/{name}"), &b"x"[..])
                .unwrap();
        });
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            error.to_string().contains(words),
            "{name}, unlisted: {error}"
        );

        with_unlisted(&archive, &crafted, |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o600);
            header.set_cksum();
            writing
                .append_data(
                    &mut header,
                    format!("state/generations/1/{name}"),
                    &b"x"[..],
                )
                .unwrap();
        });
        stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    }

    // A restore leaves the place and the log files of this node as they are.
    std::fs::create_dir(what.state_root.join("logs")).unwrap();
    std::fs::write(
        what.state_root.join("logs/tadoru-2026-11-17.log"),
        b"a line\n",
    )
    .unwrap();
    place_naming(&what.state_root, Root::State);
    let place = std::fs::read(what.state_root.join(place_file::PLACE_FILE)).unwrap();
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(
        std::fs::read(what.state_root.join(place_file::PLACE_FILE)).unwrap(),
        place
    );
    assert_eq!(
        std::fs::read(what.state_root.join("logs/tadoru-2026-11-17.log")).unwrap(),
        b"a line\n"
    );
}
