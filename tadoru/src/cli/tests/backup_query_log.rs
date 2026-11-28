//! `tadoru backup --include-telemetry` takes the query log only from the state root.

use super::*;
use crate::cli::archive::backup_reporting;

/// With `telemetry.place` naming the runtime root, the backup prints why it carries no query log,
/// and the archive holds no `telemetry.sqlite`. The control: with the file naming the state root,
/// the archive carries it, and no such line comes. Break: carry the log whatever the place.
#[test]
fn a_backup_of_a_query_log_in_memory_says_why_it_carries_none() {
    let (dir, roots) = adopted();
    drop(
        query_log::TelemetryStore::open(&roots.state.path, query_log::Retention::default())
            .unwrap(),
    );
    let place = |root: query_log::Root| {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(&roots.state.path).unwrap();
        query_log::place_file::write(
            &roots.state.path,
            &query_log::place_file::Recorded {
                place: query_log::Place::new(root, query_log::StoreId::from_bytes([0x42; 16])),
                identity: (metadata.dev(), metadata.ino()),
                boot: None,
                runtime_root: None,
                state_root: (root == query_log::Root::Runtime)
                    .then_some((metadata.dev(), metadata.ino())),
                cleanup: None,
            },
        )
        .unwrap();
    };
    let carries = |archive: &Path| {
        state::backup::stage(archive, "0.1.0", None)
            .unwrap()
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == Path::new(query_log::FILE))
    };
    let line = "the query log is in memory, and a backup carries only a query log in the state \
                root. The archive carries no query log";

    place(query_log::Root::Runtime);
    let archive = dir.path().join("memory.tar.gz");
    let mut report = Vec::new();
    backup_reporting(
        &roots,
        Some(archive.clone()),
        true,
        None,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(said.contains(line), "{said}");
    assert!(!carries(&archive));

    place(query_log::Root::State);
    let archive = dir.path().join("disk.tar.gz");
    let mut report = Vec::new();
    backup_reporting(
        &roots,
        Some(archive.clone()),
        true,
        None,
        "0.1.0",
        &mut report,
    )
    .unwrap();
    let said = String::from_utf8(report).unwrap();
    assert!(!said.contains("carries no query log"), "{said}");
    assert!(carries(&archive));
}
