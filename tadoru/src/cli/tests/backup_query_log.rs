//! `tadoru backup --include-telemetry` takes the query log only from the state root, and never the
//! file of the query log of an older build.

use super::*;
use crate::cli::archive::backup_reporting;

/// With `telemetry.place` naming the runtime root, the backup prints why it carries no query log.
/// The control: with the file naming the state root, no such line comes. Each run beside
/// `telemetry.sqlite` of an older build says in one line that the archive leaves it out, and no
/// archive holds it. A run with no such file says nothing of it. Breaks: carry the log whatever the
/// place; drop the line of the old file.
#[test]
fn a_backup_of_a_query_log_in_memory_says_why_it_carries_none() {
    let (dir, roots) = adopted();
    let old = roots.state.path.join(query_log::FILE);
    std::fs::write(&old, b"rows of an older build").unwrap();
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
    let carries_old = |archive: &Path| {
        state::backup::stage(archive, "0.1.0", None)
            .unwrap()
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path.to_string_lossy().starts_with(query_log::FILE))
    };
    let backed = |name: &str| {
        let archive = dir.path().join(name);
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
        (archive, String::from_utf8(report).unwrap())
    };
    let memory = "the query log is in memory, and a backup carries only a query log in the state \
                  root. The archive carries no query log";
    let old_line = format!(
        "the archive carries no copy of {}, the query log of an older build, which this server no \
         longer reads. It stays in the state root as it is",
        old.display()
    );

    place(query_log::Root::Runtime);
    let (archive, said) = backed("memory.tar.gz");
    assert!(said.contains(memory), "{said}");
    assert!(said.contains(&old_line), "{said}");
    assert!(!carries_old(&archive));

    place(query_log::Root::State);
    let (archive, said) = backed("disk.tar.gz");
    assert!(!said.contains("carries no query log"), "{said}");
    assert!(said.contains(&old_line), "{said}");
    assert!(
        said.contains("files of the tree of the query log"),
        "{said}"
    );
    assert!(!carries_old(&archive));
    assert_eq!(std::fs::read(&old).unwrap(), b"rows of an older build");

    std::fs::remove_file(&old).unwrap();
    let (_, said) = backed("none.tar.gz");
    assert!(!said.contains("query log of an older build"), "{said}");
}
