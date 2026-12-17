//! The query log in an archive only from the state root, the file of the query log of an older
//! build that no archive carries, and the names of the query log that no archive holds.

use super::tests::{a_server, placed, rewrite_with, with_listed, with_unlisted};
use super::*;
use ::query_log::place_file::{self, Recorded};
use ::query_log::{Place, Root, StoreId};

/// A state root of [`a_server`] beside `telemetry.sqlite` of an older build, with its `-wal`,
/// and the archive asks for the query log.
fn with_an_old_log() -> (tempfile::TempDir, What) {
    let (dir, mut what) = a_server();
    for side in ["", "-wal"] {
        std::fs::write(
            what.state_root.join(format!("{}{side}", ::query_log::FILE)),
            b"rows of an older build",
        )
        .unwrap();
    }
    what.telemetry = true;
    (dir, what)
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

/// Whether the archive of `backed` holds a file of the old query log, at its name or at a name of
/// one of its side files.
fn carries_the_old_log(backed: &Backed) -> bool {
    backed
        .manifest
        .entries
        .iter()
        .any(|entry| entry.path.to_string_lossy().starts_with(::query_log::FILE))
}

/// A backup that asks for the query log never carries `telemetry.sqlite` of an older build, and
/// says so wherever `telemetry.place` puts the log. It carries the tree where the file names the
/// state root or is missing, and leaves the log out with why where it names the runtime root or
/// does not read. A backup that does not ask for the log says nothing of the old file. Break: keep
/// the copy of `telemetry.sqlite` among the databases, and the archive carries it.
#[test]
fn a_backup_leaves_out_the_old_query_log_and_says_so() {
    let (dir, what) = with_an_old_log();
    let archive = dir.path().join("backup.tar.gz");
    let old = what.state_root.join(::query_log::FILE);

    for place in [None, Some(Root::State)] {
        if let Some(root) = place {
            place_naming(&what.state_root, root);
        }
        let backed = write(&what, &archive).unwrap();
        assert!(!carries_the_old_log(&backed), "{place:?}");
        assert_eq!(backed.old_log_left_out.as_ref(), Some(&old), "{place:?}");
        assert_eq!(backed.telemetry_left_out, None, "{place:?}");
        assert!(backed.tree.is_some(), "{place:?}");
    }

    // In memory mode the log stays out with why, and the old file stays out all the same.
    place_naming(&what.state_root, Root::Runtime);
    let backed = write(&what, &archive).unwrap();
    assert!(!carries_the_old_log(&backed));
    assert_eq!(backed.old_log_left_out.as_ref(), Some(&old));
    assert_eq!(
        backed.telemetry_left_out.as_deref(),
        Some("the query log is in memory, and a backup carries only a query log in the state root")
    );
    assert!(backed.tree.is_none());

    std::fs::write(what.state_root.join(place_file::PLACE_FILE), b"damaged\n").unwrap();
    let backed = write(&what, &archive).unwrap();
    assert!(!carries_the_old_log(&backed));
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
    let backed = write(&quiet, &archive).unwrap();
    assert_eq!(backed.telemetry_left_out, None);
    assert_eq!(backed.old_log_left_out, None);
    assert!(!carries_the_old_log(&backed));

    // With no old file, no word of it.
    std::fs::remove_file(&old).unwrap();
    place_naming(&what.state_root, Root::State);
    let backed = write(&what, &archive).unwrap();
    assert_eq!(backed.old_log_left_out, None);
}

/// A record of a store in memory that is not bound to this state root: one written for another
/// state root, as in a copy (version 3), and one of version 2 or 1 that holds no state root, with
/// a runtime root and with none. A backup still reads the query log as in memory, leaves it out
/// with why, and every file of the query log and `telemetry.place` stay byte for byte. Break: read
/// a record that is not bound as the state root, and the backup carries the tree.
#[test]
fn a_backup_leaves_out_the_query_log_under_a_record_in_memory_that_is_not_bound() {
    for (state_root, runtime_root, version) in [
        (Some((1, 1)), Some((1, 3)), 3),
        (None, Some((1, 3)), 2),
        (None, None, 1),
    ] {
        let (dir, what) = with_an_old_log();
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
        assert!(!carries_the_old_log(&backed), "{state_root:?}");
        assert!(backed.tree.is_none(), "{state_root:?}");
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

/// An archive of an older build whose manifest lists `telemetry.sqlite` stages, and the stage holds
/// the file back from the start: no listing names it as replaced, and a restore leaves the file of
/// the node at that name byte for byte. With no tree beside it, the plan finds no query log to
/// carry. Break: no hold of the old file at the stage, and the restore writes it over the one here.
#[test]
fn a_restore_holds_back_the_old_query_log_of_an_archive() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    with_listed(
        &archive,
        &crafted,
        ::query_log::FILE,
        b"rows of the archive",
    );
    let node = what.state_root.join(::query_log::FILE);
    std::fs::write(&node, b"rows of this node").unwrap();

    let mut staged = stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(staged.holds_old_log());
    assert!(!staged.holds_back_query_log());
    assert!(!would_replace(&staged, &what.state_root).contains(&node));
    let runtime = dir.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    assert_eq!(
        plan_query_log(
            &mut staged,
            &PinnedRoot::open(&what.state_root).unwrap(),
            &runtime,
            ::query_log::Storage::Disk,
        )
        .unwrap(),
        QueryLogPlan::NotCarried
    );
    placed(&staged, &what.state_root).unwrap();
    assert_eq!(std::fs::read(&node).unwrap(), b"rows of this node");

    // With no file of the node, none is made.
    std::fs::remove_file(&node).unwrap();
    let staged = stage(&crafted, "0.1.0", what.passphrase.as_ref()).unwrap();
    placed(&staged, &what.state_root).unwrap();
    assert!(!node.exists());

    // An archive as this build writes it holds none.
    let staged = stage(&archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(!staged.holds_old_log());
}

/// An archive that names a file of the old query log other than `telemetry.sqlite`, the copy of a
/// rewrite, a file aside of one or a damaged log set aside, in its manifest or among the entries
/// that it unpacks, in any case, is refused at the stage, and the file of the node at that name
/// keeps its bytes, its mode and its inode. Break: drop the names of the old query log from the
/// reserved names, and the archive stages, so a restore puts the file of the archive in place.
#[test]
fn an_archive_that_names_another_file_of_the_old_query_log_is_refused() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    let found = |path: &Path| {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        (
            std::fs::read(path).unwrap(),
            metadata.mode(),
            metadata.ino(),
        )
    };
    for name in [
        "telemetry.sqlite.rewrite",
        "telemetry.sqlite.rewrite-aside-1-2-3-0000",
        "telemetry.sqlite.damaged-20261124T101530Z",
        "Telemetry.Sqlite.Rewrite",
    ] {
        let node = what.state_root.join(name.to_ascii_lowercase());
        std::fs::write(&node, b"rows of this node").unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = found(&node);

        with_listed(&archive, &crafted, name, b"rows of the archive");
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            error.to_string().contains(OLD_LOG_REFUSAL),
            "{name}: {error}"
        );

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
            error.to_string().contains(OLD_LOG_REFUSAL),
            "{name}, unlisted: {error}"
        );
        assert_eq!(found(&node), before, "{name}");
    }
}

/// Nothing below the name `telemetry.sqlite` stages, in any case: a path that the manifest lists
/// below it is refused by its own path, and an entry that `tar` unpacks below it is refused at the
/// name, which is then no regular file. The file of the node at that name keeps its bytes. Breaks:
/// drop the look below the name in the check of the manifest, and the refusal names the name alone;
/// drop the look at the kind of the unpacked entry, and the refusal is that of an unlisted entry.
#[test]
fn nothing_below_the_name_of_the_old_query_log_stages() {
    let (dir, what) = a_server();
    let archive = dir.path().join("backup.tar.gz");
    write(&what, &archive).unwrap();
    let crafted = dir.path().join("crafted.tar.gz");
    let node = what.state_root.join(::query_log::FILE);
    std::fs::write(&node, b"rows of this node").unwrap();
    for name in [
        "telemetry.sqlite/x",
        "Telemetry.sqlite/x",
        "TELEMETRY.SQLITE/y/z",
    ] {
        with_listed(&archive, &crafted, name, b"rows of the archive");
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(name);
        assert!(
            error
                .to_string()
                .contains(&format!("{name} {OLD_LOG_REFUSAL}")),
            "{name}: {error}"
        );
    }
    for top in ["telemetry.sqlite", "Telemetry.sqlite"] {
        with_unlisted(&archive, &crafted, |writing: &mut tar::Builder<Vec<u8>>| {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o600);
            header.set_cksum();
            writing
                .append_data(&mut header, format!("state/{top}/x"), &b"x"[..])
                .unwrap();
        });
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref()).expect_err(top);
        assert!(
            error
                .to_string()
                .contains(&format!("{top} {OLD_LOG_REFUSAL}")),
            "{top}, unlisted: {error}"
        );
    }
    assert_eq!(std::fs::read(&node).unwrap(), b"rows of this node");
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

        with_listed(&archive, &crafted, &format!("generations/1/{name}"), b"x");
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
