//! The tree of the query log, `telemetry/`, in an archive: what a backup copies and leaves out,
//! the part of the log beside it in `parts/`, the holds of its copy, the bound of the manifest, the
//! planted entries that a restore refuses, and the restore of the tree in `restore_tree_tests.rs`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ::query_log::backup::{ROLLUPS_LOCK, TREE};

use super::staging_tests::{Heard, folder};
use super::tests::{a_server_with_telemetry, rewrite_with};
use super::*;

/// The month file, the two segments and the job file of [`a_tree`], by their paths from the
/// state root.
pub(super) const COPIED: [&str; 4] = [
    "telemetry/rollups/2026-12.rollup",
    "telemetry/log/2026/12/11/001.seg",
    "telemetry/log/2026/12/11/002.seg",
    "telemetry/redaction.pending",
];

/// A tree of the query log in `state_root`, as a writer leaves it: `rollups.lock`, a month file,
/// two segments of one day and a job file, and the part in the state file where one stands, with a
/// reserved end and a record of a redaction. Also the names that no backup copies: a `.new` file, `set-aside/`, a
/// name of no kind, and the file of the part of an earlier build with its make.
pub(super) fn a_tree(state_root: &Path) -> PathBuf {
    let tree = folder(&state_root.join(TREE), 0o700);
    folder(&tree.join("log/2026/12/11"), 0o700);
    folder(&tree.join("rollups"), 0o700);
    ::query_log::backup::make_lock(&tree).unwrap();
    for (n, path) in COPIED.iter().enumerate() {
        std::fs::write(state_root.join(path), format!("file {n}")).unwrap();
    }
    if state_root.join(sqlite_base::part::FILE).exists() {
        crate::state_file::testing::query_log_logged(state_root, 1 << 20, &[(7, 0, "a")]).unwrap();
    }
    let older = rusqlite::Connection::open(tree.join(sqlite_base::part::FILE)).unwrap();
    older
        .execute_batch("CREATE TABLE query_log_ids (id INTEGER PRIMARY KEY, reserved INTEGER);")
        .unwrap();
    drop(older);
    std::fs::write(tree.join("log/2026/12/11/003.seg.new"), b"new").unwrap();
    folder(&tree.join("set-aside"), 0o700);
    std::fs::write(tree.join("set-aside/old.seg"), b"set aside").unwrap();
    std::fs::write(tree.join("notes.txt"), b"no kind").unwrap();
    std::fs::write(tree.join("state.sqlite.make"), b"a make").unwrap();
    tree
}

/// A server with the query log and a tree, and an archive of it.
fn an_archive() -> (tempfile::TempDir, What, Backed) {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    (dir, what, backed)
}

/// The paths of `manifest` under the tree, as text.
fn under_tree(manifest: &Manifest) -> Vec<String> {
    let mut found: Vec<String> = tree::entries(manifest)
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    found.sort();
    found
}

/// A backup carries the month files, the segments and the job file of the tree, and the part of the
/// log under `parts/`, and the manifest says when the copy started and on which node.
#[test]
fn a_backup_carries_the_tree_and_its_part() {
    let (_dir, _what, backed) = an_archive();
    let mut wanted: Vec<String> = COPIED.iter().map(|path| (*path).to_owned()).collect();
    wanted.sort();
    assert_eq!(under_tree(&backed.manifest), wanted);
    assert!(
        backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == query_log_entry())
    );
    assert_eq!(backed.query_log_left_out, None);
    assert!(backed.manifest.telemetry_copied_at.is_some());
    assert_eq!(backed.manifest.node, Some(staging::host_name()));
    assert!(backed.tree.is_some_and(|tree| tree.damaged.is_none()));
}

/// A backup leaves out what it must, and says each name with its reason: a `.new` file,
/// `set-aside/`, a name of no kind, the make of a part, a link at the name of a segment, and a
/// link at a day folder. No file from outside the tree comes in through a link.
#[test]
fn a_backup_leaves_out_what_no_restore_puts_in_place() {
    let (dir, what) = a_server_with_telemetry();
    let tree = a_tree(&what.state_root);
    let outside = folder(&dir.path().join("outside"), 0o700);
    std::fs::write(outside.join("004.seg"), b"from outside").unwrap();
    std::os::unix::fs::symlink(outside.join("004.seg"), tree.join("log/2026/12/11/004.seg"))
        .unwrap();
    folder(&tree.join("log/2026/12"), 0o700);
    std::os::unix::fs::symlink(&outside, tree.join("log/2026/12/12")).unwrap();
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();

    let left_out: Vec<String> = backed
        .tree
        .unwrap()
        .left_out
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    for name in [
        "telemetry/log/2026/12/11/003.seg.new",
        "telemetry/set-aside",
        "telemetry/notes.txt",
        "telemetry/state.sqlite",
        "telemetry/state.sqlite.make",
        "telemetry/log/2026/12/11/004.seg",
        "telemetry/log/2026/12/12",
    ] {
        assert!(
            left_out.iter().any(|out| out == name),
            "{name} is not left out: {left_out:?}"
        );
    }
    let carried = under_tree(&backed.manifest);
    assert!(
        !carried.iter().any(|path| path.contains("004")
            || path.contains("/12/12")
            || path.contains("set-aside")
            || path.contains(".new")
            || path.contains("notes")
            || path.ends_with(".make")
            || path.ends_with(".sqlite")),
        "{carried:?}"
    );
}

/// An archive that names an entry under the tree of no kind that a backup writes there, or a name
/// of a run of the node, is refused before anything is staged.
#[test]
fn an_archive_with_a_planted_entry_is_refused() {
    let (dir, what, backed) = an_archive();
    let template = backed
        .manifest
        .entries
        .iter()
        .find(|entry| entry.path == Path::new(COPIED[0]))
        .unwrap()
        .clone();
    for (planted, why) in [
        ("telemetry/rollups.lock", tree::NO_KIND),
        ("telemetry/set-aside/x", tree::NO_KIND),
        ("telemetry/log/2026/12/11/003.seg.new", tree::NO_KIND),
        ("telemetry/x", tree::NO_KIND),
        ("telemetry/rollups/2026-13.rollup", tree::NO_KIND),
        ("telemetry/state.sqlite-wal", ""),
        (
            "telemetry/state.sqlite",
            "the part of the query log of an older build",
        ),
        ("Telemetry/rollups/2026-12.rollup", "in another case"),
        (".restore-stage-x/y", "a name of a restore or a backup"),
        (".tadoru-backup-x/y", "a name of a restore or a backup"),
        (".tadoru-archive-x", "a name of a restore or a backup"),
        (
            "restore-unfinished.redactions",
            "a name of a restore or a backup",
        ),
        ("restore-unfinished", ""),
    ] {
        let mut manifest = backed.manifest.clone();
        let mut entry = template.clone();
        entry.path = PathBuf::from(planted);
        manifest.entries.push(entry);
        let crafted = dir.path().join("crafted.tar.gz");
        rewrite_with(&backed.archive, &crafted, &manifest);
        let error = stage(&crafted, "0.1.0", what.passphrase.as_ref())
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(error.contains(why), "{planted}: {error}");
    }
}

/// The bound of the manifest: a backup whose manifest would pass what a restore reads refuses
/// before the tar, and leaves no archive and no staging folder.
#[test]
fn a_manifest_past_its_bound_refuses_before_the_tar() {
    let (dir, what) = super::tests::a_server();
    // Paths near the longest that a file system takes, so the manifest passes its bound with few
    // files.
    let long = |c: char| c.to_string().repeat(250);
    let deep = what
        .state_root
        .join("secrets")
        .join(long('a'))
        .join(long('b'))
        .join(long('c'));
    folder(&deep, 0o700);
    for n in 0..8_200 {
        std::fs::write(
            deep.join(format!("{n:05}{}", long('k').get(..200).unwrap())),
            b"",
        )
        .unwrap();
    }
    let archive = dir.path().join("backup.tar.gz");
    let error = write(&what, &archive).unwrap_err().to_string();
    assert!(error.contains("that a restore reads"), "{error}");
    assert_eq!(super::staging_tests::names(dir.path()), ["state"]);
}

/// The manifest of an archive with no tree, or of an older build, holds neither new key, so the
/// fingerprint of the mark of a restore of such an archive stays as the older build made it.
#[test]
fn a_manifest_with_no_tree_keeps_the_fingerprint_of_an_older_build() {
    #[derive(serde::Serialize)]
    struct Older<'a> {
        version: &'a str,
        revision: Revision,
        created: UnixSeconds,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption: Option<&'a Encryption>,
        entries: &'a [Entry],
    }
    let (dir, what) = super::tests::a_server();
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    let manifest = backed.manifest;
    assert!(manifest.telemetry_copied_at.is_none() && manifest.node.is_none());
    let older = serde_json::to_vec(&Older {
        version: &manifest.version,
        revision: manifest.revision,
        created: manifest.created,
        encryption: manifest.encryption.as_ref(),
        entries: &manifest.entries,
    })
    .unwrap();
    let read: Manifest = serde_json::from_slice(&older).unwrap();
    assert_eq!(
        fingerprint(&read),
        blake3::hash(&older).to_hex().to_string()
    );
    let text = String::from_utf8(serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(
        !text.contains("telemetry_copied_at") && !text.contains("\"node\""),
        "{text}"
    );
}

/// The hold of `prune.lock` stays from the copy of the tree through the snapshot of its part, so no
/// writer of a redaction takes it between the two.
#[test]
fn the_hold_of_the_prune_spans_the_tree_and_its_part() {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let root = what.state_root.clone();
    let took = std::rc::Rc::new(std::cell::Cell::new(None));
    let seen = std::rc::Rc::clone(&took);
    tree::AFTER_TREE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let held = crate::prune_lock::PruneLock::try_take(&root).unwrap();
            seen.set(Some(held.is_some()));
        }))
    });
    write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    assert_eq!(
        took.get(),
        Some(false),
        "a writer of a redaction took prune.lock between the tree and its part"
    );
}

/// With no writer that holds `rollups.lock`, the backup takes the cut at once, says no wait, and
/// ends well within its deadline: the try of the lock closes before the hold of the cut.
#[test]
fn a_backup_with_no_writer_of_the_months_takes_the_cut_at_once() {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let archive = dir.path().join("backup.tar.gz");
    let (sent, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut heard = Heard::default();
        let written = write_with(&what, &archive, &mut heard).map(|_| ());
        let _ = sent.send((written.map_err(|error| error.to_string()), heard.months));
    });
    let (written, months) = got
        .recv_timeout(Duration::from_secs(30))
        .expect("the backup missed its deadline with no writer of the months");
    written.unwrap();
    assert!(
        months.is_empty(),
        "a wait was said with no writer: {months:?}"
    );
    drop(dir);
}

/// Beside a running server, a tree with no `rollups.lock` refuses: the writer makes it at its
/// start, so a backup that comes later finds it.
#[test]
fn a_running_server_whose_tree_has_no_lock_refuses() {
    let (dir, mut what) = a_server_with_telemetry();
    let tree = a_tree(&what.state_root);
    std::fs::remove_file(tree.join(ROLLUPS_LOCK)).unwrap();
    what.carry = Carry::These(vec![Wanted {
        revision: Revision::new(1),
        files: vec![PathBuf::from("server.toml")],
    }]);
    let error = write(&what, &dir.path().join("backup.tar.gz"))
        .unwrap_err()
        .to_string();
    assert!(error.contains(ROLLUPS_LOCK), "{error}");
}

/// The parts and the tables of the database at `file`, each sorted.
fn parts_and_tables(file: &Path) -> (Vec<String>, Vec<String>) {
    let connection = rusqlite::Connection::open(file).unwrap();
    let read = |sql: &str| -> Vec<String> {
        let mut found: Vec<String> = connection
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        found.sort();
        found
    };
    (
        read("SELECT part FROM schema_parts"),
        read("SELECT name FROM sqlite_master WHERE type = 'table' AND name != 'schema_parts'"),
    )
}

/// The staged part of the query log of `backed`, by a stage of its archive, with the stage that
/// holds it.
fn staged_part(what: &What, backed: &Backed) -> (Staged, Option<PathBuf>) {
    let staged = stage(&backed.archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    let part = staged.query_log_part();
    (staged, part)
}

/// 19: a backup with the query log carries the part as `parts/query_log.sqlite`, a database of the
/// part alone, and no file of the part under the tree. A record that a redaction writes after the
/// copy of the tree is in it, since the snapshot comes after the tree. Break: take the snapshot
/// before the tree.
#[test]
fn a_backup_with_the_query_log_carries_its_part_in_parts() {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    let root = what.state_root.clone();
    tree::AFTER_TREE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            crate::state_file::testing::query_log_logged(&root, 1 << 21, &[(9, 0, "after")])
                .unwrap();
        }))
    });
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    assert!(
        !under_tree(&backed.manifest)
            .iter()
            .any(|path| path.contains("state.sqlite"))
    );
    let (_staged, part) = staged_part(&what, &backed);
    let part = part.expect("the archive carries the part");
    assert_eq!(
        parts_and_tables(&part),
        (
            vec![String::from("query_log")],
            ["query_log_ids", "query_log_redactions", "query_log_store"]
                .map(String::from)
                .to_vec()
        )
    );
    let (reserved, records) = crate::state_file::testing::query_log_read(&part)
        .unwrap()
        .unwrap();
    assert_eq!(reserved, Some(1 << 21));
    assert_eq!(
        records,
        [(7, 0, String::from("a")), (9, 0, String::from("after"))]
    );
}

/// 20: a backup without the query log carries no part of it. Break: always take the snapshot.
#[test]
fn a_backup_without_the_query_log_carries_no_part_of_it() {
    let (dir, what) = super::tests::a_server();
    crate::state_file::testing::query_log_logged(&what.state_root, 1 << 20, &[(7, 0, "a")])
        .unwrap();
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    assert!(
        !backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == query_log_entry())
    );
    assert_eq!(backed.query_log_left_out, None);
}

/// A backup of the server of `what`, whose part of the query log `spoiled` changes first, carries
/// the tree, no part, and says why with words that hold `why`.
fn the_part_stays_out(spoiled: impl FnOnce(&Path), why: &str) {
    let (dir, what) = a_server_with_telemetry();
    a_tree(&what.state_root);
    spoiled(&what.state_root);
    let backed = write(&what, &dir.path().join("backup.tar.gz")).unwrap();
    let mut wanted: Vec<String> = COPIED.iter().map(|path| (*path).to_owned()).collect();
    wanted.sort();
    assert_eq!(under_tree(&backed.manifest), wanted);
    assert!(
        !backed
            .manifest
            .entries
            .iter()
            .any(|entry| entry.path == query_log_entry())
    );
    let said = backed.query_log_left_out.expect("why the part stays out");
    assert!(said.contains(why), "{said}");
    let staging = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(staging::BACKUP_PREFIX))
        .count();
    assert_eq!(staging, 0);
}

/// 20b: a damaged page of the records of the part leaves the part out with why, and the archive
/// still carries the tree. Break: fail the backup on `CopyError::Unread`.
#[test]
fn a_backup_with_a_damaged_part_of_the_query_log_carries_the_tree_and_says_why() {
    the_part_stays_out(
        |root| crate::state_file::testing::query_log_page_damaged(root).unwrap(),
        "does not read",
    );
}

/// 20c: a part past the build leaves the part out with why, and the archive still carries the
/// tree. Break: fail the backup on `FromTheFuture`, as the witness does.
#[test]
fn a_backup_with_a_part_of_the_query_log_past_the_build_carries_the_tree_and_says_why() {
    the_part_stays_out(
        |root| {
            rusqlite::Connection::open(root.join(sqlite_base::part::FILE))
                .unwrap()
                .execute(
                    "UPDATE schema_parts SET version = 99 WHERE part = 'query_log'",
                    [],
                )
                .unwrap();
        },
        "schema version 99",
    );
}

/// 20d: a state file of four parts, of a server stopped before its first start of this build,
/// leaves the part out with the words to start the server once, and the archive still carries the
/// tree. Break: a check of the rows with no gate on the version, which fails the backup.
#[test]
fn a_backup_of_a_state_file_of_four_parts_carries_the_tree_and_says_why() {
    the_part_stays_out(
        |root| crate::state_file::testing::query_log_dropped(root).unwrap(),
        "Start the server once",
    );
}

/// 26c: a scratch of the redaction report with room for each of the copy of the part of the
/// archive and the copy of the node file, and not for both, refuses before it copies, with the
/// words of the room, and leaves no folder in the staging. Then, with the room, it makes both.
/// Breaks: no check of the room; a check of each copy alone.
#[test]
fn a_scratch_with_room_for_each_copy_and_not_for_both_refuses_before_it_copies() {
    let node = tempfile::tempdir().unwrap();
    crate::state_file::testing::state_file(node.path()).unwrap();
    crate::state_file::testing::query_log_logged(node.path(), 1 << 20, &[(1, 0, "a")]).unwrap();
    let part = tempfile::tempdir().unwrap();
    let archive = match crate::state_file::query_log_snapshot(node.path(), part.path()).unwrap() {
        crate::state_file::QueryLogSnapshot::Copied(copy) => copy,
        crate::state_file::QueryLogSnapshot::LeftOut(why) => panic!("{why}"),
    };
    let staging = tempfile::tempdir().unwrap();
    let place = staging.path().to_path_buf();
    let archive_bytes = std::fs::metadata(&archive).unwrap().len();
    let node_bytes: u64 = ["", "-wal"]
        .iter()
        .map(|side| {
            std::fs::metadata(
                node.path()
                    .join(format!("{}{side}", sqlite_base::part::FILE)),
            )
            .map_or(0, |found| found.len())
        })
        .sum();
    assert!(node_bytes > archive_bytes, "{node_bytes} {archive_bytes}");
    // Room for each copy alone with the slack, and not for both.
    super::staging::hooks::FREE.with(|free| {
        *free.borrow_mut() = vec![(place.clone(), node_bytes + staging::SLACK)];
    });
    let refused =
        crate::state_file::query_log_scratch(&place, node.path(), Some(&archive)).unwrap_err();
    super::staging::hooks::FREE.with(|free| free.borrow_mut().clear());
    let said = refused.to_string();
    assert!(
        said.contains(
            "the scratch of the list of the redactions, which copies the part query_log of the \
             archive and the state file of the node, needs"
        ) && said.contains("bytes free"),
        "{said}"
    );
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 0);
    let scratch =
        crate::state_file::query_log_scratch(&place, node.path(), Some(&archive)).unwrap();
    assert!(scratch.node_root().join(sqlite_base::part::FILE).exists());
    assert!(matches!(scratch.archive_root(), Some(Ok(_))));
    drop(scratch);
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 0);
}

/// A [`Report`] that says on a channel each time that the backup waits for the month files.
struct WaitTold(std::sync::mpsc::Sender<()>);

impl Report for WaitTold {
    fn months_wait(&mut self, _lock: &Path) {
        let _ = self.0.send(());
    }
}

/// The one caller of the copy of the tree takes the cut of the month files: a backup waits while a
/// writer holds `rollups.lock` shared, past the probe that says the wait, and ends once the writer
/// lets it go. A backup of this root takes well under a second, so two seconds of no end is a
/// backup that waits. Breaks: the `months` of `tree::copy` with the probe and with no
/// `hold_cut`, and `|_| Ok(None)`: the backup ends while the hold lives, or says no wait.
#[test]
fn a_backup_waits_at_its_cut_for_a_writer_of_the_months() {
    let (dir, what) = a_server_with_telemetry();
    let tree = a_tree(&what.state_root);
    let ::query_log::backup::Took::Held(hold) = ::query_log::backup::MonthsHold::take(&tree) else {
        panic!("the shared hold of a writer on rollups.lock");
    };
    let archive = dir.path().join("backup.tar.gz");
    let (waits, waited) = std::sync::mpsc::channel();
    let (ends, ended) = std::sync::mpsc::channel();
    let backing = std::thread::spawn(move || {
        let mut told = WaitTold(waits);
        let written = write_with(&what, &archive, &mut told).map(|_| ());
        let _ = ends.send(written.map_err(|error| error.to_string()));
    });
    waited
        .recv_timeout(Duration::from_secs(30))
        .expect("the backup says that it waits for the month files");
    assert!(
        ended.recv_timeout(Duration::from_secs(2)).is_err(),
        "the backup ended while a writer held the month files"
    );
    drop(hold);
    ended
        .recv_timeout(Duration::from_secs(30))
        .expect("the backup ended once the writer let the month files go")
        .unwrap();
    backing.join().unwrap();
}

/// The room of a backup beside a running server counts each revision by the path that its copy uses,
/// also where `generations` is a link to an intact tree, which such a backup carries. The bytes and
/// the count are those of the same tree with no link. A revision that is gone counts nothing, and
/// one that is itself a link or does not open is an error, not zero. Breaks: a measure of
/// `generations` itself, and an error of the first open as nothing.
#[cfg(unix)]
#[test]
fn the_room_counts_the_generations_by_the_paths_of_their_copy() {
    let (dir, mut what) = super::tests::a_server();
    let generations = what.state_root.join("generations");
    std::fs::write(generations.join("1/server.toml"), vec![b'#'; 70_000]).unwrap();
    let sizes = |carry: &Carry| tree::sizes(&what.state_root, carry, 0, true, false);
    let running = super::tests::the_running_revision();
    let without = sizes(&Carry::These(Vec::new())).unwrap();
    let gone = Wanted {
        revision: Revision::new(7),
        files: Vec::new(),
    };
    assert_eq!(sizes(&Carry::These(vec![gone])).unwrap(), without);

    let elsewhere = dir.path().join("elsewhere");
    std::fs::rename(&generations, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &generations).unwrap();
    let linked = sizes(&running).unwrap();
    assert_eq!(linked.files, without.files + 70_000);
    assert_eq!(linked.count, without.count + 1);
    let refused = sizes(&Carry::Everything).unwrap_err().to_string();
    assert!(refused.contains("is a link"), "{refused}");

    std::fs::rename(elsewhere.join("1"), elsewhere.join("2")).unwrap();
    std::os::unix::fs::symlink("2", elsewhere.join("1")).unwrap();
    let refused = sizes(&running).unwrap_err().to_string();
    assert!(refused.contains("generations/1 is a link"), "{refused}");
    std::fs::remove_file(elsewhere.join("1")).unwrap();
    std::fs::rename(elsewhere.join("2"), elsewhere.join("1")).unwrap();

    what.carry = running;
    let backed = write(&what, &dir.path().join("linked.tar.gz")).unwrap();
    let carried = backed.manifest.entries.iter();
    assert!(
        carried
            .filter(|entry| entry.bytes == 70_000)
            .any(|entry| entry.path == Path::new("generations/1/server.toml"))
    );
}
