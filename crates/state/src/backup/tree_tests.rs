//! The tree of the query log, `telemetry/`, in an archive: what a backup copies and leaves out,
//! the holds of its copy, the bound of the manifest, the planted entries that a restore refuses,
//! and the hold back of the tree by this build.

use std::path::{Path, PathBuf};
use std::time::Duration;

use ::query_log::backup::{ROLLUPS_LOCK, TREE};

use super::staging_tests::{Heard, folder};
use super::tests::{a_server_with_telemetry, placed, rewrite_with};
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
/// two segments of one day, a job file and the part, with a table of redactions. Also the names
/// that no backup copies: a `.new` file, `set-aside/`, a name of no kind and the make of a part.
pub(super) fn a_tree(state_root: &Path) -> PathBuf {
    let tree = folder(&state_root.join(TREE), 0o700);
    folder(&tree.join("log/2026/12/11"), 0o700);
    folder(&tree.join("rollups"), 0o700);
    ::query_log::backup::make_lock(&tree).unwrap();
    for (n, path) in COPIED.iter().enumerate() {
        std::fs::write(state_root.join(path), format!("file {n}")).unwrap();
    }
    let part = rusqlite::Connection::open(tree.join(sqlite_base::part::FILE)).unwrap();
    part.execute_batch(
        "CREATE TABLE query_log_redactions (id INTEGER PRIMARY KEY, at INTEGER NOT NULL, \
         column_name TEXT NOT NULL, rows INTEGER NOT NULL, who TEXT);
         INSERT INTO query_log_redactions (at, column_name, rows, who) VALUES (1, 'name', 3, 'a');",
    )
    .unwrap();
    drop(part);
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

/// A backup carries the month files, the segments, the job file and the part of the tree, and the
/// manifest says when the copy started and on which node.
#[test]
fn a_backup_carries_the_tree_and_its_part() {
    let (_dir, _what, backed) = an_archive();
    let mut wanted: Vec<String> = COPIED.iter().map(|path| (*path).to_owned()).collect();
    wanted.push(String::from("telemetry/state.sqlite"));
    wanted.sort();
    assert_eq!(under_tree(&backed.manifest), wanted);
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
            || path.ends_with(".make")),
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

/// This build puts no entry of the tree in place: the restore leaves each in the archive, says
/// so, the selection of the run names none, and the state root holds no tree after it.
#[test]
fn this_build_holds_the_tree_back_at_a_restore() {
    let (dir, what, backed) = an_archive();
    let staged = stage(&backed.archive, "0.1.0", what.passphrase.as_ref()).unwrap();
    assert!(staged.holds_back_tree());
    let selection = staged.selection();
    assert!(
        !selection
            .iter()
            .any(|entry| entry.starts_with("telemetry/")),
        "the selection holds an entry of the tree: {selection:?}"
    );
    let target = dir.path().join("target");
    let written = placed(&staged, &target).unwrap();
    assert!(
        !written.iter().any(|path| path.starts_with(TREE)),
        "the restore put the tree in place: {written:?}"
    );
    assert!(!target.join(TREE).exists());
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

/// The hold of `prune.lock` stays from the copy of the tree through the online backup of its part,
/// so no writer of a redaction takes it between the two.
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
