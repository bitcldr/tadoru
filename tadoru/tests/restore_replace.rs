//! `tadoru restore --replace-unfinished` through the built binary: the command line reaches the
//! run that replaces the unfinished restore of another archive, both early refusals with `--yes`
//! change no name, byte or mode of either root and make no lock, and a run without the flag under
//! the mark of another archive names the flag.

// A restore runs on Linux alone today: elsewhere its setup check refuses every root.
#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]

mod common;
mod witness;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use witness::*;

/// A data directory with `lab.test` that served, an archive `a` of it at serial 7, and an archive
/// `b` at serial 8.
fn two_archives() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = a_zone_at(7);
    let (server, _) = started(dir.path(), 1);
    stop(server);
    let a = dir.path().join("a.tar.gz");
    let backed = command(
        dir.path(),
        &["backup", "--output", a.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    records_at(dir.path(), 8);
    let (server, _) = started(dir.path(), 2);
    stop(server);
    let b = dir.path().join("b.tar.gz");
    let backed = command(
        dir.path(),
        &["backup", "--output", b.to_str().expect("a path")],
    );
    assert!(backed.status.success(), "{}", said(&backed));
    (dir, a, b)
}

/// The mark of a restore of `archive` in the state root of `dir`, in the form of an older build,
/// as a restore that stopped after its files leaves it.
fn marked_with(dir: &Path, archive: &Path) {
    let manifest = state::backup::manifest_of(archive).expect("a manifest");
    std::fs::write(
        dir.join("state/restore-unfinished"),
        format!(
            "{}\nsealed: []\nnode witness: unknown\nA restore of {} started and did not \
             finish.\nRun the same archive again to finish it.\n",
            state::backup::fingerprint(&manifest),
            archive.display()
        ),
    )
    .expect("the mark can be written");
}

/// Each of both roots of `dir` and its runtime root, with its mode or its absence, and each entry
/// below them, with its mode and the bytes of a file.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let mut found = Vec::new();
    let roots = [dir.join("state"), dir.join("config"), dir.join("run")];
    // Each root itself, with its mode, or with no mode where it does not stand.
    for root in &roots {
        let mode = std::fs::symlink_metadata(root).map_or(0, |meta| meta.permissions().mode());
        found.push((root.clone(), mode, Vec::new()));
    }
    let mut waiting = roots.to_vec();
    while let Some(next) = waiting.pop() {
        let Ok(listed) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in listed {
            let path = entry.expect("an entry").path();
            let meta = std::fs::symlink_metadata(&path).expect("a look");
            let mode = meta.permissions().mode();
            match meta.is_dir() {
                true => {
                    found.push((path.clone(), mode, Vec::new()));
                    waiting.push(path);
                }
                false => found.push((path.clone(), mode, std::fs::read(&path).unwrap_or_default())),
            }
        }
    }
    found.sort();
    found
}

/// The locks of the state root and the runtime root removed, so a run that made one would show.
fn no_locks(dir: &Path) {
    for lock in ["owner.lock", "auth.lock", "auth.gate", "prune.lock"] {
        let _ = std::fs::remove_file(dir.join("state").join(lock));
    }
    let _ = std::fs::remove_dir_all(dir.join("run"));
}

/// The flag through the binary: with no mark, and with the mark of this very archive, the run with
/// --yes refuses before any write, with no lock made and every name, byte and mode as it was. A run
/// without the flag under the mark of another archive names the flag. The run with the flag then
/// replaces that restore, preview first, and ends with no mark. Break: a command line that drops
/// the flag on its way to the restore.
#[test]
fn the_command_line_reaches_the_run_that_replaces_a_restore() {
    let (dir, a, b) = two_archives();
    let b_path = b.to_str().expect("a path");

    no_locks(dir.path());
    let before = snapshot(dir.path());
    let refused = command(
        dir.path(),
        &["restore", b_path, "--replace-unfinished", "--yes"],
    );
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).contains("no restore stands unfinished here"),
        "{}",
        said(&refused)
    );
    assert_eq!(snapshot(dir.path()), before);

    marked_with(dir.path(), &b);
    no_locks(dir.path());
    let before = snapshot(dir.path());
    let refused = command(
        dir.path(),
        &["restore", b_path, "--replace-unfinished", "--yes"],
    );
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).contains("the unfinished restore here is of this archive"),
        "{}",
        said(&refused)
    );
    assert_eq!(snapshot(dir.path()), before);

    marked_with(dir.path(), &a);
    let refused = command(dir.path(), &["restore", b_path, "--yes"]);
    assert!(!refused.status.success(), "{}", said(&refused));
    assert!(
        said(&refused).contains("a restore of another archive started here")
            && said(&refused).contains("--replace-unfinished"),
        "{}",
        said(&refused)
    );

    let preview = command(dir.path(), &["restore", b_path, "--replace-unfinished"]);
    assert!(preview.status.success(), "{}", said(&preview));
    assert!(dir.path().join("state/restore-unfinished").exists());
    let run = command(
        dir.path(),
        &["restore", b_path, "--replace-unfinished", "--yes"],
    );
    assert!(run.status.success(), "{}", said(&run));
    assert!(!dir.path().join("state/restore-unfinished").exists());
}
