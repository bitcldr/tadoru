//! The tests of the sweep of a file that a publication held aside.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use rusqlite::Connection;

use super::fixture::{FILE, SPEC, fixture, holds};
use super::*;

/// The device and the inode of the file at `path`.
pub(super) fn identity(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

/// The digest of the file at `path`, as the publication keeps it.
pub(super) fn digest(path: &Path) -> String {
    blake3::hash(&std::fs::read(path).unwrap())
        .to_hex()
        .to_string()
}

/// A copy of the store at `from`, made at `to` as the rewrite makes one: by `VACUUM INTO`, in
/// rollback-journal mode.
fn copied(from: &Path, to: &Path) {
    Connection::open(from)
        .unwrap()
        .execute("VACUUM INTO ?1", [to.to_str().unwrap()])
        .unwrap();
}

/// The count of the rows of `keyed` with the key `key` in the store at `path`.
fn rows(path: &Path, key: &str) -> i64 {
    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT count(*) FROM keyed WHERE k = ?1", [key], |row| {
            row.get(0)
        })
        .unwrap()
}

/// One more row with the key `key` in the store at `path`.
fn add(path: &Path, key: &str) {
    Connection::open(path)
        .unwrap()
        .execute("INSERT INTO keyed (k, v) VALUES (?1, 'x')", [key])
        .unwrap();
}

/// What the look refused with, where it refused.
fn left_of_look(result: &Result<Option<Look>, StoreError>) -> Option<Left> {
    match result {
        Err(StoreError::NotRewritten { left, .. }) => Some(*left),
        _ => None,
    }
}

/// The published copy at the name of the store, and a file of another process aside with one
/// more row: the copy is made by `VACUUM INTO` from the store, and the store moves aside under a
/// name that says it is neither the held store nor the copy.
fn published_beside_theirs(dir: &Path, path: &Path) -> String {
    let theirs = dir.join("theirs");
    std::fs::rename(path, &theirs).unwrap();
    copied(&theirs, path);
    add(&theirs, "LIVE-theirs");
    let source = (identity(path).0, identity(path).1 + 1_000_000);
    let aside = aside_name(FILE, source, identity(path), &digest(path));
    std::fs::rename(&theirs, dir.join(&aside)).unwrap();
    aside
}

/// RW-R2-001, RW-R3-002. What a crash at each step of the publication leaves, and what the next
/// sweep does: the old file held aside goes; the copy that was to be published goes where nobody
/// wrote it; a file of another process held aside goes back beside a copy that nobody wrote, and
/// the copy goes; anything else stays, and the look refuses the store. Breaks: the sweep deletes
/// every file aside; the sweep keeps the copy after a put back; no refusal for a file it kept.
#[test]
fn the_sweep_sorts_out_a_publication_that_stopped() {
    // The old file, aside after the exchange; the copy at the name of the store.
    let (dir, path) = fixture("NONE", 4096, true);
    let old = dir.path().join("old");
    std::fs::copy(&path, &old).unwrap();
    let aside = aside_name(FILE, identity(&old), identity(&path), &digest(&path));
    std::fs::rename(&old, dir.path().join(&aside)).unwrap();
    let root = Root::open(dir.path()).unwrap().unwrap();
    assert_eq!(sweep_copies(&root, FILE).unwrap(), [Swept::Deleted(aside)]);

    // The copy, aside before the exchange, as it was checked; the old file at the name of the
    // store.
    let copy = dir.path().join("copy");
    copied(&path, &copy);
    let aside = aside_name(FILE, identity(&path), identity(&copy), &digest(&copy));
    std::fs::rename(&copy, dir.path().join(&aside)).unwrap();
    assert_eq!(sweep_copies(&root, FILE).unwrap(), [Swept::Deleted(aside)]);
    assert!(holds(&path, "LIVE-"));

    // A file of another process, aside after the exchange; the copy, as checked, at the name of
    // the store.
    let aside = published_beside_theirs(dir.path(), &path);
    assert_eq!(
        sweep_copies(&root, FILE).unwrap(),
        [Swept::PutBack(aside.clone())]
    );
    assert!(!dir.path().join(&aside).exists());
    assert_eq!(
        rows(&path, "LIVE-theirs"),
        1,
        "the file of the other process is not back"
    );

    // A file aside that is neither, beside a store that is neither the copy: it stays, and the
    // look refuses the store until a person decides.
    let stranger = format!("{FILE}{COPY_SUFFIX}-aside-1-2-3-{}", "0".repeat(64));
    std::fs::write(dir.path().join(&stranger), b"rows of somebody").unwrap();
    assert_eq!(
        sweep_copies(&root, FILE).unwrap(),
        [Swept::Kept(stranger.clone())]
    );
    assert!(dir.path().join(&stranger).exists());
    let looked = look_at(&root, &SPEC);
    assert_eq!(left_of_look(&looked), Some(Left::Unchanged), "{looked:?}");
}

/// RW-R3-002. A published copy that somebody wrote since the crash, beside the file of another
/// process that the exchange held aside: the sweep keeps both, each with its row, and the look
/// refuses the store. And a copy aside that somebody wrote while it had the name, before a put
/// back: kept too. Break: no proof that the copy is the one that was checked (the file aside goes
/// back, and the copy and its new row go).
#[test]
fn a_copy_written_since_is_never_discarded() {
    let (dir, path) = fixture("NONE", 4096, true);
    let aside = published_beside_theirs(dir.path(), &path);
    add(&path, "LIVE-since");
    let root = Root::open(dir.path()).unwrap().unwrap();
    assert_eq!(
        sweep_copies(&root, FILE).unwrap(),
        [Swept::Kept(aside.clone())]
    );
    assert_eq!(rows(&path, "LIVE-since"), 1);
    assert_eq!(rows(&dir.path().join(&aside), "LIVE-theirs"), 1);
    assert!(look_at(&root, &SPEC).is_err());

    // The copy aside, written while it had the name, and the file of the other process back at
    // the name of the store.
    let (dir, path) = fixture("NONE", 4096, true);
    let copy = dir.path().join("copy");
    copied(&path, &copy);
    let aside = aside_name(
        FILE,
        (identity(&path).0, 1),
        identity(&copy),
        &digest(&copy),
    );
    add(&copy, "LIVE-since");
    std::fs::rename(&copy, dir.path().join(&aside)).unwrap();
    let root = Root::open(dir.path()).unwrap().unwrap();
    assert_eq!(
        sweep_copies(&root, FILE).unwrap(),
        [Swept::Kept(aside.clone())]
    );
    assert_eq!(rows(&dir.path().join(&aside), "LIVE-since"), 1);
}

/// RW-R3-001. A put back that fails leaves the publication unresolved, said apart from a copy
/// that does not delete, and the look refuses the store. Break: a failed put back reported as
/// harmless.
#[test]
fn a_put_back_that_fails_is_unresolved() {
    let (dir, path) = fixture("NONE", 4096, true);
    let aside = published_beside_theirs(dir.path(), &path);
    let root = Root::open(dir.path()).unwrap().unwrap();
    hooks::fail(Fault::PutBack);
    let swept = sweep_copies(&root, FILE).unwrap();
    hooks::clear();
    assert!(
        matches!(swept.as_slice(), [Swept::Unresolved(name, _)] if *name == aside),
        "{swept:?}"
    );
    assert!(swept[0].unresolved());
    assert!(dir.path().join(&aside).exists());
    assert!(look_at(&root, &SPEC).is_err());
}
