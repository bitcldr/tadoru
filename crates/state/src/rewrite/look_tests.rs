//! The tests of the look at a store and of the sweep of the copies.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rusqlite::Connection;

use super::fixture::{FILE, SPEC, fixture, holds, sides};
use super::*;
use crate::error::StoreError;

/// R9. A link at the name of the store is refused by the look, and its target stays. Break: a follow at the
/// look.
#[test]
fn a_link_at_the_store_is_refused() {
    let (dir, path) = fixture("NONE", 4096, true);
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("target.sqlite");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let before = std::fs::read(&target).unwrap();
    let root = Root::open(dir.path()).unwrap().unwrap();
    let looked = look_at(&root, &SPEC);
    assert!(
        matches!(&looked, Err(StoreError::NotRewritten { left: Left::Unchanged, problem, .. }) if problem.contains("is a link")),
        "{looked:?}"
    );
    assert_eq!(std::fs::read(&target).unwrap(), before);
}

/// R16. A copy left by a rewrite that stopped, with no store beside it, is deleted by the sweep,
/// and the look finds no store. A copy of `auth.sqlite` holds verifiers. Break: the return for a
/// missing store before the sweep.
#[test]
fn a_copy_left_with_no_store_is_deleted() {
    let (dir, path) = fixture("NONE", 4096, true);
    let copy = dir.path().join(format!("{FILE}{COPY_SUFFIX}"));
    std::fs::rename(&path, &copy).unwrap();
    std::fs::write(
        dir.path().join(format!("{FILE}{COPY_SUFFIX}-journal")),
        b"x",
    )
    .unwrap();
    assert!(holds(&copy, "DROPPED-"));
    let root = Root::open(dir.path()).unwrap().unwrap();
    let deleted = sweep_copies(&root, FILE).unwrap();
    assert_eq!(
        deleted,
        vec![
            Swept::Deleted(format!("{FILE}{COPY_SUFFIX}")),
            Swept::Deleted(format!("{FILE}{COPY_SUFFIX}-journal"))
        ]
    );
    assert_eq!(look_at(&root, &SPEC).unwrap(), None);
    assert_eq!(sides(dir.path()), Vec::<String>::new());
}

/// R7. The figure of a store counts the fold of its log as well as the copy: a store with a log
/// far larger than its pages needs at least the log. Break: the fold left out of the figure.
#[test]
fn the_figure_counts_the_fold_of_the_log() {
    let (dir, path) = fixture("NONE", 4096, true);
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0")
        .unwrap();
    for i in 0..2000 {
        writer
            .execute("UPDATE keyed SET v = ?1", [format!("LIVE-again-{i}")])
            .unwrap();
    }
    let root = Root::open(dir.path()).unwrap().unwrap();
    let look = look_at(&root, &SPEC).unwrap().unwrap();
    drop(writer);
    assert!(look.wal_bytes > MARGIN, "{look:?}");
    assert!(
        look.needed_bytes >= look.wal_bytes + look.after_bytes + MARGIN,
        "{look:?}"
    );
}

/// The parse of the header of a file: the page size, the count where it is valid, the free pages
/// and the mode of auto-vacuum. And no header in bytes that are no database.
#[test]
fn the_header_of_a_file_reads() {
    let mut bytes = [0u8; HEADER];
    assert_eq!(Header::read(&bytes), None);
    bytes[..16].copy_from_slice(b"SQLite format 3\0");
    bytes[16..18].copy_from_slice(&1u16.to_be_bytes());
    bytes[24..28].copy_from_slice(&5u32.to_be_bytes());
    bytes[28..32].copy_from_slice(&40u32.to_be_bytes());
    bytes[36..40].copy_from_slice(&3u32.to_be_bytes());
    bytes[52..56].copy_from_slice(&9u32.to_be_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_be_bytes());
    bytes[92..96].copy_from_slice(&5u32.to_be_bytes());
    assert_eq!(
        Header::read(&bytes),
        Some(Header {
            page_size: 65_536,
            page_count: Some(40),
            freelist: 3,
            auto_vacuum: AutoVacuum::Incremental,
        })
    );
    // A count from another version of the file is not trusted.
    bytes[92..96].copy_from_slice(&4u32.to_be_bytes());
    bytes[64..68].copy_from_slice(&0u32.to_be_bytes());
    let read = Header::read(&bytes).unwrap();
    assert_eq!(
        (read.page_count, read.auto_vacuum),
        (None, AutoVacuum::Full)
    );
    bytes[16..18].copy_from_slice(&1000u16.to_be_bytes());
    assert_eq!(
        Header::read(&bytes),
        None,
        "a page size that is no power of two"
    );
}
