//! The tests of the held directories of a secondary: the read of a regular file alone, a link, a
//! named pipe and a directory at its name, a file swapped after the look, a file that grows after
//! its length was taken, a file past its bound, the write of a temporary file with no link
//! followed, the rename, the deletion, the listing, and the directories that a write makes.

use std::path::Path;

use super::hooks::{LOOKED, OPENED};
use super::*;

fn id() -> ZoneId {
    ZoneId::new("corp").unwrap()
}

/// The directory of the zone under `root`, made.
fn held(root: &Path) -> Directory {
    made_zone(root, &id()).unwrap()
}

/// A named pipe at `path`, by the command, as rustix offers no `mkfifoat` on every Unix.
fn fifo(path: &Path) {
    let made = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .expect("mkfifo runs on every Unix");
    assert!(made.success(), "mkfifo said {made}");
}

/// A regular file reads whole, up to its bound and not one octet past it, and a missing one reads
/// as nothing.
#[test]
fn a_regular_file_reads_to_its_bound() {
    let dir = tempfile::tempdir().unwrap();
    let directory = held(dir.path());
    assert_eq!(directory.read("file", 10).unwrap(), None);
    std::fs::write(dir.path().join("zones/corp/file"), "0123456789").unwrap();
    assert_eq!(
        directory.read("file", 10).unwrap().as_deref(),
        Some(&b"0123456789"[..])
    );
    assert!(matches!(
        directory.read("file", 9),
        Err(PlaceError::TooLarge {
            length: 10,
            limit: 9,
            ..
        })
    ));
}

/// A link, a named pipe and a directory at the name of a file are each refused unopened, and
/// nothing waits on the pipe.
#[test]
fn only_a_regular_file_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let directory = held(dir.path());
    let place = dir.path().join("zones/corp");
    std::fs::write(dir.path().join("target"), "text").unwrap();
    std::os::unix::fs::symlink(dir.path().join("target"), place.join("link")).unwrap();
    fifo(&place.join("pipe"));
    std::fs::create_dir(place.join("folder")).unwrap();
    assert!(matches!(
        directory.read("link", 99),
        Err(PlaceError::Link(_))
    ));
    assert!(matches!(
        directory.read("pipe", 99),
        Err(PlaceError::NotRegular(_))
    ));
    assert!(matches!(
        directory.read("folder", 99),
        Err(PlaceError::Directory(_))
    ));
}

/// A file swapped after the look, for a named pipe or for another regular file, is refused.
#[test]
fn a_file_swapped_after_the_look_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let directory = held(dir.path());
    let file = dir.path().join("zones/corp/file");
    std::fs::write(&file, "text").unwrap();
    let swapped = file.clone();
    LOOKED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            std::fs::remove_file(&swapped).unwrap();
            fifo(&swapped);
        }));
    });
    assert!(matches!(
        directory.read("file", 99),
        Err(PlaceError::NotRegular(_))
    ));
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, "text").unwrap();
    let swapped = file.clone();
    LOOKED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            let side = swapped.with_extension("side");
            std::fs::copy(&swapped, &side).unwrap();
            std::fs::rename(&side, &swapped).unwrap();
        }));
    });
    assert!(matches!(
        directory.read("file", 99),
        Err(PlaceError::Changed(_))
    ));
    assert_eq!(
        directory.read("file", 99).unwrap().as_deref(),
        Some(&b"text"[..]),
        "the control"
    );
}

/// A file that grows after its length was taken is refused, rather than read past that length.
#[test]
fn a_file_that_grows_while_it_is_read_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let directory = held(dir.path());
    let file = dir.path().join("zones/corp/file");
    std::fs::write(&file, "text").unwrap();
    let grown = file.clone();
    OPENED.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            use std::io::Write as _;
            let mut appended = std::fs::OpenOptions::new()
                .append(true)
                .open(&grown)
                .unwrap();
            appended.write_all(b" more").unwrap();
        }));
    });
    assert!(matches!(
        directory.read("file", 99),
        Err(PlaceError::Changed(_))
    ));
    assert_eq!(
        directory.read("file", 99).unwrap().as_deref(),
        Some(&b"text more"[..]),
        "the control"
    );
}

/// A temporary file is a new file: a name that stands, a link among them, is refused, and the
/// target of the link stays as it was. A written file renames into place over a file that
/// stands, and a deletion takes it, and a directory at its name stays.
#[test]
fn a_write_takes_a_new_name_and_renames_in_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    let directory = held(dir.path());
    let place = dir.path().join("zones/corp");
    std::fs::write(dir.path().join("target"), "kept").unwrap();
    std::os::unix::fs::symlink(dir.path().join("target"), place.join(".new")).unwrap();
    assert!(matches!(
        directory.write_temporary(".new", b"text"),
        Err(PlaceError::Io { .. })
    ));
    assert_eq!(std::fs::read(dir.path().join("target")).unwrap(), b"kept");
    assert!(place.join(".new").is_symlink(), "the link that stood stays");
    directory.write_temporary(".other", b"text").unwrap();
    std::fs::write(place.join("file"), "old").unwrap();
    directory.rename(".other", "file").unwrap();
    directory.sync().unwrap();
    assert_eq!(std::fs::read(place.join("file")).unwrap(), b"text");
    assert_eq!(directory.names().unwrap(), [".new", "file"]);
    assert!(directory.stands("file"));
    assert!(directory.remove("file").unwrap());
    assert!(!directory.stands("file"));
    assert!(!directory.remove("file").unwrap());
    std::fs::create_dir(place.join("folder")).unwrap();
    assert!(matches!(
        directory.remove("folder"),
        Err(PlaceError::Directory(_))
    ));
    assert!(place.join("folder").is_dir());
}

/// The write makes `zones` and the directory of the zone where they are missing, and refuses a
/// link at either, which the read refuses too. A state root that is not there holds no zone.
#[test]
fn a_link_on_the_way_to_a_zone_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("state");
    assert!(zone(&root, &id()).unwrap().is_none(), "no state root");
    assert!(matches!(
        made_zone(&root, &id()),
        Err(PlaceError::Io { .. })
    ));
    std::fs::create_dir(&root).unwrap();
    assert!(zone(&root, &id()).unwrap().is_none(), "no zones");
    made_zone(&root, &id()).unwrap();
    assert!(root.join("zones/corp").is_dir());
    let elsewhere = dir.path().join("elsewhere");
    std::fs::rename(root.join("zones/corp"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, root.join("zones/corp")).unwrap();
    assert!(matches!(
        zone(&root, &id()),
        Err(PlaceError::DirectoryLink(_))
    ));
    assert!(matches!(
        made_zone(&root, &id()),
        Err(PlaceError::DirectoryLink(_))
    ));
    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    std::fs::write(other.join("zones"), "a file").unwrap();
    assert!(matches!(zones(&other), Err(PlaceError::NotDirectory(_))));
    assert!(matches!(
        made_zone(&other, &id()),
        Err(PlaceError::NotDirectory(_))
    ));
}

#[test]
#[allow(
    clippy::useless_conversion,
    reason = "the width of a raw mode differs by platform"
)]
fn the_modes_as_flags_are_the_modes_of_the_crate() {
    assert_eq!(
        u32::from(super::DIRECTORY_MODE.bits()),
        crate::DIRECTORY_MODE
    );
    assert_eq!(u32::from(super::FILE_MODE.bits()), 0o644);
}
