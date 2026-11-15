//! The held directory of a store in memory: each open is checked against it (task 15a3 of
//! `11-console-parity/04-logs-and-stats.md`). The roots and the fake come from `mount_tests`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::FILE;
use super::mount;
use super::mount_tests::{ID, MIB, directory, memory, names, roots, tmpfs};

/// A read-only open checks the held directory before and after: a directory swapped in under the
/// same name is refused, and nothing is made in it. Break: no check in `read_only`.
#[test]
fn a_read_of_a_directory_swapped_in_is_refused_and_makes_nothing() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    let placed = mount::settle(&memory(&roots, 64, ID)).unwrap();
    placed.file.held().unwrap().make_file().unwrap();
    rusqlite::Connection::open(placed.file.path())
        .unwrap()
        .execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE t (a INTEGER)")
        .unwrap();
    assert!(placed.file.read_only().is_ok());

    let store = directory(&roots, ID);
    std::fs::rename(&store, roots.runtime.join("aside")).unwrap();
    std::fs::create_dir(&store).unwrap();
    std::fs::copy(roots.runtime.join("aside").join(FILE), store.join(FILE)).unwrap();
    assert!(placed.file.read_only().is_err());
    assert_eq!(
        names(&store),
        [FILE],
        "the read made a file in the new directory"
    );
}

/// The check after the first open of the writer: it passes only where this process holds the file
/// of the held directory open, so a file that SQLite found in a directory swapped in, and a swap
/// back after it, are refused. Break: check the path alone.
#[test]
fn the_first_open_must_hold_the_file_of_the_held_directory() {
    let roots = roots();
    let _fake = tmpfs(&roots.runtime, 64 * MIB);
    let placed = mount::settle(&memory(&roots, 64, ID)).unwrap();
    let held = placed.file.held().unwrap();
    held.make_file().unwrap();
    assert!(held.holds_file().is_err(), "nothing holds the file yet");
    {
        let _open = std::fs::File::open(placed.file.path()).unwrap();
        assert!(held.holds_file().is_ok());
    }

    // A foreign store swapped in, opened, and the directory swapped back.
    let store = directory(&roots, ID);
    let aside = roots.runtime.join("aside");
    let foreign = roots.runtime.join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    std::fs::write(foreign.join(FILE), b"").unwrap();
    std::fs::rename(&store, &aside).unwrap();
    std::fs::rename(&foreign, &store).unwrap();
    let _open = std::fs::File::open(store.join(FILE)).unwrap();
    std::fs::rename(&store, &foreign).unwrap();
    std::fs::rename(&aside, &store).unwrap();
    assert!(held.holds_file().is_err());
}
