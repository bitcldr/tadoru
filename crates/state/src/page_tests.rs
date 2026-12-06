//! The journal-sync and delete cells of `manual/server/databases.md` match the connection that each
//! store's own constructor configures. The tables and the inventory of files are held by
//! `tests/databases_page.rs`, which sees only the public API.
//!
//! It reads what each open records, which a build without debug assertions does not record, so a
//! release build of the tests leaves it out.

#![cfg(debug_assertions)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use crate::open::seen::OPENED;
use query_log::Retention;

/// The settings of the last open of `file` on this thread: `synchronous` and `secure_delete`.
fn opened(file: &str) -> (i64, i64) {
    OPENED.with(|opened| {
        let opened = opened.borrow();
        let last = opened.iter().rev().find(|(name, _, _)| name == file);
        let (_, sync, secure) = last.unwrap_or_else(|| panic!("{file} was not opened"));
        (*sync, *secure)
    })
}

/// The cells of the overview row of `file` on the page.
fn row(page: &str, file: &str) -> Vec<String> {
    let rows: Vec<_> = page
        .lines()
        .filter(|l| l.starts_with(&format!("| `{file}` ")))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "the overview has {} rows for {file}",
        rows.len()
    );
    rows[0]
        .split('|')
        .map(|cell| cell.trim().to_string())
        .collect()
}

#[test]
fn the_page_states_the_sync_and_the_delete_of_each_store() {
    let dir = tempfile::tempdir().unwrap();
    let root: &Path = dir.path();
    OPENED.with(|opened| opened.borrow_mut().clear());
    let control = crate::ControlStore::open(root).unwrap();
    drop(crate::witness::SerialWitness::open(root).unwrap());
    drop(
        crate::state_file::open_at_start(root, &mut |_| {})
            .unwrap()
            .record_times()
            .unwrap(),
    );
    drop(crate::AuthStore::open(root).unwrap());
    drop(query_log::TelemetryStore::open(root, Retention::default()).unwrap());
    drop(control);

    let page_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/server/databases.md");
    let page = std::fs::read_to_string(page_path).unwrap();
    // Each open by its file, or by its part for a part of the state file, and its row on the page.
    for (opened_as, file) in [
        ("control.sqlite", "control.sqlite"),
        ("serials.sqlite", "serials.sqlite"),
        ("record_times", "state.sqlite"),
        ("auth", "state.sqlite"),
        ("telemetry.sqlite", "telemetry.sqlite"),
    ] {
        let (sync, secure_delete) = opened(opened_as);
        let cells = row(&page, file);
        // SQLite reports FULL as 2 and NORMAL as 1.
        let word = match sync {
            2 => "FULL",
            1 => "NORMAL",
            other => panic!("{file} opens with synchronous {other}"),
        };
        // The parts of the state file each keep the sync of their own, so its cell names each.
        if opened_as == file {
            assert_eq!(
                cells[6],
                format!("WAL, `{word}`"),
                "the journal and sync of {file} on the page"
            );
        } else {
            assert!(
                cells[6].starts_with("WAL, ")
                    && cells[6].contains(&format!("`{word}` for `{opened_as}`")),
                "the journal and sync of the part {opened_as} of {file} on the page: {}",
                cells[6]
            );
        }
        // 1 is ON and zeroes freed pages too. 2 is FAST and zeroes cells in pages in use.
        let (frees, in_use) = (
            cells[7].contains("pages it frees"),
            cells[7].contains("still in use"),
        );
        match secure_delete {
            1 => assert!(
                frees,
                "{file} zeroes the pages it frees, and the page does not say so"
            ),
            2 => assert!(
                in_use && !frees,
                "{file} zeroes cells in pages in use, and the page does not say so"
            ),
            other => panic!("{file} opens with secure_delete {other}"),
        }
    }
}
