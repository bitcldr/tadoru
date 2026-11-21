//! The pages of a database file, for the tests that look for a cleared value in its free pages: the
//! tests of the scrub, and those of an archive. A fixture: only a test calls it, and it changes no
//! path of production, so a release build of the tests has it too.

use std::collections::BTreeSet;

use rusqlite::Connection;

use super::scrub::pragma;

/// The pages of the database that are in use: every page of a tree, its overflow pages included,
/// by `dbstat`, the first page, and the pointer-map pages. Every other page is free.
#[allow(
    clippy::expect_used,
    reason = "a fixture of the tests, which fail loudly"
)]
pub(crate) fn pages_in_use(connection: &Connection) -> BTreeSet<u64> {
    let mut pages: BTreeSet<u64> = connection
        .prepare("SELECT pageno FROM dbstat")
        .expect("dbstat reads")
        .query_map([], |row| row.get::<_, i64>(0))
        .expect("dbstat reads")
        .map(|page| u64::try_from(page.expect("a page")).expect("a page number"))
        .collect();
    pages.insert(1);
    if pragma(connection, "auto_vacuum").expect("auto_vacuum reads") != 0 {
        // From page 2, one pointer-map page for each usable page / 5 pages after it.
        let every = pragma(connection, "page_size").expect("page_size reads") / 5 + 1;
        let mut page = 2;
        while page <= pragma(connection, "page_count").expect("page_count reads") {
            pages.insert(page);
            page += every;
        }
    }
    pages
}

/// The pages of a file of pages of `page_size` bytes where `marker` starts.
pub(crate) fn pages_holding(bytes: &[u8], marker: &str, page_size: u64) -> Vec<u64> {
    bytes
        .windows(marker.len())
        .enumerate()
        .filter(|(_, window)| *window == marker.as_bytes())
        .map(|(at, _)| at as u64 / page_size + 1)
        .collect()
}
