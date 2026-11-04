//! The count of the pages of the lists of the hours, which each write of a list keeps, so the
//! share of the lists can be known without reading their pages
//! (`10-web-console/07-hourly-stats.md`).
//!
//! Inside a transaction of the writer, `page_count` less `freelist_count` less the pointer-map
//! pages and the lock-byte page is the number of pages of every b-tree of the file, and both
//! pragmas read the header and not the trees. A statement that writes one list table allocates
//! and frees pages of its two trees alone, the table and its key. So the change of that number
//! across the statement is the change of the pages of the lists, as `dbstat` would count them,
//! and the sum of those changes, kept in `stats_lists_pages` in the transaction of the writes,
//! is their pages. A rollback or a crash takes the change back with the writes.
//!
//! Until a measure sets it, the count is not known. It still sums the changes, so a measure that
//! read the count can add the difference that it found.

use std::io::Read;

use rusqlite::{Connection, params};

use super::StoreError;

/// The offset of the byte of the header of a database that says how many bytes at the end of
/// each page SQLite leaves to an extension (the "reserved space", sqlite.org/fileformat.html).
const RESERVE_AT: usize = 20;

/// The size of the header of a database file.
const HEADER: usize = 100;

/// The byte at 1 GiB of the file. SQLite never uses the page that holds it (the "lock-byte
/// page").
const LOCK_BYTE: u64 = 0x4000_0000;

/// What the file says of its pages, read once for each transaction that writes the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Layout {
    page_size: u64,
    /// The page size less the reserved space: what a pointer-map page divides.
    usable: u64,
    /// Whether the file keeps pointer-map pages (`auto_vacuum` FULL or INCREMENTAL).
    pointer_maps: bool,
}

impl Layout {
    pub(super) fn read(connection: &Connection) -> Result<Self, StoreError> {
        let failed = |error: rusqlite::Error| {
            StoreError::failed("reading the page layout of the query log", &error)
        };
        let page_size = number(connection, "page_size").map_err(failed)?;
        let pointer_maps = number(connection, "auto_vacuum").map_err(failed)? != 0;
        let reserve = reserve_of(connection)?;
        Ok(Self::new(page_size, reserve, pointer_maps))
    }

    pub(super) const fn new(page_size: u64, reserve: u64, pointer_maps: bool) -> Self {
        Self {
            page_size,
            usable: page_size.saturating_sub(reserve),
            pointer_maps,
        }
    }

    /// The pages of a file of `page_count` pages that belong to no b-tree and to no free list:
    /// the pointer-map pages and the lock-byte page. As `ptrmapPageno` of SQLite's `btree.c`
    /// places them: a pointer-map page at 2, then one every `usable / 5 + 1` pages, and the one
    /// that would fall on the lock-byte page one page after it.
    pub(super) const fn structural(&self, page_count: u64) -> u64 {
        if self.page_size == 0 {
            return 0;
        }
        let lock = LOCK_BYTE / self.page_size + 1;
        let locks = if page_count >= lock { 1 } else { 0 };
        if !self.pointer_maps || page_count < 2 {
            return locks;
        }
        let every = self.usable / 5 + 1;
        let mut maps = (page_count - 2) / every + 1;
        if lock >= 2 && (lock - 2).is_multiple_of(every) && page_count == lock {
            // The map that would sit on the lock-byte page sits on the page after it, which is
            // past the end of this file.
            maps -= 1;
        }
        maps + locks
    }
}

/// The reserved space of the file of `connection`, from its header on disk. It is set when the
/// file is made and only a `VACUUM` told otherwise changes it, so the copy on disk holds it even
/// where the newest page 1 is in the write-ahead log. A file shorter than its header has not
/// been checkpointed since this build made it, with none.
fn reserve_of(connection: &Connection) -> Result<u64, StoreError> {
    let Some(path) = connection.path().filter(|path| !path.is_empty()) else {
        return Ok(0);
    };
    let failed = |error: std::io::Error| {
        StoreError::failed("reading the page layout of the query log", &error)
    };
    let file = std::fs::File::open(path).map_err(failed)?;
    let mut header = Vec::with_capacity(HEADER);
    file.take(HEADER as u64)
        .read_to_end(&mut header)
        .map_err(failed)?;
    Ok(header
        .get(RESERVE_AT)
        .map_or(0, |&reserve| u64::from(reserve)))
}

fn number(connection: &Connection, name: &str) -> rusqlite::Result<u64> {
    connection
        .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
        .map(|value| u64::try_from(value).unwrap_or(0))
}

/// The pages of every b-tree of the file, as the transaction of `connection` sees them.
fn tree_pages(connection: &Connection, layout: Layout) -> Result<i64, StoreError> {
    let failed =
        |error: rusqlite::Error| StoreError::failed("counting the pages of the query log", &error);
    let pages = number(connection, "page_count").map_err(failed)?;
    let free = number(connection, "freelist_count").map_err(failed)?;
    let trees = pages
        .saturating_sub(free)
        .saturating_sub(layout.structural(pages));
    Ok(i64::try_from(trees).unwrap_or(i64::MAX))
}

/// The change of the pages of the lists within one transaction of the writer. Each write of a
/// list goes through [`Self::measure`], and the transaction calls [`Self::record`] before its
/// `COMMIT`.
#[derive(Debug)]
pub(super) struct ListPages {
    layout: Layout,
    change: i64,
}

impl ListPages {
    pub(super) fn begin(connection: &Connection) -> Result<Self, StoreError> {
        Ok(Self {
            layout: Layout::read(connection)?,
            change: 0,
        })
    }

    /// Run `write`, which writes the list tables and nothing else, and add the pages that it
    /// took or gave back. An error leaves the change as it was: the caller rolls the
    /// transaction back.
    pub(super) fn measure<T>(
        &mut self,
        connection: &Connection,
        write: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let before = tree_pages(connection, self.layout)?;
        let done = write()?;
        let after = tree_pages(connection, self.layout)?;
        self.change = self.change.saturating_add(after.saturating_sub(before));
        Ok(done)
    }

    /// Add the change to the count, in the caller's transaction.
    ///
    /// A known count that the change takes below zero has lost a change of a write that did not
    /// go through [`Self::measure`]. Then the count is no longer known, and a measure sets it
    /// again. A count that lost a change the other way stays too high and is not found here.
    pub(super) fn record(self, connection: &Connection) -> Result<(), StoreError> {
        if self.change == 0 {
            return Ok(());
        }
        let count = Count::read(connection)?;
        if count.known && count.pages.saturating_add(self.change) < 0 {
            tracing::warn!(
                pages = count.pages,
                change = self.change,
                "the count of the pages of the hourly lists of the query log fell below zero, so \
                 they are measured again"
            );
            return forget(connection);
        }
        connection
            .execute(
                "UPDATE stats_lists_pages SET pages = pages + ?1 WHERE id = 1",
                params![self.change],
            )
            .map(drop)
            .map_err(|error| StoreError::failed("counting the pages of the hourly lists", &error))
    }
}

/// The row of `stats_lists_pages`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Count {
    /// The pages of the lists where `known`. Otherwise the sum of the changes since the count
    /// was forgotten, which a measure turns into the pages.
    pub(super) pages: i64,
    pub(super) known: bool,
}

impl Count {
    pub(super) fn read(connection: &Connection) -> Result<Self, StoreError> {
        connection
            .query_row(
                "SELECT pages, known FROM stats_lists_pages WHERE id = 1",
                [],
                |row| {
                    Ok(Self {
                        pages: row.get(0)?,
                        known: row.get(1)?,
                    })
                },
            )
            .map_err(|error| StoreError::failed("reading the count of the hourly lists", &error))
    }
}

/// The count is no longer known: a `VACUUM` repacks the trees, and a count below zero lost a
/// change.
pub(super) fn forget(connection: &Connection) -> Result<(), StoreError> {
    connection
        .execute(
            "UPDATE stats_lists_pages SET known = 0, epoch = epoch + 1 WHERE id = 1",
            [],
        )
        .map(drop)
        .map_err(|error| StoreError::failed("forgetting the count of the hourly lists", &error))
}
