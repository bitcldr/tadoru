//! Every write of a store in memory within its room.
//!
//! Before a write, the writer measures what the store takes on the mount: the allocated octets of
//! its file, its `-wal` and its `-shm`, and the growth that the next checkpoint gives the main file,
//! which a reader that pins the log can leave pending. A write is admitted where
//! that measure and the bound of the write fit the room, and the mount has the bound free.
//!
//! The bound of a write is a construction, not an estimate. It takes the worst case
//! of each insert into a B-tree of SQLite: the balance of a leaf touches the leaf, two siblings, a
//! new page and the parent. So a batch of rows is cut where its bound fits the reserve, which is
//! the smaller of 4 MiB and a sixteenth of the room. A write that adds data, rows and the record
//! of drops and the publication of a fold, keeps one reserve free for the writes that give room
//! back: the prune, the give-back of free pages and the scrub. So the files never pass the room,
//! and no store sits at `full` for good while its data stays within three quarters of the room.

use rusqlite::Connection;
use rustix::fs::AtFlags;

use super::{FILE, QueryRow, Room};

/// A mebibyte.
const MIB: u64 = 1024 * 1024;

/// The octets of the header of one frame of the write-ahead log.
const FRAME_HEADER: u64 = 24;

/// The pages that one insert into one B-tree touches at most: the leaf, two siblings, a new page
/// and the parent, as the balance of SQLite moves cells.
const TOUCHED_PER_TREE: u64 = 5;

/// The trees that a row of `queries` goes into: the table, `queries_by_time` and
/// `queries_by_duration`. Their keys are numbers, so no key of an index takes a page of overflow.
const ROW_TREES: u64 = 3;

/// The pages that one batch touches past its rows: page 1, the pointer map, the freelist, the levels
/// above the parents of its trees, and one row of `drops` with its index. It counted five trees
/// before version 20 dropped two, and keeps that bound. Four more for a sampled log: a leaf and
/// the level above it of `sample_runs` and of `stats_sampled`, which a batch adds a row to where
/// its N changes and where it keeps a row of a new hour under N above 1.
const BATCH_PAGES: u64 = 34;

/// The new pages of one batch past its rows: a page of the pointer map, one of `drops`, and one of
/// each table of a sampled log that a batch adds a row to.
const BATCH_NEW_PAGES: u64 = 4;

/// The octets of a row past its text: the header of its record and its numbers.
const ROW_OVERHEAD: u64 = 70;

/// The octets of a cell that a page of a table holds in place, at the page of 4096; a row past it
/// takes pages of overflow of `PAGE - 4` octets each.
const TABLE_LOCAL: u64 = 4061;

/// The page of the query log: SQLite's default, which no build changes.
const PAGE: u64 = 4096;

/// The pages that the deletion of one row touches at most: its leaf and the balance in each of its
/// trees. Its own pages of overflow come on top, which `secure_delete` writes as zeros.
const DELETE_PAGES: u64 = ROW_TREES * TOUCHED_PER_TREE;

/// The bound of the delete of one row of the prune: its trees and its pages of overflow, at the
/// limits of a row.
pub(crate) const fn delete_row() -> u64 {
    (DELETE_PAGES + 4) * frame()
}

/// The bound of the reserve, which the reserve never passes.
const RESERVE_MOST: u64 = 4 * MIB;

/// The reserve of `room`: the smaller of 4 MiB and a sixteenth of the room.
pub(crate) const fn reserve(room: Room) -> u64 {
    let sixteenth = room.bytes() / 16;
    match sixteenth < RESERVE_MOST {
        true => sixteenth,
        false => RESERVE_MOST,
    }
}

const fn frame() -> u64 {
    PAGE + FRAME_HEADER
}

/// The bound of one row of a batch, in octets: the frames of the pages that it can touch in the
/// write-ahead log, and the new pages that a checkpoint adds to the main file for it.
pub(crate) fn row_bound(row: &QueryRow) -> u64 {
    let text: u64 = row
        .text_bytes()
        // The address of the client and of the proxy at the length of their text, more than their
        // bytes, the labels, and the codes as text.
        .saturating_add(2 * 45 + 64)
        .saturating_add(row.code_count() as u64 * 6);
    let payload = text.saturating_add(ROW_OVERHEAD);
    let overflow = match payload > TABLE_LOCAL {
        true => payload.div_ceil(PAGE - 4),
        false => 0,
    };
    let touched = overflow + ROW_TREES * TOUCHED_PER_TREE;
    let new = overflow + ROW_TREES;
    touched * frame() + new * PAGE
}

/// The bound of a batch past its rows.
pub(crate) const fn batch_bound() -> u64 {
    BATCH_PAGES * frame() + BATCH_NEW_PAGES * PAGE + SHM_STEP
}

/// What the `-shm` grows by for each 4,096 frames of the log. A write within the reserve of 4 MiB
/// adds fewer than 4,096 frames, so one step.
const SHM_STEP: u64 = 32 * 1024;

/// The trees that a publication of the fold writes: `stats_hourly`, `stats_kept`, `stats_qtypes` and
/// `stats_rcodes`, and the three lists `stats_domains`, `stats_clients` and `stats_blocked`, each a
/// table and the index of its key.
const FOLD_TREES: u64 = 10;

/// The levels of a tree that a balance can reach, above its leaves.
const LEVELS: u64 = 4;

/// The octets of a page that cells can fill, past its header and the pointer of each cell, of
/// which a page after a balance holds at least half.
const HALF_PAGE: u64 = (PAGE - 12) / 2;

/// The octets of a page of overflow that a payload fills.
const OVERFLOW_PAGE: u64 = PAGE - 4;

/// The most of a payload that a cell of an index holds in place: `(U - 12) * 64 / 255 - 23`.
const INDEX_MOST: u64 = (PAGE - 12) * 64 / 255 - 23;

/// The least of a payload that a cell holds in place once it spills: `(U - 12) * 32 / 255 - 23`.
const LOCAL_LEAST: u64 = (PAGE - 12) * 32 / 255 - 23;

/// The most of a payload that a cell of the leaf of a table holds in place: `U - 35`.
const TABLE_MOST: u64 = PAGE - 35;

/// The record of a row of a list past its key: the header, the hour and the two counts.
const LIST_RECORD: u64 = 40;

/// The key of the index of a list past its text: the header, the hour and the rowid.
const LIST_KEY: u64 = 24;

/// The most that a row of the counts of an hour takes: a row of `stats_hourly`, with its header.
pub(crate) const COUNT_ROW: u64 = 512;

/// The varints of the sizes and the rowid of a cell, and the pointer to it.
pub(crate) const CELL_HEAD: u64 = 20;

/// How a payload of `payload` octets lies in a cell whose page holds at most `most` of it in place,
/// as SQLite lays it out: the octets that the cell takes in its page, and its pages of overflow.
const fn laid_out(payload: u64, most: u64) -> (u64, u64) {
    if payload <= most {
        return (payload + CELL_HEAD, 0);
    }
    let spilled = LOCAL_LEAST + (payload - LOCAL_LEAST) % OVERFLOW_PAGE;
    let local = match spilled <= most {
        true => spilled,
        false => LOCAL_LEAST,
    };
    (
        local + 4 + CELL_HEAD,
        (payload - local).div_ceil(OVERFLOW_PAGE),
    )
}

/// The cells that rows of the fold take in their trees. The cells of a table and
/// of an index count apart, since an index holds less of a key in place; each page of overflow is
/// whole, since no other cell shares it; and the parents of the leaves hold a divider for each
/// leaf: a rowid in a table, and in an index a key, which moves up whole.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Cells {
    /// The octets of the cells of the leaves of tables.
    table: u64,
    /// The octets of the cells of the leaves of indexes.
    index: u64,
    /// The pages of overflow of every cell.
    overflow: u64,
    /// The largest cell of an index, as its page holds it.
    divider: u64,
}

impl Cells {
    /// A row of a list whose key has `key` octets: its record in the table, and its key, with the
    /// hour and the rowid, in the index of its primary key.
    pub(crate) fn list_row(&mut self, key: u64) {
        let (table, table_overflow) = laid_out(key + LIST_RECORD, TABLE_MOST);
        let (index, index_overflow) = laid_out(key + LIST_KEY, INDEX_MOST);
        self.table += table;
        self.index += index;
        self.overflow += table_overflow + index_overflow;
        self.divider = self.divider.max(index);
    }

    /// A row of the counts of an hour: a bucket, its kept counts, a type or a code.
    pub(crate) fn count_row(&mut self) {
        self.table += COUNT_ROW + CELL_HEAD;
    }

    /// The pages that these cells take: the leaves of the tables and of the indexes at half a
    /// page each, every page of overflow, and the parents of the leaves, with a divider of the size
    /// of the largest key for each leaf of an index.
    fn pages(self) -> u64 {
        let table_leaves = self.table.div_ceil(HALF_PAGE);
        let index_leaves = self.index.div_ceil(HALF_PAGE);
        let parents = (table_leaves * CELL_HEAD + index_leaves * self.divider).div_ceil(HALF_PAGE);
        table_leaves + index_leaves + self.overflow + parents
    }
}

/// The pages of the pointer map that `pages` new pages need: one for each `PAGE / 5` pages, and
/// one where they cross into the next.
const fn pointer_maps(pages: u64) -> u64 {
    pages / (PAGE / 5) + 1
}

/// The bound of a publication of the fold, a whole pass in one transaction: it deletes the rows of
/// its hours, which take the cells `old`, and writes the new ones, which take `new`. Each page of
/// both is a frame of the log, and each new page grows the main file, with the pages of the pointer
/// map that it needs. The five pages of a balance on each level of each tree count once for the
/// pass, as all its hours write into the same trees, and the `-shm` grows a step for each 4,096
/// frames. The old pages go to the freelist.
pub(crate) fn publication_bound(new: Cells, old: Cells) -> u64 {
    let new = new.pages() + pointer_maps(new.pages());
    let frames = new + old.pages() + FOLD_TREES * LEVELS * TOUCHED_PER_TREE;
    frames * frame() + new * PAGE + (frames / 4096 + 1) * SHM_STEP
}

/// The bound of a flush of the counts of `values` values, in octets.
///
/// A flush deletes the row of each value it adds to and writes it again with a new id, so each
/// value can touch a leaf of the table and a leaf of its unique index of its own: a value last
/// written long ago sits on a page that no other value of the flush shares. The delete can balance
/// each of those two leaves with its siblings, three pages a tree, and the insert into the index
/// can split its leaf. So nine frames for each value. The new rows go at the end of the table and
/// into the index, 64 octets each at most, on new pages. And the levels above the leaves of the
/// table, its index and `stats_sampled`, as a publication counts them.
pub(crate) const fn flush_bound(values: u64) -> u64 {
    let new = values.div_ceil(PAGE / 64) * 2 + 2;
    let frames = values * 9 + new + 3 * LEVELS * TOUCHED_PER_TREE;
    frames * frame() + new * PAGE + (frames / 4096 + 1) * SHM_STEP
}

/// What the writes that give room back take in one step in memory, so each fits the reserve: rows
/// for a delete of the prune, and pages for a give-back or a chunk of the scrub. On the disk, the
/// steps of before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    /// The rows of one delete of the prune, and of one pass of it.
    pub(crate) rows: i64,
    /// The pages of one give-back.
    pub(crate) pages: u64,
}

impl Budget {
    /// The steps of the disk, as before a store could live in memory.
    pub(crate) const DISK: Self = Self {
        rows: crate::prune::rows::PRUNE_ROWS,
        pages: 1024,
    };

    /// The steps that fit the reserve of `room`. A row of the query log at its limits takes about
    /// 19,000 octets, so 4 pages of overflow.
    pub(crate) fn memory(room: Room) -> Self {
        // The fixed part of a transaction comes off first, so a step and that part fit the
        // reserve together.
        let reserve = reserve(room).saturating_sub(batch_bound());
        Self {
            rows: i64::try_from((reserve / delete_row()).max(1)).unwrap_or(1),
            pages: (reserve / (3 * frame())).max(1),
        }
    }
}

/// Why the writer of a store in memory writes no row: the field `telemetry` of the health gives it
/// as `full`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Full {
    /// The files of the store, the growth that a checkpoint owes and the write would pass the
    /// room. `files` holds the pending growth.
    Allowance { files: u64, room: Room },
    /// The mount has less free room than the write needs.
    Mount { free: u64 },
    /// SQLite answered that the mount is full.
    Sqlite,
    /// The checkpoint of a store that writes no row failed, so the log of `wal_bytes` octets stays
    /// in the measure until one works.
    Checkpoint { wal_bytes: u64 },
}

impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allowance { files, room } => write!(
                f,
                "the store takes {files} octets of its room of {} MiB, with what a checkpoint owes",
                room.mib()
            ),
            Self::Mount { free } => write!(f, "the mount has {free} octets free"),
            Self::Sqlite => f.write_str("SQLite found the mount full"),
            Self::Checkpoint { wal_bytes } => write!(
                f,
                "its checkpoint failed, and its write-ahead log keeps {wal_bytes} octets"
            ),
        }
    }
}

/// A measure of the store that failed: which call, and its error. The field `telemetry` of the
/// health gives it as `unmeasured`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unmeasured {
    pub call: &'static str,
    pub problem: String,
}

impl std::fmt::Display for Unmeasured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.call, self.problem)
    }
}

/// Why the writer of a store in memory writes no row now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Stall {
    Full(Full),
    Unmeasured(Unmeasured),
}

impl std::fmt::Display for Stall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full(full) => write!(f, "it is full: {full}"),
            Self::Unmeasured(unmeasured) => write!(f, "its room cannot be measured: {unmeasured}"),
        }
    }
}

/// What the store takes on its mount now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Measure {
    /// The allocated octets of the files, and the growth that the next checkpoint gives the main
    /// file.
    pub(crate) taken: u64,
    /// That growth alone, which the next checkpoint needs free on the mount.
    pub(crate) owed: u64,
    /// The octets free on the mount for this user.
    pub(crate) free: u64,
}

/// The kind of a write, for its admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A write that adds data: it keeps one reserve free.
    Grows,
    /// A write that gives room back: it may take the reserve.
    Frees,
}

/// Whether a write may go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Admission {
    Admitted,
    Full(Full),
    Unmeasured(Unmeasured),
}

/// Measure the store whose directory is `held`, from the writer's `connection`.
pub(crate) fn measure(
    held: &super::mount::Held,
    connection: &Connection,
) -> Result<Measure, Unmeasured> {
    let failed = |call: &'static str, problem: String| Unmeasured { call, problem };
    hook::fail("statat", held.path())?;
    let mut taken: u64 = 0;
    let mut main_size: u64 = 0;
    for name in [FILE, "telemetry.sqlite-wal", "telemetry.sqlite-shm"] {
        match rustix::fs::statat(held.directory(), name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                #[allow(
                    clippy::cast_sign_loss,
                    clippy::unnecessary_cast,
                    reason = "the types differ between platforms, and a size is never negative"
                )]
                let (blocks, size) = (stat.st_blocks.max(0) as u64, stat.st_size.max(0) as u64);
                taken = taken.saturating_add(blocks.saturating_mul(512));
                if name == FILE {
                    main_size = size;
                }
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                return Err(failed("statat", std::io::Error::from(error).to_string()));
            }
        }
    }
    hook::fail("page_count", held.path())?;
    let pages = |name: &str| {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
            .map(i64::unsigned_abs)
            .map_err(|error| failed("page_count", error.to_string()))
    };
    let logical = pages("page_count")?.saturating_mul(pages("page_size")?);
    let owed = logical.saturating_sub(main_size);
    taken = taken.saturating_add(owed);
    hook::fail("fstatvfs", held.path())?;
    let free = rustix::fs::fstatvfs(held.directory())
        .map(|measured| measured.f_bavail.saturating_mul(measured.f_frsize))
        .map_err(|error| failed("fstatvfs", std::io::Error::from(error).to_string()))?;
    Ok(Measure {
        taken: taken.saturating_add(hook::taken(held.path())),
        owed,
        free: hook::free(held.path()).unwrap_or(free),
    })
}

/// The free room of a store in memory for a step of its migration or a redaction: the smaller of
/// the free room of the mount at `path` and the room less what the store takes now, its pending
/// growth included. On a large shared `/run` the mount alone would let a copy pass the room.
pub(crate) fn free_for_a_step(
    connection: &Connection,
    path: &std::path::Path,
    room: Room,
    mount_free: Option<u64>,
) -> Result<u64, Unmeasured> {
    let failed = |call: &'static str, problem: String| Unmeasured { call, problem };
    let directory = path.parent().unwrap_or(path);
    hook::fail("statat", directory)?;
    let mut taken: u64 = 0;
    let mut main_size: u64 = 0;
    for suffix in ["", "-wal", "-shm"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match std::fs::symlink_metadata(&name) {
            Ok(metadata) => {
                use std::os::unix::fs::MetadataExt as _;
                taken = taken.saturating_add(metadata.blocks().saturating_mul(512));
                if suffix.is_empty() {
                    main_size = metadata.len();
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(failed("statat", error.to_string())),
        }
    }
    hook::fail("page_count", directory)?;
    let number = |name: &str| {
        connection
            .query_row(&format!("PRAGMA {name}"), [], |row| row.get::<_, i64>(0))
            .map(i64::unsigned_abs)
            .map_err(|error| failed("page_count", error.to_string()))
    };
    let logical = number("page_count")?.saturating_mul(number("page_size")?);
    taken = taken.saturating_add(logical.saturating_sub(main_size));
    hook::fail("fstatvfs", directory)?;
    let mount_free = mount_free.ok_or_else(|| {
        failed(
            "fstatvfs",
            String::from("the free room of the mount does not read"),
        )
    })?;
    Ok(mount_free.min(room.bytes().saturating_sub(taken)))
}

/// Whether a write of `kind` with this `bound` fits, as `measure` found the store.
pub(crate) fn admit(measure: Measure, bound: u64, kind: Kind, room: Room) -> Admission {
    let kept = match kind {
        Kind::Grows => reserve(room),
        Kind::Frees => 0,
    };
    let needed = measure.taken.saturating_add(bound).saturating_add(kept);
    if needed > room.bytes() {
        return Admission::Full(Full::Allowance {
            files: measure.taken,
            room,
        });
    }
    if measure.free < measure.owed.saturating_add(bound).saturating_add(kept) {
        return Admission::Full(Full::Mount { free: measure.free });
    }
    Admission::Admitted
}

/// Measure and admit in one step.
pub(crate) fn check(
    held: &super::mount::Held,
    connection: &Connection,
    bound: u64,
    kind: Kind,
) -> Admission {
    match measure(held, connection) {
        Ok(measure) => admit(measure, bound, kind, held.room()),
        Err(unmeasured) => Admission::Unmeasured(unmeasured),
    }
}

/// The budget of the steps that give room back, on the writer's thread: set where its store is in
/// memory, so the prune, the cut of the lists and the scrub take the steps that fit the reserve.
pub(crate) mod writer {
    use std::cell::Cell;

    use super::{Budget, Room};

    use std::cell::RefCell;

    use super::Unmeasured;

    thread_local! {
        static ROOM: Cell<Option<Room>> = const { Cell::new(None) };
        static UNMEASURED: RefCell<Option<Unmeasured>> = const { RefCell::new(None) };
        static REFUSED_STEP: Cell<Option<u32>> = const { Cell::new(None) };
    }

    pub(crate) fn set(room: Room) {
        ROOM.with(|slot| slot.set(Some(room)));
    }

    /// Forget the room and the aim of this thread's writer: its store turned off.
    pub(crate) fn let_go() {
        ROOM.with(|slot| slot.set(None));
        AIM.with(|slot| slot.set(None));
    }

    /// The room of this thread's writer, where its store is in memory.
    pub(crate) fn room() -> Option<Room> {
        ROOM.with(Cell::get)
    }

    /// Keep that a measure of a step of a migration failed, for the reason of the start.
    pub(crate) fn note_unmeasured(unmeasured: Unmeasured) {
        UNMEASURED.with(|slot| *slot.borrow_mut() = Some(unmeasured));
    }

    pub(crate) fn take_unmeasured() -> Option<Unmeasured> {
        UNMEASURED.with(|slot| slot.borrow_mut().take())
    }

    /// Keep the version of a step of a migration that had too little room.
    pub(crate) fn note_refused_step(version: u32) {
        REFUSED_STEP.with(|slot| slot.set(Some(version)));
    }

    pub(crate) fn take_refused_step() -> Option<u32> {
        REFUSED_STEP.with(Cell::take)
    }

    /// The budget of this thread's writer: that of its room in memory, or that of the disk.
    pub(crate) fn budget() -> Budget {
        ROOM.with(Cell::get).map_or(Budget::DISK, Budget::memory)
    }

    thread_local! {
        static AIM: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// Hold the data of this thread's store in memory to `aim` octets at most, below its bound,
    /// until a publication of the fold that the room refused goes.
    pub(crate) fn aim_data_at(aim: u64) {
        AIM.with(|slot| slot.set(Some(slot.get().map_or(aim, |old| old.min(aim)))));
    }

    /// The octets that the data is held to for a fold that waits, where one waits.
    pub(crate) fn data_aim() -> Option<u64> {
        AIM.with(Cell::get)
    }

    /// A publication of the fold went, so the data goes back to its bound.
    pub(crate) fn clear_data_aim() {
        AIM.with(|slot| slot.set(None));
    }
}

/// The measures that a test fails or gives, keyed by the directory of the store.
#[cfg(test)]
pub(crate) mod hook {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use super::Unmeasured;

    static FAILED: Mutex<Vec<(PathBuf, &'static str)>> = Mutex::new(Vec::new());
    static FREE: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());
    /// The stores whose batches SQLite refuses for a full mount, until [`clear`]: their writer's
    /// `max_page_count` is held at the pages that they have.
    static FILLED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Make SQLite refuse each batch of the store at `file` that needs a new page, from inside its
    /// transaction, as a full mount does, until [`unfill`].
    pub(crate) fn fill(file: &Path) {
        FILLED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(file.to_path_buf());
    }

    pub(crate) fn unfill(file: &Path) {
        FILLED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|filled| filled != file);
    }

    /// Before a batch: hold `max_page_count` at the pages of a filled store, or set it free again.
    pub(crate) fn before_a_batch(connection: &rusqlite::Connection) {
        let Some(file) = connection.path().map(Path::new) else {
            return;
        };
        let filled = FILLED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|filled| filled == file);
        let most: i64 = match filled {
            true => connection
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .unwrap_or(1),
            false => 0xffff_fffe,
        };
        let _ = connection.query_row(&format!("PRAGMA max_page_count = {most}"), [], |_| Ok(()));
    }

    /// Fail the call `call` of each measure of the store in `directory`, until [`clear`].
    pub(crate) fn fail_call(directory: &Path, call: &'static str) {
        FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((directory.to_path_buf(), call));
    }

    /// Give the mount of the store in `directory` this many free octets, until [`clear`].
    pub(crate) fn give_free(directory: &Path, free: u64) {
        FREE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((directory.to_path_buf(), free));
    }

    pub(crate) fn clear(directory: &Path) {
        FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(armed, _)| armed != directory);
        FREE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(armed, _)| armed != directory);
    }

    pub(crate) fn fail(call: &'static str, directory: &Path) -> Result<(), Unmeasured> {
        let failed = FAILED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|(armed, armed_call)| armed == directory && *armed_call == call);
        match failed {
            true => Err(Unmeasured {
                call,
                problem: String::from("a test fails this call"),
            }),
            false => Ok(()),
        }
    }

    pub(super) fn free(directory: &Path) -> Option<u64> {
        FREE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .find(|(armed, _)| armed == directory)
            .map(|(_, free)| *free)
    }

    static TAKEN: Mutex<Vec<(PathBuf, u64)>> = Mutex::new(Vec::new());

    /// Count `taken` octets more in each measure of the store in `directory`, as files that the
    /// test does not write would take, until [`untake`].
    pub(crate) fn give_taken(directory: &Path, taken: u64) {
        untake(directory);
        TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((directory.to_path_buf(), taken));
    }

    pub(crate) fn untake(directory: &Path) {
        TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(armed, _)| armed != directory);
    }

    pub(super) fn taken(directory: &Path) -> u64 {
        TAKEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(armed, _)| armed == directory)
            .map_or(0, |(_, taken)| *taken)
    }
}

/// Outside the tests nothing fails a measure.
#[cfg(not(test))]
pub(crate) mod hook {
    use std::path::Path;

    use super::Unmeasured;

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the same shape as the hook of the tests, which can fail"
    )]
    pub(crate) fn fail(_: &'static str, _: &Path) -> Result<(), Unmeasured> {
        Ok(())
    }

    pub(super) fn free(_: &Path) -> Option<u64> {
        None
    }

    pub(super) fn taken(_: &Path) -> u64 {
        0
    }
}

/// The steps of the writes that give room back, on the writer's thread: each step of the prune, the
/// cut of the lists and the prune of the hourly buckets is admitted on its own, with a measure
/// before it, where its store is in memory.
pub(crate) mod steps {
    use std::cell::RefCell;
    use std::path::Path;
    use std::sync::Arc;

    use rusqlite::Connection;

    use super::super::mount::Held;
    use super::{Admission, Kind, check, reserve};

    thread_local! {
        static HELD: RefCell<Option<Arc<Held>>> = const { RefCell::new(None) };
    }

    /// The held directory of this thread's writer, where its store is in memory.
    pub(crate) fn hold(held: Option<Arc<Held>>) {
        HELD.with(|slot| *slot.borrow_mut() = held);
    }

    /// Whether a step that gives room back, of one reserve at most, may run now: on the disk
    /// always; in memory only where no reader holds the log, so the frames of the step go back
    /// at its checkpoint, and where the measure leaves the step its reserve.
    pub(crate) fn may_run(connection: &Connection, path: &Path) -> bool {
        may_run_with(connection, path, None)
    }

    /// [`may_run`] for a step whose bound is `bound`, where it is known.
    pub(crate) fn may_run_with(connection: &Connection, path: &Path, bound: Option<u64>) -> bool {
        HELD.with(|slot| match slot.borrow().as_deref() {
            None => true,
            Some(held) => {
                !super::super::room::held_now(connection, path)
                    && check(
                        held,
                        connection,
                        bound.unwrap_or_else(|| reserve(held.room())),
                        Kind::Frees,
                    ) == Admission::Admitted
            }
        })
    }

    /// Whether a chunk of the give-back of free pages, of one reserve at most, may move pages
    /// now. On the disk where no reader holds the log, as before. In memory only
    /// where a checkpoint just cut the log, so the room that the steps before gave back is in the
    /// file and not in a log that a failed checkpoint left, and where a fresh measure leaves the
    /// chunk its reserve.
    pub(crate) fn may_move_pages(connection: &Connection, path: &Path) -> bool {
        HELD.with(|slot| match slot.borrow().as_deref() {
            None => !super::super::room::held_now(connection, path),
            Some(held) => {
                matches!(
                    super::super::room::checkpoint_now(connection, path),
                    super::super::room::Checkpointed::Truncated
                ) && check(held, connection, reserve(held.room()), Kind::Frees)
                    == Admission::Admitted
            }
        })
    }

    /// Whether this thread's writer has a store in memory.
    pub(crate) fn in_memory() -> bool {
        HELD.with(|slot| slot.borrow().is_some())
    }
}
