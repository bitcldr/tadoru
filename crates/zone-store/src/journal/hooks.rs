//! The hooks of the journal of a zone, which only a test build and a debug build with the feature
//! `test-support` hold. A build without them has the fallbacks of `journal.rs`, which fail nothing.
//!
//! A test of this crate or of another one can fail, tear or cut short the next append of its
//! thread, fail the sync of that append, and fail the next new journal, as a disk does, which no
//! test can make a disk do. A test can also create a journal in place and read every record of
//! one, make a step of the file side of a prune fail, run a hook at the points of a prune and of a
//! cut, and count the copies of a prune and the octets that it reads under the lock of the
//! applier.

use std::cell::{Cell, RefCell};
use std::path::Path;

use zone::ZoneId;
use zone::journal::{End, Header};

use super::{FILE, Journal, JournalFileError};

/// What a test runs once at a point, with the path of the journal.
type Seam = RefCell<Option<Box<dyn FnOnce(&Path)>>>;

thread_local! {
    /// Set by a test to make the next append of this thread fail as a write to the disk fails,
    /// which no test can make the disk do.
    pub static FAIL_NEXT_APPEND: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the sync of the next append of this thread fail, after its write.
    pub static FAIL_NEXT_SYNC: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next sync of a journal that this thread holds open to read fail.
    pub static FAIL_NEXT_HELD_SYNC: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next append of this thread write half of its frames, synced,
    /// and then fail as a write to the disk fails.
    pub static TEAR_NEXT_APPEND: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make the next failed append of this thread leave what it wrote, as a
    /// crash right after the failure leaves it, with no cut back to the last whole transaction.
    pub static KEEP_NEXT_TAIL: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to make one call of a take-back of this thread fail: 0 for the next call. Each
    /// take-back makes three, the two lengths and the sync.
    pub static RETRACT_FAILS_AT: Cell<Option<usize>> = const { Cell::new(None) };
    /// Set by a test to make the next open of a journal of this thread not find its directory again,
    /// after the journal opened.
    pub static DIRECTORY_IS_GONE: Cell<bool> = const { Cell::new(false) };
    /// Set by a test to run once before a writer reads its journal again after an append.
    pub static BEFORE_READ_AGAIN: Seam = const { RefCell::new(None) };
    /// Set by a test to make the next new journal of this thread fail at the write of its header.
    static FAIL_NEXT_NEW: Cell<bool> = const { Cell::new(false) };
}

/// The error of the directory of a journal that just opened, where a test asked for it, once.
pub(super) fn directory_is_there() -> std::io::Result<()> {
    match DIRECTORY_IS_GONE.replace(false) {
        true => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        false => Ok(()),
    }
}

/// Run what a test asked for before the next look at the journal at `path` after an append, once.
pub(super) fn before_read_again(path: &Path) {
    if let Some(run) = BEFORE_READ_AGAIN.with(|hook| hook.borrow_mut().take()) {
        run(path);
    }
}

/// The error of this call of a take-back, where a test asked it to fail, once.
pub(super) fn retract_fails() -> std::io::Result<()> {
    match RETRACT_FAILS_AT.with(Cell::get) {
        None => Ok(()),
        Some(0) => {
            RETRACT_FAILS_AT.with(|at| at.set(None));
            Err(std::io::Error::other("a take-back that fails for a test"))
        }
        Some(calls) => {
            RETRACT_FAILS_AT.with(|at| at.set(Some(calls - 1)));
            Ok(())
        }
    }
}

/// Whether a test asked the next append to fail, once.
pub(super) fn append_fails() -> bool {
    FAIL_NEXT_APPEND.with(|fail| fail.replace(false))
}

/// Whether a test asked the next append to tear, once.
pub(super) fn append_tears() -> bool {
    TEAR_NEXT_APPEND.with(|tear| tear.replace(false))
}

/// Whether a test asked the sync of the next append to fail, once.
pub(super) fn sync_fails() -> bool {
    FAIL_NEXT_SYNC.with(|fail| fail.replace(false))
}

/// The error of the sync of a journal held open to read, where a test asked for it, once.
pub(super) fn held_sync_fails() -> std::io::Result<()> {
    match FAIL_NEXT_HELD_SYNC.replace(false) {
        true => Err(std::io::Error::other("a sync that fails for a test")),
        false => Ok(()),
    }
}

/// Whether a test asked the next failed append to keep its tail, once.
pub(super) fn keeps_the_tail() -> bool {
    KEEP_NEXT_TAIL.with(|keep| keep.replace(false))
}

/// Whether a test asked the next new journal to fail, once.
pub(super) fn new_journal_fails() -> bool {
    FAIL_NEXT_NEW.with(|fail| fail.replace(false))
}

/// Make the next new journal of this thread fail at the write of its header, as a full disk does,
/// for a test of the binary, which cannot fill a disk: the step 1 of the order of a new journal
/// that records nothing.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
pub fn fail_next_new_journal_for_tests() {
    FAIL_NEXT_NEW.with(|fail| fail.set(true));
}

impl Journal {
    /// Create the journal of the zone that `header` names in place, for a test. The applier writes
    /// `updates.jnl.new` and moves it into place instead (`Journal::write_new`, `Journal::place`).
    /// The file goes in the directory of the zone under `zones`, which is `STATE_ROOT/zones`. Each
    /// of the two directories, made or found, gets the mode of a directory of this server, and the
    /// directory above it is synced. Something other than a directory in their place is an error,
    /// and keeps its mode. The file, the directory of the zone and `zones` are synced before this
    /// returns, so the first update that the zone answers never sits in a file whose name the disk
    /// did not keep. An existing journal is an error, because only the start makes one again. A
    /// create that fails takes its file away again where it can. Only tests call it, the tests of
    /// `config` among them, across the crate line that the feature `test-support` opens.
    pub fn create(zones: &Path, header: &Header) -> Result<Self, JournalFileError> {
        Self::create_named(zones, header, FILE)
    }

    /// [`Journal::open`], with the reading that keeps every record, for a test that takes records.
    /// A test that takes the records of a journal reads them here, so a reader of `open` that takes
    /// less does not change it.
    pub fn open_reading(
        zones: &Path,
        zone: &ZoneId,
    ) -> Result<(Self, zone::journal::Reading), JournalFileError> {
        fn ends(reading: &zone::journal::Reading) -> (&Header, u64, &End) {
            let last = reading.transactions.last();
            let sequence =
                last.map_or(reading.header.base, |(transaction, _)| transaction.sequence);
            (&reading.header, sequence, &reading.end)
        }
        Self::opened(
            zones,
            zone,
            super::open_held(zones, zone)?,
            zone::journal::read,
            ends,
        )
    }
}

/// Where a test makes the file side of a prune fail, which no test can make the disk do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// The sync of the copy as it is made.
    CopySync,
    /// An append of a delta to the copy.
    Append,
    /// The sync of the copy and its directory before the rename.
    SyncBeforeRename,
    /// The rename.
    Rename,
    /// The sync of the directory after the rename.
    SyncAfterRename,
}

/// What a test runs on a file of a prune or of a cut, at its path.
pub type OnFile = Box<dyn FnOnce(&Path)>;

thread_local! {
    /// Set by a test to make the file side of the next prune of this thread fail at one step.
    pub static FAIL_AT: Cell<Option<Fail>> = const { Cell::new(None) };
    /// Set by a test to run once in the middle of the next copy of this thread, after it read the
    /// journal, as a copy that takes long.
    pub static DURING_COPY: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
    /// Set by a test to run once in the next delta of this thread, after it measured the file.
    pub(crate) static DURING_DELTA: RefCell<Option<Box<dyn FnOnce()>>> =
        const { RefCell::new(None) };
    /// How many copies this thread began, for a test that counts the reads of a journal.
    pub static MADE: Cell<usize> = const { Cell::new(0) };
    /// Set by a test to run once on the renamed journal, before the check of it reads it.
    pub static AFTER_RENAME: RefCell<Option<OnFile>> = const { RefCell::new(None) };
    /// Set by a test to run once on the renamed journal, after the check of it opened it and before
    /// it looks at the open file and at the name.
    pub static AFTER_RENAMED_OPEN: RefCell<Option<OnFile>> = const { RefCell::new(None) };
    /// Set by a test to run once on the copy, before the check of the copy with this index reads
    /// it: 0 for the first check, which reads it whole.
    pub static BEFORE_CHECK: RefCell<Option<(usize, OnFile)>> = const { RefCell::new(None) };
    /// Whether this thread holds the lock of the applier for a prune now, which the prune sets.
    pub static LOCKED: Cell<bool> = const { Cell::new(false) };
    /// The octets of frames that the readers of this file read while this thread held the lock
    /// of the applier for a prune: the delta, the append and the check of the copy.
    pub static READ_UNDER_LOCK: Cell<u64> = const { Cell::new(0) };
    /// Set by a test to run once on the copy of a cut after its sync, before it is read back.
    pub(crate) static AFTER_COPY: RefCell<Option<OnFile>> = const { RefCell::new(None) };
}

/// A prune began a copy of a journal.
pub(super) fn made_a_copy() {
    MADE.with(|made| made.set(made.get() + 1));
}

/// A copy of a prune read the journal: the hook of a test runs, once.
pub(super) fn during_copy() {
    if let Some(during) = DURING_COPY.with(|hook| hook.borrow_mut().take()) {
        during();
    }
}

/// A delta of a prune measured the file: the hook of a test runs, once.
pub(super) fn during_delta() {
    if let Some(during) = DURING_DELTA.with(|hook| hook.borrow_mut().take()) {
        during();
    }
}

/// The error of the step `step` of a prune, where a test asked it to fail, which takes the
/// request: the error of `doing` at `path`.
pub(super) fn failure(step: Fail, path: &Path, doing: &'static str) -> Option<JournalFileError> {
    FAIL_AT.with(|fail| {
        if fail.get() == Some(step) {
            fail.set(None);
            Some(super::io(
                path,
                doing,
                std::io::Error::other("a step that fails for a test"),
            ))
        } else {
            None
        }
    })
}

/// Count the octets that `octets` gives of frames read, where the lock of the applier is held.
pub(super) fn note_read(octets: impl FnOnce() -> u64) {
    if LOCKED.with(Cell::get) {
        READ_UNDER_LOCK.with(|read| read.set(read.get() + octets()));
    }
}

/// The check of the copy at `path` with the index `checks` comes next: the hook of a test for that
/// index runs, once.
pub(super) fn before_check(checks: &usize, path: &Path) {
    if let Some(before) = BEFORE_CHECK.with(|hook| {
        let mut hook = hook.borrow_mut();
        match hook.as_ref() {
            Some((at, _)) if at == checks => hook.take().map(|(_, before)| before),
            _ => None,
        }
    }) {
        before(path);
    }
}

/// The renamed journal at `path` is about to be read by its check: the hook of a test runs, once.
pub(super) fn after_rename(path: &Path) {
    if let Some(after) = AFTER_RENAME.with(|hook| hook.borrow_mut().take()) {
        after(path);
    }
}

/// The check opened the renamed journal at `path`: the hook of a test runs, once.
pub(super) fn after_renamed_open(path: &Path) {
    if let Some(after) = AFTER_RENAMED_OPEN.with(|hook| hook.borrow_mut().take()) {
        after(path);
    }
}

/// The copy of a cut at `path` is synced and not read back: the hook of a test runs, once.
pub(super) fn after_copy(path: &Path) {
    if let Some(after) = AFTER_COPY.with(|hook| hook.borrow_mut().take()) {
        after(path);
    }
}
