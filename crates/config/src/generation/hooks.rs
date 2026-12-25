//! The hooks of the tests of the generation store: the faults of a listing and of a discard, an
//! entry or a store that goes in the middle of a listing, and the step of a test right before the
//! rename of the pointer. Only a test of this crate builds it, and `generation.rs` holds the
//! fallbacks of every other build, which give what the store does alone.

use std::cell::{Cell, RefCell};
use std::path::Path;

use settings::error::ConfigError;

thread_local! {
    /// Set by a test so that the metadata of each revision at or below it does not read in a
    /// strict listing of the revisions of this thread, as an entry that the disk cannot read.
    pub(crate) static FAIL_LISTING: Cell<Option<u64>> = const { Cell::new(None) };
    /// Set by a test so that a listing of this thread deletes the directory of this revision after
    /// it read its name and before it reads its metadata, as a prune that runs beside it does.
    pub(crate) static VANISH_LISTING: Cell<Option<u64>> = const { Cell::new(None) };
    /// Set by a test so that a listing of this thread deletes the whole store when it reaches the
    /// name of this revision, after the store was opened.
    pub(crate) static VANISH_STORE: Cell<Option<u64>> = const { Cell::new(None) };
}

/// A hook that a test runs with the revision that a pointer is about to name.
pub(crate) type PointerHook = Box<dyn FnMut(u64)>;

thread_local! {
    /// Run by an activate of this thread right before the rename of the pointer, with the revision
    /// that it points at, so a test reads what is on the disk before the flip.
    pub(crate) static BEFORE_POINTER: RefCell<Option<PointerHook>> = RefCell::new(None);
    /// Set, the next [`super::Generations::discard`] of this thread fails before it renames
    /// anything.
    pub(crate) static FAIL_DISCARD: Cell<bool> = const { Cell::new(false) };
    /// Set, the next [`super::Generations::discard`] of this thread fails at the deletion, after
    /// the rename and the flush.
    pub(crate) static FAIL_DISCARD_REMOVAL: Cell<bool> = const { Cell::new(false) };
    /// The flushes of the store by the discards of this thread, where a test follows them.
    pub(super) static DISCARD_SYNCS: RefCell<Option<Syncs>> = const { RefCell::new(None) };
}

/// A listing hook of this thread, set while this lives and cleared when it drops, a panic included,
/// so a test that fails cannot leave the hook to the next test of the thread.
pub(crate) struct ListingHook(&'static std::thread::LocalKey<Cell<Option<u64>>>);

impl ListingHook {
    pub(crate) fn set(
        hook: &'static std::thread::LocalKey<Cell<Option<u64>>>,
        revision: u64,
    ) -> Self {
        hook.with(|cell| cell.set(Some(revision)));
        Self(hook)
    }
}

impl Drop for ListingHook {
    fn drop(&mut self) {
        self.0.with(|cell| cell.set(None));
    }
}

/// Run the step of [`BEFORE_POINTER`] with `revision`, where a test set one.
pub(super) fn before_pointer(revision: tadoru_core::Revision) {
    BEFORE_POINTER.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(revision.value());
        }
    });
}

/// The error of the rename of the generation at `path` aside, where a test asked for the next
/// discard to fail ([`FAIL_DISCARD`]).
pub(super) fn discard_fails(path: &Path) -> Option<ConfigError> {
    FAIL_DISCARD.with(|fail| fail.replace(false)).then(|| {
        ConfigError::unwritable(path, &std::io::Error::other("the rename fails, for a test"))
    })
}

/// What a test follows of the flushes of a discard ([`DISCARD_SYNCS`]).
#[derive(Default)]
pub(super) struct Syncs {
    /// How many of the next flushes fail.
    pub(super) fails: usize,
    /// The names in the store at the last flush that worked, which are the ones that a power cut
    /// leaves.
    pub(super) durable: Vec<std::ffi::OsString>,
}

/// The error of the flush of the store at `root` in a discard, where a test asked for one to fail.
pub(super) fn discard_sync_fails(root: &Path) -> Option<ConfigError> {
    DISCARD_SYNCS.with_borrow_mut(|syncs| {
        let syncs = syncs.as_mut()?;
        if syncs.fails > 0 {
            syncs.fails -= 1;
            return Some(ConfigError::unwritable(
                root,
                &std::io::Error::other("the flush fails, for a test"),
            ));
        }
        syncs.durable = std::fs::read_dir(root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        None
    })
}

/// The error of the deletion of a generation moved aside, where a test asked for the next one to
/// fail ([`FAIL_DISCARD_REMOVAL`]).
pub(super) fn removal_fails() -> Option<std::io::Error> {
    FAIL_DISCARD_REMOVAL
        .with(|fail| fail.replace(false))
        .then(|| std::io::Error::other("the deletion fails, for a test"))
}

/// Delete the directory of `entry`, or the whole store at `root`, where a test asked for it at
/// `revision` ([`VANISH_LISTING`], [`VANISH_STORE`]), as a prune that runs beside the listing does.
pub(super) fn vanish(revision: u64, entry: &std::fs::DirEntry, root: &Path) {
    if VANISH_LISTING.with(Cell::get) == Some(revision) {
        let _ = std::fs::remove_dir_all(entry.path());
    }
    if VANISH_STORE.with(Cell::get) == Some(revision) {
        let _ = std::fs::remove_dir_all(root);
    }
}

/// The error of the read of the metadata of the entry of `revision`, where a test asked for each
/// revision at or below one to fail ([`FAIL_LISTING`]).
pub(super) fn listing_fails(revision: u64) -> Option<std::io::Error> {
    FAIL_LISTING
        .with(Cell::get)
        .is_some_and(|at| revision <= at)
        .then(|| std::io::Error::other("an entry that does not read, for a test"))
}
