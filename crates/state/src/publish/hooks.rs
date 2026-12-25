//! The hooks of the tests of the publication: a record of each act of the steps, a sync that fails,
//! and a stop after an act, as a crash leaves the disk. Only a test build and a debug build with
//! the feature `test-support` hold them. A build without them has the fallbacks of `publish.rs`,
//! which fail nothing and stop nothing.

use std::cell::RefCell;
use std::path::Path;

use super::{Event, PublishError};

/// What a test asks of the steps that run on its thread.
#[derive(Default)]
struct Hook {
    /// Each act, in order, a sync when it starts.
    acts: Vec<Event>,
    /// The sync that fails, once, with no sync run.
    fail: Option<Event>,
    /// The act after which the steps stop, once.
    stop: Option<Event>,
    /// Whether the next change of a mode fails, once.
    narrowing: bool,
    /// Whether the next read of a marker for a restore fails, once.
    meeting: bool,
}

thread_local! {
    static HOOK: RefCell<Hook> = RefCell::new(Hook::default());
}

/// The words of the error of a sync that a test fails.
pub(super) const FAILED: &str = "the test fails this sync";

/// The words of the error of a stop that a test asks for.
pub(crate) const STOPPED: &str = "the test stops the publication here";

/// Fail the sync `event` once, and stop after the act `stop` once, on this thread. The record of
/// the acts starts again.
pub(crate) fn set(fail: Option<Event>, stop: Option<Event>) {
    HOOK.with(|hook| {
        *hook.borrow_mut() = Hook {
            acts: Vec::new(),
            fail,
            stop,
            narrowing: false,
            meeting: false,
        };
    });
}

/// The words of the error of a change of a mode that a test fails.
pub(super) const NARROWING_FAILED: &str = "the test fails this change of a mode";

/// Fail the next change of a mode on this thread once, as a file of another owner fails it. The
/// record of the acts stays.
#[cfg(test)]
pub(super) fn fail_narrowing() {
    HOOK.with(|hook| hook.borrow_mut().narrowing = true);
}

/// The start of a change of the mode of `path`: it fails where the test asks.
pub(super) fn narrowing(path: &Path) -> Result<(), PublishError> {
    HOOK.with(|hook| {
        let mut hook = hook.borrow_mut();
        match std::mem::take(&mut hook.narrowing) {
            true => Err(super::disk(
                "narrowing the mode before the move aside",
                path,
                std::io::Error::other(NARROWING_FAILED),
            )),
            false => Ok(()),
        }
    })
}

/// The words of the error of a read of a marker that a test fails.
const MEETING_FAILED: &str = "the test fails this read of the marker";

/// Fail the next read of the marker of a publication for a restore on this thread once.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn fail_next_meeting() {
    HOOK.with(|hook| hook.borrow_mut().meeting = true);
}

/// The start of a read of the marker in `root` for a restore: it fails where the test asks.
pub(super) fn meeting(root: &Path) -> Result<(), PublishError> {
    match HOOK.with(|hook| std::mem::take(&mut hook.borrow_mut().meeting)) {
        true => Err(super::disk(
            "reading",
            &root.join(super::MARKER),
            std::io::Error::other(MEETING_FAILED),
        )),
        false => Ok(()),
    }
}

/// The acts since the last [`set`], or the last call, and a new record.
#[cfg(test)]
pub(crate) fn acts() -> Vec<Event> {
    HOOK.with(|hook| std::mem::take(&mut hook.borrow_mut().acts))
}

/// The start of the sync `event`: it goes in the record, and fails where the test asks.
pub(super) fn syncing(event: Event, path: &Path) -> Result<(), PublishError> {
    HOOK.with(|hook| {
        let mut hook = hook.borrow_mut();
        hook.acts.push(event);
        match hook.fail == Some(event) {
            true => {
                hook.fail = None;
                Err(super::disk("syncing", path, std::io::Error::other(FAILED)))
            }
            false => Ok(()),
        }
    })
}

/// The end of the act `event`: an act that is no sync goes in the record, and the steps stop where
/// the test asks.
pub(super) fn reached(event: Event) -> Result<(), PublishError> {
    HOOK.with(|hook| {
        let mut hook = hook.borrow_mut();
        if !synced(event) {
            hook.acts.push(event);
        }
        match hook.stop == Some(event) {
            true => {
                hook.stop = None;
                Err(super::disk(
                    "stopping",
                    Path::new(""),
                    std::io::Error::other(STOPPED),
                ))
            }
            false => Ok(()),
        }
    })
}

/// Whether `event` is a sync, which [`syncing`] records.
fn synced(event: Event) -> bool {
    matches!(
        event,
        Event::SyncedNew
            | Event::SyncedMarker
            | Event::SyncedPlaced
            | Event::SyncedMoves
            | Event::SyncedRename
            | Event::SyncedDelete
            | Event::SyncedCleared
    )
}

/// Stop the next publication of this thread once, right after it moves the old file aside, as a
/// crash stops it there: for the tests of the binary that finish such a publication.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn stop_after_the_move_of_the_file() {
    set(None, Some(Event::MovedFile));
}

/// Stop the next publication of this thread once, right after it placed its marker and before its
/// first move, as a crash stops it there: for the tests of the binary that finish such a
/// publication.
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn stop_after_the_marker() {
    set(None, Some(Event::SyncedPlaced));
}

/// The acts of a publication, in their order, after each of which [`stop_after_act`] stops it.
#[cfg(all(debug_assertions, feature = "test-support"))]
const ACTS: [Event; 14] = [
    Event::SyncedNew,
    Event::WroteMarker,
    Event::SyncedMarker,
    Event::PlacedMarker,
    Event::SyncedPlaced,
    Event::MovedWal,
    Event::MovedShm,
    Event::MovedJournal,
    Event::MovedFile,
    Event::SyncedMoves,
    Event::Renamed,
    Event::SyncedRename,
    Event::DeletedMarker,
    Event::SyncedDelete,
];

/// How many acts a publication has, for [`stop_after_act`].
#[cfg(all(debug_assertions, feature = "test-support"))]
pub const ACTS_OF_A_PUBLICATION: usize = ACTS.len();

/// Stop the next publication of this thread once, right after its act `act`, counted from 0 in
/// the order of the steps, as a crash stops it there: for the tests of the binary that look at the
/// disk that each crash leaves. The first act, 0, is the sync of the new file, before any marker.
/// An act that a publication skips, such as the move of a side file that does not stand, stops
/// nothing.
///
/// # Panics
///
/// Where `act` is not below [`ACTS_OF_A_PUBLICATION`].
#[cfg(all(debug_assertions, feature = "test-support"))]
pub fn stop_after_act(act: usize) {
    set(None, Some(ACTS[act]));
}
