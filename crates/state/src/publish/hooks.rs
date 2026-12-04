//! The hooks of the tests of the publication: a record of each act of the steps, a sync that fails,
//! and a stop after an act, as a crash leaves the disk.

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
        };
    });
}

/// The acts since the last [`set`], or the last call, and a new record.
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
