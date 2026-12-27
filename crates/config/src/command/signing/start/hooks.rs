//! A read of a signed version that fails for a test, which no test can make a disk do.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;

use zone::signed_file::SignedFileError;
use zone_store::signed_zones::{SignedUnread, Which};

thread_local! {
    /// The version whose header does not read on this thread.
    pub(in crate::command::signing) static UNREAD: Cell<Option<Which>> = const { Cell::new(None) };
}

/// What a test does once, right before the first read of a version by a start.
pub(in crate::command::signing) type AtRead = Box<dyn FnOnce()>;

thread_local! {
    /// Run once by the next read of a version on this thread. The start has the row of the zone by then.
    pub(in crate::command::signing) static AT_READ: RefCell<Option<AtRead>> = const { RefCell::new(None) };
}

/// The error of the read of `which`, where a test asked for one.
pub(super) fn unread(which: Which) -> Option<SignedUnread> {
    if let Some(run) = AT_READ.take() {
        run();
    }
    (UNREAD.with(Cell::get) == Some(which)).then(|| SignedUnread::File {
        path: PathBuf::from(which.name()),
        source: SignedFileError::Io(std::io::Error::from_raw_os_error(5)),
    })
}

thread_local! {
    /// The records that a start on this thread reads at most, where a test set it.
    pub(in crate::command::signing) static READ_ROOM: Cell<Option<u64>> = const { Cell::new(None) };
}

/// The records of signed versions that one start reads at most.
pub(super) fn read_room() -> u64 {
    READ_ROOM
        .with(Cell::get)
        .unwrap_or(zone::MAX_SET_RECORDS as u64)
}
