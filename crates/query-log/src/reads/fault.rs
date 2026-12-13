//! The public form of a read of the log or of the stats that failed inside: a file that did not
//! read or open, a month file that did not list, or a read that ended with no answer. It holds the
//! inner error of a private module, and gives only its kind and its text, so a caller outside the
//! crate names no type of the files of the store.

use crate::durable::DurableError;
use crate::rollup::MonthError;
use crate::segment::SegmentError;

/// The reason of a month file that a close keeps while a backup holds the month files, as the
/// close gives it. A test holds the two texts the same.
pub(super) const BACKUP_HOLDS: &str = "a backup holds the month files";

/// A read that failed inside the store. Its text is the text of the inner error, which names a
/// path of the store and holds no value of a row.
#[derive(Debug, thiserror::Error)]
#[error("{inner}")]
pub struct Fault {
    inner: Inner,
}

/// What a [`Fault`] is, for a caller that answers by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// A read, an open or a list of a file failed, or the store takes no step until a restart.
    Io,
    /// A file of the store does not hold together, or holds frames that this build cannot
    /// read: the read fails again until the file changes.
    Damaged,
    /// The account of the store, the file system or the quota of the store had no room.
    NoRoom,
    /// A backup holds the lock that the step needs: the read can go again once it ends.
    Busy,
    /// The read ended with no answer, as its thread panicked, or the writes of the log stopped
    /// while a job of a redaction held the reads or before the run had its ids: no step of the
    /// run ends the job or gives the ids any more.
    Ended,
}

/// The inner error of a fault.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Inner {
    #[error(transparent)]
    Segment(SegmentError),
    #[error(transparent)]
    Durable(DurableError),
    #[error(transparent)]
    Month(MonthError),
    #[error("the read ended with no answer")]
    Ended,
}

impl Fault {
    /// The kind of the fault.
    #[must_use]
    pub fn kind(&self) -> FaultKind {
        match &self.inner {
            Inner::Segment(error) => segment_kind(error),
            Inner::Durable(error) => durable_kind(error),
            Inner::Month(error) => match error {
                MonthError::Durable(error) => durable_kind(error),
                MonthError::NoRoom { .. } => FaultKind::NoRoom,
                MonthError::Read(error) => segment_kind(error),
                MonthError::Unwritable(_) | MonthError::Broken(_) => FaultKind::Damaged,
                // A month file is kept for a backup that holds the month files, or for frames
                // that this build cannot write past, which stay until the file changes.
                MonthError::Kept(_, why) if *why == BACKUP_HOLDS => FaultKind::Busy,
                MonthError::Kept(..) => FaultKind::Damaged,
                // The open or the lock of the hold of the backups failed: no backup holds it.
                MonthError::Backups(_) => FaultKind::Io,
            },
            Inner::Ended => FaultKind::Ended,
        }
    }

    /// A read whose thread gave no answer.
    pub(crate) const fn ended() -> Self {
        Self {
            inner: Inner::Ended,
        }
    }

    /// The inner error, for the code of the crate that answers by it.
    #[cfg_attr(
        not(any(test, feature = "bench-internals")),
        expect(
            dead_code,
            reason = "the stats read frames through it, and no way leads to them yet"
        )
    )]
    pub(crate) const fn inner(&self) -> &Inner {
        &self.inner
    }
}

fn segment_kind(error: &SegmentError) -> FaultKind {
    match error {
        SegmentError::Durable(error) => durable_kind(error),
        SegmentError::Unwritable(_) | SegmentError::Broken(_) | SegmentError::Trailer { .. } => {
            FaultKind::Damaged
        }
        SegmentError::BackupsHold(_) => FaultKind::Busy,
        SegmentError::Store(_) | SegmentError::Read { .. } | SegmentError::Clock(_) => {
            FaultKind::Io
        }
    }
}

fn durable_kind(error: &DurableError) -> FaultKind {
    let full = |source: &std::io::Error| {
        source.raw_os_error().is_some_and(|code| {
            code == rustix::io::Errno::NOSPC.raw_os_error()
                || code == rustix::io::Errno::DQUOT.raw_os_error()
        })
    };
    match error {
        DurableError::NoRoom { .. } => FaultKind::NoRoom,
        DurableError::Failed { source, .. } if full(source) => FaultKind::NoRoom,
        _ => FaultKind::Io,
    }
}

impl From<SegmentError> for Fault {
    fn from(error: SegmentError) -> Self {
        Self {
            inner: Inner::Segment(error),
        }
    }
}

impl From<DurableError> for Fault {
    fn from(error: DurableError) -> Self {
        Self {
            inner: Inner::Durable(error),
        }
    }
}

impl From<MonthError> for Fault {
    fn from(error: MonthError) -> Self {
        Self {
            inner: Inner::Month(error),
        }
    }
}
