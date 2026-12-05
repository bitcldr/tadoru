//! What the writer of the query log checks of the room of a store in memory before a write: the
//! parts of its sink apart from its connection, so that a fold can check its room while the writer
//! lends the connection to it.

use rusqlite::Connection;

use crate::error::StoreError;
use crate::fold::{HourFold, fold_bound};
use crate::{FILE, Stage, admit, live_bytes, mount, pragma_number};

/// The pages past the lack by which a refused publication holds the data lower. The part of the
/// measure that is not data, such as a free page that stays in the file, a frame of the log or a
/// block of the file system, can grow by a page or two before the next publication. With no slack,
/// a publication after a refusal fits by less than a page, and such a page refuses it again.
const FOLD_SLACK_PAGES: u64 = 4;

/// The parts of the sink of the writer that its checks of the room read, apart from its
/// connection, so that a check can run while the connection is lent out mutably to a piece of work.
#[derive(Clone, Copy)]
pub(crate) struct Checks<'s> {
    pub(crate) memory: Option<&'s mount::Held>,
    pub(crate) stage: &'s Stage,
    pub(crate) refused: &'s std::cell::Cell<bool>,
}

impl Checks<'_> {
    /// Whether a write that grows the store by `bound` may go now. On the disk it may. In memory
    /// the measure decides, and keeps why it may not. The error is `Some` for a measure that
    /// failed, and `None` for a store with no room.
    pub(crate) fn admits(
        self,
        connection: &Connection,
        bound: u64,
    ) -> Result<(), Option<StoreError>> {
        let Some(held) = self.memory else {
            return Ok(());
        };
        match admit::check(held, connection, bound, admit::Kind::Grows) {
            admit::Admission::Admitted => Ok(()),
            admit::Admission::Full(full) => {
                self.refused.set(true);
                self.stage.stall(Some(admit::Stall::Full(full)));
                Err(None)
            }
            admit::Admission::Unmeasured(unmeasured) => {
                let error = StoreError::Failed {
                    operation: "measuring the room of the query log in memory",
                    problem: unmeasured.to_string(),
                };
                self.refused.set(true);
                self.stage.stall(Some(admit::Stall::Unmeasured(unmeasured)));
                Err(Some(error))
            }
        }
    }

    /// Whether a store in memory has room for the publication of `folds`, a fold of the writer:
    /// its bound, with the rows that it deletes, as a write that grows. On the
    /// disk it has.
    pub(crate) fn fold_room(
        self,
        connection: &Connection,
        folds: &[HourFold],
    ) -> Result<(), StoreError> {
        if self.memory.is_none() {
            return Ok(());
        }
        let bound = fold_bound(connection, folds)?;
        match self.admits(connection, bound) {
            // The lower aim for the data stays until the publication commits.
            Ok(()) => Ok(()),
            Err(error) => {
                if let Some(held) = self.memory {
                    aim_for_a_fold(connection, held, bound);
                }
                Err(error.unwrap_or(StoreError::Failed {
                    operation: "folding the query log",
                    problem: String::from("the query log in memory has no room for this fold now"),
                }))
            }
        }
    }
}

/// In memory, where the room refused a publication of the fold whose bound is `bound`: the data is
/// held lower by what the room lacked and [`FOLD_SLACK_PAGES`] more, so the prune frees it, the
/// oldest rows a little sooner, and the next publication fits. The statistics keep up at every
/// room.
pub(crate) fn aim_for_a_fold(connection: &Connection, held: &mount::Held, bound: u64) {
    let Ok(measure) = admit::measure(held, connection) else {
        return;
    };
    let room = held.room();
    let left = room
        .bytes()
        .saturating_sub(admit::reserve(room))
        .saturating_sub(measure.taken);
    let lacking = bound.saturating_sub(left);
    if lacking > 0 {
        let data = live_bytes(connection, &held.path().join(FILE));
        let slack = FOLD_SLACK_PAGES.saturating_mul(pragma_number(connection, "page_size"));
        admit::writer::aim_data_at(data.saturating_sub(lacking).saturating_sub(slack));
    }
}
