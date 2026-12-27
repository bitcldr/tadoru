//! The mark that a look saw the old keys of a zone again.
//!
//! A step of a rollover rests on a wait, and a look that sees the old keys starts that wait again. The
//! write of that can fail or come late, so the look says it here first, and no step goes on while the
//! mark stands. A step holds the marks from its check until its decision is written or refused. So a
//! look says it before the step, which then does not go on, or after it, and then the next step
//! has a wait of its own.
//!
//! The marks are in memory alone. A start has none, and the row of the wait says what is proved.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use state::{SigningWait, WaitKind};

use crate::command::handles::SigningHandle;

/// The wait that a mark is about: all that says which step the wait is for. A write of its row changes
/// none of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct About {
    apex: Vec<u8>,
    kind: WaitKind,
    key_identity: Option<[u8; 32]>,
    serial: Option<u32>,
    goal: u64,
}

impl About {
    fn of(wait: &SigningWait) -> Self {
        Self {
            apex: wait.apex.clone(),
            kind: wait.kind,
            key_identity: wait.key_identity,
            serial: wait.serial,
            goal: wait.goal,
        }
    }
}

/// A mark, for the look that has to start its wait again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "the wait stays stopped until its new start is written"]
pub struct OldMark {
    about: About,
    /// A mark that is set again has a larger number, so the look before does not take it away.
    number: u64,
}

impl OldMark {
    /// Whether the mark is about `wait`, whatever that proved since.
    pub fn is_about(&self, wait: &SigningWait) -> bool {
        self.about == About::of(wait)
    }
}

/// The marks of a manager. No other lock is taken while this one is held, but for the write of the
/// decision of a step.
#[derive(Debug, Default)]
pub(in crate::command) struct OldSeen(Mutex<Marks>);

#[derive(Debug, Default)]
struct Marks {
    /// At most one for each wait.
    standing: Vec<OldMark>,
    /// The number of the last mark of each apex, also after that mark went.
    last_of: HashMap<Vec<u8>, u64>,
    last: u64,
}

impl OldSeen {
    fn marks(&self) -> MutexGuard<'_, Marks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, wait: &SigningWait) -> OldMark {
        let mut marks = self.marks();
        marks.last += 1;
        let mark = OldMark {
            about: About::of(wait),
            number: marks.last,
        };
        marks.standing.retain(|other| other.about != mark.about);
        marks.standing.push(mark.clone());
        marks.last_of.insert(wait.apex.clone(), mark.number);
        mark
    }

    fn written(&self, mark: &OldMark) {
        self.marks().standing.retain(|other| other != mark);
    }

    fn of_waits(&self, apex: &[u8], waits: &[SigningWait]) -> Vec<OldMark> {
        let mut marks = self.marks();
        let is_there = |mark: &OldMark| waits.iter().any(|wait| mark.is_about(wait));
        (marks.standing).retain(|mark| mark.about.apex != apex || is_there(mark));
        let of_apex = marks.standing.iter().filter(|mark| mark.about.apex == apex);
        of_apex.cloned().collect()
    }

    /// The number of the last mark. Each later one has a larger number.
    pub(super) fn last(&self) -> u64 {
        self.marks().last
    }

    /// Whether a look saw the old keys of the zone at `apex` after the mark with the number `number`.
    /// It counts also where the row of its wait began again since.
    pub(super) fn saw_since(&self, apex: &[u8], number: u64) -> bool {
        (self.marks().last_of.get(apex)).is_some_and(|&last| last > number)
    }

    /// The marks for a step, which holds them until its decision is written or refused.
    pub(super) fn hold(&self) -> HeldMarks<'_> {
        HeldMarks(self.marks())
    }
}

#[cfg(all(test, debug_assertions))]
mod hooks {
    impl super::OldSeen {
        /// Whether a step holds the marks now, so a look that sets one waits.
        pub(in crate::command::signing) fn is_held(&self) -> bool {
            self.0.try_lock().is_err()
        }
    }
}

/// The marks while no look sets one.
#[derive(Debug)]
pub(in crate::command::signing) struct HeldMarks<'a>(MutexGuard<'a, Marks>);

impl HeldMarks<'_> {
    /// Whether the step that rests on `wait` has to wait for another look.
    pub(super) fn stop(&self, wait: &SigningWait) -> bool {
        self.0.standing.iter().any(|mark| mark.is_about(wait))
    }
}

impl SigningHandle<'_> {
    /// Say that a look saw what `wait` waits for the end of. The look calls it before it starts the wait
    /// again in its row, and [`Self::old_written`] after that write. A look that has no row of a wait
    /// for this step sets no mark, because no wait began.
    ///
    /// It can wait for the write of one decision, so the caller holds no other lock.
    pub fn saw_old(self, wait: &SigningWait) -> OldMark {
        self.manager.renewal_marks.old_seen.set(wait)
    }

    /// Take `mark` away, because the row of its wait begins again on the disk. A mark that another look
    /// set again stays.
    pub fn old_written(self, mark: &OldMark) {
        self.manager.renewal_marks.old_seen.written(mark);
    }

    /// The marks that stand for the zone at `apex`, whose rows of now are `waits`. A mark whose row is
    /// gone goes too: the step that it stopped is no step any more.
    ///
    /// The next look asks it first. For each mark, it starts the wait again and then counts what it saw
    /// itself, in one write, so no time from before the old keys counts.
    pub fn old_marks(self, apex: &[u8], waits: &[SigningWait]) -> Vec<OldMark> {
        self.manager.renewal_marks.old_seen.of_waits(apex, waits)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
