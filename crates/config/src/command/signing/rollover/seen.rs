//! The mark that a look saw the old keys of a zone again.
//!
//! A step of a rollover rests on a wait, and a look that sees the old keys starts that wait again. The
//! write of that can fail or come late, so the look says it here first, and no step goes on while the
//! mark stands. A step holds the marks from its check until its decision is written or refused. So a
//! look says it before the step, which then does not go on, or after it, and then the next step
//! has a wait of its own.
//!
//! The check of the marks that a step makes orders the step and a look, also for a mark that a look
//! only said comes: a mark from after that check is a look after the decision. The walk of the key
//! file asks again before each try, so the mark still stops a change whose file did not move.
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
pub(in crate::command) struct OldSeen {
    marks: Mutex<Marks>,
    /// The waits that a look is about to mark. No step holds this lock over a write, so a look can
    /// say here what it saw from a thread that must not wait. Taken after `marks`.
    coming: Mutex<Vec<About>>,
    /// The waits before an end of signing whose row does not say what a later look found, because
    /// the write that takes its last look away did not end. Taken after `marks`.
    unsure: Mutex<Vec<About>>,
}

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
        self.marks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn coming(&self) -> MutexGuard<'_, Vec<About>> {
        self.coming.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unsure(&self) -> MutexGuard<'_, Vec<About>> {
        self.unsure.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Say whether the row of `wait` lacks what the last look found.
    fn set_unsure(&self, wait: &SigningWait, is_unsure: bool) {
        let about = About::of(wait);
        let mut unsure = self.unsure();
        unsure.retain(|other| *other != about);
        if is_unsure {
            unsure.push(about);
        }
    }

    /// Whether the row of `wait` lacks what the last look found.
    pub(in crate::command::signing) fn is_unsure(&self, wait: &SigningWait) -> bool {
        self.unsure().contains(&About::of(wait))
    }

    pub(super) fn say(&self, wait: &SigningWait) {
        let about = About::of(wait);
        let mut coming = self.coming();
        if !coming.contains(&about) {
            coming.push(about);
        }
    }

    fn set(&self, wait: &SigningWait) -> OldMark {
        let mut marks = self.marks();
        let mark = Self::stand(&mut marks, About::of(wait));
        self.coming().retain(|about| *about != mark.about);
        mark
    }

    fn stand(marks: &mut Marks, about: About) -> OldMark {
        marks.last += 1;
        let mark = OldMark {
            about,
            number: marks.last,
        };
        marks.standing.retain(|other| other.about != mark.about);
        marks.standing.push(mark.clone());
        marks.last_of.insert(mark.about.apex.clone(), mark.number);
        mark
    }

    fn written(&self, mark: &OldMark) {
        self.marks().standing.retain(|other| other != mark);
    }

    fn of_waits(&self, apex: &[u8], waits: &[SigningWait]) -> Vec<OldMark> {
        let mut marks = self.marks();
        // A look that did not get to set its mark leaves the wait here.
        let left: Vec<About> = self.coming().drain(..).collect();
        for about in left {
            let _ = Self::stand(&mut marks, about);
        }
        let is_there = |mark: &OldMark| waits.iter().any(|wait| mark.is_about(wait));
        (marks.standing).retain(|mark| mark.about.apex != apex || is_there(mark));
        let of_apex = marks.standing.iter().filter(|mark| mark.about.apex == apex);
        of_apex.cloned().collect()
    }

    /// Whether a look says now that the wait `wait` starts again.
    pub(in crate::command::signing) fn stops(&self, wait: &SigningWait) -> bool {
        self.hold().stop(wait)
    }

    /// The number of the last mark. Each later one has a larger number.
    pub(super) fn last(&self) -> u64 {
        self.marks().last
    }

    /// Whether a look saw the old keys of the zone at `apex` after the mark with the number `number`.
    /// It counts also where the row of its wait began again since.
    pub(super) fn saw_since(&self, apex: &[u8], number: u64) -> bool {
        let marks = self.marks();
        (marks.last_of.get(apex)).is_some_and(|&last| last > number)
            || self.coming().iter().any(|about| about.apex == apex)
    }

    /// The marks for a step, which holds them until its decision is written or refused.
    pub(in crate::command::signing) fn hold(&self) -> HeldMarks<'_> {
        HeldMarks(self.marks(), self)
    }
}

#[cfg(all(test, debug_assertions))]
mod hooks {
    impl super::OldSeen {
        /// Whether a step holds the marks now, so a look that sets one waits.
        pub(in crate::command::signing) fn is_held(&self) -> bool {
            self.marks.try_lock().is_err()
        }
    }
}

/// The marks while no look sets one.
#[derive(Debug)]
pub(in crate::command::signing) struct HeldMarks<'a>(MutexGuard<'a, Marks>, &'a OldSeen);

impl HeldMarks<'_> {
    /// Whether the step that rests on `wait` has to wait for another look.
    pub(in crate::command::signing) fn stop(&self, wait: &SigningWait) -> bool {
        self.0.standing.iter().any(|mark| mark.is_about(wait))
            || self.1.coming().contains(&About::of(wait))
    }
}

impl SigningHandle<'_> {
    /// Say at once, with no wait for a step, that [`Self::saw_old`] of `wait` comes. No step goes on
    /// with it from here on.
    pub fn old_coming(self, wait: &SigningWait) {
        self.manager.renewal_marks.old_seen.say(wait);
    }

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

    /// Say that a write which takes the last look of `wait` away begins. Until [`Self::write_ended`]
    /// its row can hold what an earlier look found, and nothing ends on it.
    pub fn write_failed(self, wait: &SigningWait) {
        self.manager.renewal_marks.old_seen.set_unsure(wait, true);
    }

    /// Say that a write of the row of `wait` ended, so the row says what the last look found.
    pub fn write_ended(self, wait: &SigningWait) {
        self.manager.renewal_marks.old_seen.set_unsure(wait, false);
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
