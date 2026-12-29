//! The report of the last looks, which one task writes and the API reads.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use arc_swap::ArcSwap;
use tadoru_core::SigningLooks;

type Change = Box<dyn FnOnce(&mut SigningLooks) + Send>;

/// The report of the last looks. A read takes no lock. A statement of a person rests on the newest report, so
/// the write of it holds the report still: a change that comes meanwhile waits here, and its caller does not.
#[derive(Default)]
pub struct LooksReport {
    shown: ArcSwap<SigningLooks>,
    turns: Mutex<Turns>,
}

#[derive(Default)]
struct Turns {
    /// How many callers hold the report.
    held: usize,
    /// The changes that came since the first of them, in their order.
    waiting: Vec<Change>,
}

impl LooksReport {
    pub fn new(looks: SigningLooks) -> Self {
        Self {
            shown: ArcSwap::from_pointee(looks),
            turns: Mutex::default(),
        }
    }

    /// The report of now.
    pub fn load(&self) -> arc_swap::Guard<Arc<SigningLooks>> {
        self.shown.load()
    }

    /// Change the report. Each reader sees the change at once, or, where a caller holds the report, as soon as
    /// that one is done.
    pub fn change(&self, change: impl FnOnce(&mut SigningLooks) + Send + 'static) {
        let mut turns = self.turns();
        match turns.held {
            0 => self.apply([Box::new(change) as Change]),
            _ => turns.waiting.push(Box::new(change)),
        }
    }

    /// Hold the report as it is now, until the value is dropped.
    pub fn hold(&self) -> HeldLooks<'_> {
        let mut turns = self.turns();
        turns.held += 1;
        HeldLooks {
            looks: self.shown.load_full(),
            report: self,
        }
    }

    fn apply(&self, changes: impl IntoIterator<Item = Change>) {
        let mut looks = SigningLooks::clone(&self.shown.load());
        changes.into_iter().for_each(|change| change(&mut looks));
        self.shown.store(Arc::new(looks));
    }

    /// No code of a caller but a change runs with this lock, and a change that panics leaves the report as it was.
    fn turns(&self) -> MutexGuard<'_, Turns> {
        self.turns.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The report, which does not change while this lives.
pub struct HeldLooks<'a> {
    looks: Arc<SigningLooks>,
    report: &'a LooksReport,
}

impl std::ops::Deref for HeldLooks<'_> {
    type Target = SigningLooks;

    fn deref(&self) -> &SigningLooks {
        &self.looks
    }
}

impl Drop for HeldLooks<'_> {
    fn drop(&mut self) {
        let mut turns = self.report.turns();
        turns.held -= 1;
        if turns.held == 0 && !turns.waiting.is_empty() {
            let waiting = std::mem::take(&mut turns.waiting);
            self.report.apply(waiting);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tadoru_core::SigningTask;

    /// A held report stands still for each reader, and the writer does not wait. The changes come in their order
    /// once the last holder is done.
    /// Breaks: a change passes a holder. The first of two holders lets it pass. A change is lost.
    #[test]
    fn a_held_report_does_not_change() {
        let report = LooksReport::default();
        let to = |task: SigningTask| report.change(move |looks| looks.task = task);
        to(SigningTask::Running);
        assert_eq!(report.load().task, SigningTask::Running);
        let (first, second) = (report.hold(), report.hold());
        to(SigningTask::Failed);
        report.change(|looks| looks.writing = looks.task == SigningTask::Failed);
        to(SigningTask::Stopped);
        for held in [first, second] {
            assert_eq!(report.load().task, SigningTask::Running);
            assert_eq!(held.task, SigningTask::Running);
            drop(held);
        }
        let now = report.load();
        assert_eq!((now.task, now.writing), (SigningTask::Stopped, true));
    }
}
