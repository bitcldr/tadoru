//! The points of the hooks of `xot` in a test, which only a test build holds.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, PoisonError};

/// A point that one call reaches, where a test can hold it until it lets it go.
#[derive(Debug, Default)]
pub(crate) struct Step {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl Step {
    /// A step that holds the call that reaches it.
    pub(crate) fn held() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A step that only tells that a call reached it.
    pub(crate) fn passing() -> Arc<Self> {
        let step = Self::default();
        step.release();
        Arc::new(step)
    }

    fn reach(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = true;
        self.changed.notify_all();
        while !state.1 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait until a call reached the step.
    pub(crate) fn wait_reached(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.0 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Let the call that reached the step go on.
    pub(crate) fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.1 = true;
        self.changed.notify_all();
    }
}

/// The steps of the next calls of `show`, one of each list for each call, in the order of the
/// calls: one before the lock, one inside it, between the take of the turn and the store.
#[derive(Debug, Default)]
pub(crate) struct Pauses {
    before_lock: Mutex<VecDeque<Option<Arc<Step>>>>,
    inside_lock: Mutex<VecDeque<Option<Arc<Step>>>>,
}

impl Pauses {
    /// Give the next call that has none yet the step `before_lock` and the step `inside_lock`.
    pub(crate) fn plan(&self, before_lock: Option<Arc<Step>>, inside_lock: Option<Arc<Step>>) {
        held(&self.before_lock).push_back(before_lock);
        held(&self.inside_lock).push_back(inside_lock);
    }

    pub(crate) fn before_lock(&self) {
        // The step is taken first, so the lock of the list is gone before the call waits.
        let step = held(&self.before_lock).pop_front().flatten();
        if let Some(step) = step {
            step.reach();
        }
    }

    pub(crate) fn inside_lock(&self) {
        // The step is taken first, so the lock of the list is gone before the call waits.
        let step = held(&self.inside_lock).pop_front().flatten();
        if let Some(step) = step {
            step.reach();
        }
    }
}

fn held<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pauses of a show of the identity.
pub(crate) type ShowPauses = Pauses;

/// The pause of a show before its lock.
pub(crate) fn show_before_lock(pauses: &ShowPauses) {
    pauses.before_lock();
}

/// The pause of a show between the take of its turn and its store.
pub(crate) fn show_inside_lock(pauses: &ShowPauses) {
    pauses.inside_lock();
}
