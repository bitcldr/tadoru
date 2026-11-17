//! One read of a PKCS #12 file at a time (`11-console-parity/07-web-service.md`, "One read at a
//! time, and the limits of delay").
//!
//! The KDFs of one file cost up to 400,000 iterations, and four entry points read it: the
//! preflight of a revision, the watch, the try of a new password and the reload after its commit.
//! The gate lets one read run. The preflight, the try and the reload wait for it. The watch never
//! waits: a busy gate marks it due, its release wakes the watch, and the other readers let a due
//! watch go first for a while after that release. So at most one read runs and at most two wait,
//! one revision and one change of the secret, each the change in progress of its own serial writer.
//!
//! The gate is taken outside every other lock, and nothing is locked under it. A read that stalls
//! on its mount holds the gate alone: never the publishing lock, the slots or the book.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the other readers let a due watch go first, after the release that found it due.
pub(super) const PRIORITY: Duration = Duration::from_secs(5);

/// The gate of the reads of a PKCS #12 file.
pub(super) struct Gate {
    state: Mutex<State>,
    freed: Condvar,
    /// Told by a release that found the watch due, so the watch reads at once.
    watch: tokio::sync::Notify,
    priority: Duration,
    /// How many readers are inside `enter` and have not entered yet, for a test that must know a
    /// reader waits before it frees the gate.
    #[cfg(test)]
    waiting: std::sync::atomic::AtomicUsize,
}

#[derive(Debug, Default)]
struct State {
    busy: bool,
    /// The watch was turned away, and its read waits.
    due: bool,
    /// Set by the release that found `due`. Until then, the other readers let the watch go first.
    priority_until: Option<Instant>,
}

/// What a reader that is not the watch does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    /// The gate is free, and no watch has its turn: enter.
    Enter,
    /// A read runs: wait for its release.
    Busy,
    /// A due watch has its turn until then: wait for it, or for the deadline.
    Watch(Instant),
}

impl State {
    /// The turn of a reader that is not the watch, at `now`.
    fn turn(&self, now: Instant) -> Turn {
        if self.busy {
            return Turn::Busy;
        }
        match self.priority_until {
            Some(until) if self.due && now < until => Turn::Watch(until),
            _ => Turn::Enter,
        }
    }
}

/// One read inside the gate, which frees it when it drops.
pub(super) struct Entered<'a> {
    gate: &'a Gate,
}

impl Gate {
    pub(super) fn new(priority: Duration) -> Self {
        Self {
            state: Mutex::new(State::default()),
            freed: Condvar::new(),
            watch: tokio::sync::Notify::new(),
            priority,
            #[cfg(test)]
            waiting: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// The state, poisoned or not. Every write of it is a few assignments that a panic does not
    /// leave half done, and the guard of an entry clears `busy` while it unwinds.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enter for the preflight, the try or the reload: wait while a read runs, and while a due watch
    /// has its turn after a release. A wake that finds neither changed waits again for the same
    /// deadline, so a spurious wake moves nothing.
    pub(super) fn enter(&self) -> Entered<'_> {
        #[cfg(test)]
        self.waiting
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut state = self.state();
        loop {
            state = match state.turn(Instant::now()) {
                Turn::Enter => break,
                Turn::Busy => self
                    .freed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Turn::Watch(until) => {
                    let wait = until.saturating_duration_since(Instant::now());
                    self.freed
                        .wait_timeout(state, wait)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
        state.busy = true;
        #[cfg(test)]
        self.waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        Entered { gate: self }
    }

    /// Enter for the watch, which never waits. A busy gate marks the watch due and answers `None`.
    pub(super) fn try_enter_watch(&self) -> Option<Entered<'_>> {
        let mut state = self.state();
        if state.busy {
            state.due = true;
            return None;
        }
        state.busy = true;
        state.due = false;
        state.priority_until = None;
        drop(state);
        self.freed.notify_all();
        Some(Entered { gate: self })
    }

    /// Forget a due watch, where the source of now is not a PKCS #12 file, so no reader waits for a
    /// watch that has nothing to read.
    pub(super) fn forget_due(&self) {
        let mut state = self.state();
        state.due = false;
        state.priority_until = None;
        drop(state);
        self.freed.notify_all();
    }

    /// Wait until a release finds the watch due.
    pub(super) async fn released(&self) {
        self.watch.notified().await;
    }

    /// When the other readers stop letting a due watch go first, for a test.
    #[cfg(test)]
    fn priority_until(&self) -> Option<Instant> {
        self.state().priority_until
    }

    /// How many readers wait inside `enter`, for a test.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the watch was turned away and waits, for a test.
    #[cfg(test)]
    pub(super) fn is_due(&self) -> bool {
        self.state().due
    }
}

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        let gate = self.gate;
        let mut state = gate.state();
        state.busy = false;
        let due = state.due;
        if due {
            state.priority_until = Some(Instant::now() + gate.priority);
        }
        drop(state);
        if due {
            gate.watch.notify_one();
        }
        gate.freed.notify_all();
    }
}

#[cfg(test)]
pub(super) mod tests;
