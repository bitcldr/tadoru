//! The lock of the command applier, held, and the try of what this process owes that comes
//! with it.

use zone::ZoneId;

use crate::command::{Closed, CommandError, ConfigManager, Gate};

/// The lock of the command applier, held. A check that must run under the lock takes it as its
/// first argument, and only [`ConfigManager::hold_applying`] makes one, from the lock of that
/// manager. So the compiler holds the check of the policy under the lock. Review found a test that
/// could not tell a check under the lock from one just before it.
pub(in crate::command) struct Applying<'a> {
    manager: &'a ConfigManager,
    _guard: std::sync::MutexGuard<'a, Gate>,
}

/// The lock of the applier, held since a try of every result that this process owes.
/// [`ConfigManager::hold_applying_tried`] makes it with the lock in one step, so the try comes
/// before any read, and so does [`ConfigManager::hold_applying_tried_for`]. Each generation under
/// it takes a [`Tried`] of its own ([`AfterTry::generation`]): the first is the try that came with
/// the lock, and each later one tries again, so a pass of the watcher that runs two commands tries
/// before each.
pub(in crate::command) struct AfterTry<'a> {
    applying: Applying<'a>,
    /// Whether the try that came with the lock still waits for its generation.
    fresh: bool,
    /// Each zone that a try under this lock stopped, with the reason.
    stopped: Vec<(ZoneId, String)>,
}

/// The try of one generation, under the lock of the manager that it names. Only
/// [`AfterTry::generation`] makes one, and [`ConfigManager::apply_locked`] takes it by value, so
/// one try stands for one generation. It borrows its [`AfterTry`], so no second one is made while
/// it lives.
pub(in crate::command) struct Tried<'t> {
    manager: &'t ConfigManager,
}

impl<'a> Applying<'a> {
    /// Try every result that this process owes, under this lock: one that settles goes, and one
    /// that stays owed holds its zone through the generation, which goes on and does not wait.
    /// Private, so only the two ways to take the lock with the try call it.
    fn tried(self) -> AfterTry<'a> {
        let stopped = self.manager.try_every_owed();
        AfterTry {
            applying: self,
            fresh: true,
            stopped,
        }
    }
}

impl AfterTry<'_> {
    /// The try of the next generation under this lock: the try that came with the lock, where no
    /// generation took it yet, or else a try again now.
    pub(in crate::command) fn generation(&mut self) -> Tried<'_> {
        if !std::mem::replace(&mut self.fresh, false) {
            let stopped = self.applying.manager.try_every_owed();
            self.stopped.extend(stopped);
        }
        Tried {
            manager: self.applying.manager,
        }
    }

    /// Each zone that a try under this lock stopped, with the reason, so a writer that would read
    /// it next knows the stop first.
    pub(in crate::command) fn stopped(&self) -> &[(ZoneId, String)] {
        &self.stopped
    }
}

impl Tried<'_> {
    /// Whether this try was made under the lock of `manager`.
    pub(in crate::command) fn names(&self, manager: &ConfigManager) -> bool {
        std::ptr::eq(self.manager, manager)
    }
}

impl Drop for Applying<'_> {
    /// Publish the view of the zones before the lock goes, so the next reader sees what this
    /// writer left, and no reader sees half of it (`command/view.rs`). A writer that panics
    /// leaves a view whose states do not read, because what it changed is not known, and the next
    /// writer builds the view again.
    ///
    /// The times of the records go into their store first, so the view publishes them with the
    /// changes that made them. A writer that panics stops the times of the
    /// process, because it can have committed a change that it did not queue.
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.manager.times_after_panic();
            self.manager.lose_view();
        } else {
            self.manager.times_drain();
            self.manager.publish_view();
        }
    }
}

impl ConfigManager {
    /// Take the lock of the command applier, as every writer does, as the proof of [`Applying`].
    /// The one way to take it, so every writer meets the gate: where [`ConfigManager::close`]
    /// closed the applier, or has begun to, the lock is let go at once and the writer refuses
    /// before it reads or writes anything. The flag is read with the lock held, so a close that
    /// began while this waited is seen.
    pub(in crate::command) fn hold_applying(&self) -> Result<Applying<'_>, Closed> {
        let guard = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == Gate::Closed || self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Closed);
        }
        Ok(Applying {
            manager: self,
            _guard: guard,
        })
    }

    /// Take the lock of the command applier and try every result that this process owes, in one
    /// step, as every generation does first.
    pub(in crate::command) fn hold_applying_tried(&self) -> Result<AfterTry<'_>, Closed> {
        Ok(self.hold_applying()?.tried())
    }

    /// [`ConfigManager::hold_applying_tried`] for the checkpoint with the server stopped. Right
    /// after the lock, and before anything is tried, it refuses a manager whose pointer `live` now
    /// serves a server ([`ConfigManager::serving_refusal`]): a writer can publish while the
    /// checkpoint waits for the lock. Then zone `id` is refused where it owes a result, so that
    /// checkpoint calls no settlement for it. Both read the pointer and the map of what is owed and
    /// nothing else, and the try follows. A manager that the command line opened owes no result of
    /// its own, so the try finds only rows that a start left, and it holds them with no call of the
    /// ledger.
    pub(in crate::command) fn hold_applying_tried_for(
        &self,
        id: &ZoneId,
        live: &crate::live::Live,
    ) -> Result<AfterTry<'_>, CommandError> {
        let applying = self.hold_applying()?;
        if let Some(refused) = self.serving_refusal(live) {
            return Err(refused);
        }
        self.owed_refusal(id)?;
        Ok(applying.tried())
    }

    /// Close the command applier, for a stop of the server.
    ///
    /// It says so first, and then takes the lock of the applier, so it returns only once the
    /// writer that holds the lock has finished: a command, an update, a checkpoint or a pass of
    /// the watcher. Every writer that gets the lock after the close began, including the ones that
    /// waited for it before the close, refuses with [`CommandError::Stopping`] before it reads or
    /// writes anything. After it returns, nothing writes the configuration, a journal or the
    /// ledger, and nothing publishes `Live`. A second close changes nothing, and nothing opens the
    /// gate again.
    pub fn close(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut gate = self
            .applying
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *gate = Gate::Closed;
    }
}
