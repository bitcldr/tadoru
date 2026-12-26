//! The gate of the command applier: one mutex that orders every writer, and beside it the state
//! that the writers change.
//!
//! Only a held gate gives a [`Turn`], and only a turn gives the state. A turn borrows the guard
//! that gave it, so nothing that it gives outlives the hold. And a turn gives the state of its
//! own gate alone, so the guard of one gate cannot change the state of another.
//!
//! The gate knows nothing of what its state is, so a test runs its cases with a stand-in.
//!
//! A turn writes the state of its own gate:
//!
//! ```
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let gate = Gate::new(Mutex::new(0_u32));
//! {
//!     let guard = gate.lock();
//!     let turn = guard.turn();
//!     *turn.state().lock().unwrap() += 1;
//! }
//! // The guard is gone, so the gate locks again.
//! let guard = gate.lock();
//! assert_eq!(*guard.turn().state().lock().unwrap(), 1);
//! ```
//!
//! A turn of one gate changes its own state and not the state of another:
//!
//! ```
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let first = Gate::new(Mutex::new(0_u32));
//! let second = Gate::new(Mutex::new(0_u32));
//! let first_guard = first.lock();
//! let second_guard = second.lock();
//! *first_guard.turn().state().lock().unwrap() = 7;
//! assert_eq!(*first_guard.turn().state().lock().unwrap(), 7);
//! assert_eq!(*second_guard.turn().state().lock().unwrap(), 0);
//! ```
//!
//! No code outside this module makes a turn of its own:
//!
//! ```compile_fail,E0451
//! use std::sync::Mutex;
//!
//! use config::gate::Turn;
//!
//! let state = Mutex::new(0_u32);
//! let turn = Turn { state: &state };
//! ```
//!
//! Nor does it read the state of a gate as a field, with no turn:
//!
//! ```compile_fail,E0616
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let gate = Gate::new(Mutex::new(0_u32));
//! let state = &gate.state;
//! ```
//!
//! A turn ends with its guard:
//!
//! ```compile_fail,E0597
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let gate = Gate::new(Mutex::new(0_u32));
//! let turn;
//! {
//!     let guard = gate.lock();
//!     turn = guard.turn();
//! }
//! let _ = turn.state();
//! ```
//!
//! And the guard does not go while its turn is in use:
//!
//! ```compile_fail,E0505
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let gate = Gate::new(Mutex::new(0_u32));
//! let guard = gate.lock();
//! let turn = guard.turn();
//! drop(guard);
//! let _ = turn.state();
//! ```

use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

#[cfg(debug_assertions)]
thread_local! {
    /// How many gates this thread holds, in a build with debug assertions.
    static HELD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many gates this thread holds now, in a build with debug assertions, and 0 in any other: a
/// caller that must not wait for a gate that its own thread holds asks it first.
#[cfg(debug_assertions)]
pub(crate) fn held_on_this_thread() -> usize {
    HELD.with(std::cell::Cell::get)
}

/// A build without debug assertions counts no gate.
#[cfg(not(debug_assertions))]
pub(crate) fn held_on_this_thread() -> usize {
    0
}

/// Whether the applier still takes writers. Only a guard reads it and closes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Open,
    Closed,
}

/// The gate: the mutex that says whether the applier is open, and beside it `W`, the state that a
/// writer changes. The state is private, so a writer reaches it only through a [`Turn`].
pub struct Gate<W> {
    open: Mutex<Open>,
    state: W,
}

impl<W> Gate<W> {
    /// An open gate over `state`.
    pub const fn new(state: W) -> Self {
        Self {
            open: Mutex::new(Open::Open),
            state,
        }
    }

    /// Take the gate, and wait while another holder has it. A holder that panicked does not keep
    /// the next one out: the gate is taken as the panic left it.
    pub fn lock(&self) -> GateGuard<'_, W> {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(debug_assertions)]
        HELD.with(|held| held.set(held.get() + 1));
        #[cfg(test)]
        reads::began();
        GateGuard {
            open,
            state: &self.state,
        }
    }

    /// Take the gate where nobody has it now, and never wait. A caller whose wait can end by a stop
    /// or a deadline asks again and again with it. A panic keeps nobody out, as in [`Self::lock`].
    pub(crate) fn try_lock(&self) -> Option<GateGuard<'_, W>> {
        let open = match self.open.try_lock() {
            Ok(open) => open,
            Err(TryLockError::Poisoned(left)) => left.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        #[cfg(debug_assertions)]
        HELD.with(|held| held.set(held.get() + 1));
        #[cfg(test)]
        reads::began();
        Some(GateGuard {
            open,
            state: &self.state,
        })
    }
}

/// The gate, held. Only a guard gives a [`Turn`], and it lets the gate go when it drops.
pub struct GateGuard<'g, W> {
    open: MutexGuard<'g, Open>,
    state: &'g W,
}

impl<W> GateGuard<'_, W> {
    /// The turn of this hold. It borrows the guard, so it ends before the guard goes.
    pub fn turn(&self) -> Turn<'_, W> {
        Turn { state: self.state }
    }

    /// Whether the gate still takes writers: nothing closed it.
    pub fn is_open(&self) -> bool {
        *self.open == Open::Open
    }

    /// Close the gate for every later holder. Nothing opens it again.
    pub fn close(&mut self) {
        *self.open = Open::Closed;
    }
}

impl<W> Drop for GateGuard<'_, W> {
    /// Count the gate as no longer held by this thread, in a build with debug assertions. The
    /// mutex lets go after this, as a field drops after its struct.
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        HELD.with(|held| held.set(held.get().saturating_sub(1)));
        #[cfg(test)]
        reads::ended();
    }
}

/// The turn of a held gate: the one way to its state. It lives no longer than the guard that gave
/// it, and it reaches the state of that gate alone.
pub struct Turn<'t, W> {
    state: &'t W,
}

impl<'t, W> Turn<'t, W> {
    /// The state of the gate, for as long as the guard of this turn holds it.
    pub fn state(self) -> &'t W {
        self.state
    }
}

// By hand, as a derive would ask `W` to be `Clone` too. A copy borrows the same guard, so it ends
// with it all the same.
impl<W> Clone for Turn<'_, W> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<W> Copy for Turn<'_, W> {}

// What a test of the applier reads of a gate.
#[cfg(test)]
pub(crate) mod reads {
    use std::cell::{Cell, RefCell};
    use std::time::{Duration, Instant};

    thread_local! {
        static SINCE: Cell<Option<Instant>> = const { Cell::new(None) };
        static HOLDS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn began() {
        SINCE.set(Some(Instant::now()));
    }

    pub(super) fn ended() {
        if let Some(since) = SINCE.take() {
            HOLDS.with_borrow_mut(|holds| holds.push(since.elapsed()));
        }
    }

    /// How long this thread had a gate each time since the last call, for a measure.
    pub(crate) fn take_holds() -> Vec<Duration> {
        HOLDS.take()
    }

    impl<W> super::Gate<W> {
        /// Whether a holder has the gate now, as a test of the applier asks. A mutex that a panic
        /// left poisoned with no holder is not held.
        pub(crate) fn held_for_tests(&self) -> bool {
            matches!(
                self.open.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        }
    }
}
