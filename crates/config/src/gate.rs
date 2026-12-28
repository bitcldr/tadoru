//! The gate of the command applier: one line that orders every writer, and beside it the state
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
//! let turn = Turn { state: &state, hold: 1 };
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
//!
//! A guard stays on the thread that took the gate:
//!
//! ```compile_fail,E0277
//! use std::sync::Mutex;
//!
//! use config::gate::Gate;
//!
//! let gate = Gate::new(Mutex::new(0_u32));
//! let guard = gate.lock();
//! std::thread::scope(|threads| {
//!     threads.spawn(move || drop(guard));
//! });
//! ```

use std::collections::VecDeque;
use std::marker::PhantomData;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::Thread;
use std::time::Instant;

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

/// Who has the gate, and who comes next.
#[derive(Debug)]
struct Line {
    open: Open,
    is_held: bool,
    /// Those that wait, in the order in which they came, each with its number. A gate that becomes
    /// free wakes the first one alone.
    waits: VecDeque<(u64, Thread)>,
    /// The number of the next one that waits.
    next: u64,
    /// How many holds began, which is the number of the one that runs.
    holds: u64,
}

impl Line {
    fn wake_first(&self) {
        if let Some((_, first)) = self.waits.front().filter(|_| !self.is_held) {
            first.unpark();
        }
    }
}

/// The gate: who has it and whether the applier is open, and beside it `W`, the state that a writer
/// changes. The state is private, so a writer reaches it only through a [`Turn`].
///
/// The callers get it in the order in which they came. So writers that follow each other without a
/// pause keep nobody out, and a caller with much work done waits as long as each other one.
pub struct Gate<W> {
    line: Mutex<Line>,
    state: W,
}

impl<W> Gate<W> {
    /// An open gate over `state`.
    pub const fn new(state: W) -> Self {
        Self {
            line: Mutex::new(Line {
                open: Open::Open,
                is_held: false,
                waits: VecDeque::new(),
                next: 0,
                holds: 0,
            }),
            state,
        }
    }

    /// Take the gate, and wait while another holder has it. A holder that panicked does not keep
    /// the next one out: the gate is taken as the panic left it.
    pub fn lock(&self) -> GateGuard<'_, W> {
        loop {
            if let Some(guard) = self.lock_until(None, || false) {
                return guard;
            }
        }
    }

    /// Take the gate as [`Self::lock`] does, or give up at `deadline`, or once `ends` says so. It asks
    /// `ends` first and after each [`Self::wake`], with no lock held. `ends` must not wait for anything:
    /// such a wait can take the wake of the gate.
    pub(crate) fn lock_until(
        &self,
        deadline: Option<Instant>,
        ends: impl Fn() -> bool,
    ) -> Option<GateGuard<'_, W>> {
        let mut place: Option<Place<'_>> = None;
        loop {
            if ends() {
                return None;
            }
            let left = deadline.map(|end| end.saturating_duration_since(Instant::now()));
            if left.is_some_and(|left| left.is_zero()) {
                return None;
            }
            let mut line = lines(&self.line);
            let own = place.as_ref().map(|place| place.number);
            if !line.is_held && line.waits.front().map(|(number, _)| *number) == own {
                line.waits.pop_front();
                line.is_held = true;
                line.holds += 1;
                let hold = line.holds;
                drop(line);
                return Some(self.taken(hold));
            }
            if place.is_none() {
                let number = line.next;
                line.next += 1;
                line.waits.push_back((number, std::thread::current()));
                place = Some(Place {
                    line: &self.line,
                    number,
                });
                // A wake of before this place reached nobody, so `ends` is asked again.
                continue;
            }
            drop(line);
            match left {
                Some(left) => std::thread::park_timeout(left),
                None => std::thread::park(),
            }
        }
    }

    /// How many callers wait for the gate, for a test of this crate or of another one.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub(crate) fn waiting(&self) -> usize {
        lines(&self.line).waits.len()
    }

    /// Let each caller of [`Self::lock_until`] ask now whether its wait ends.
    pub(crate) fn wake(&self) {
        let line = lines(&self.line);
        line.waits.iter().for_each(|(_, thread)| thread.unpark());
    }

    fn taken(&self, hold: u64) -> GateGuard<'_, W> {
        #[cfg(debug_assertions)]
        HELD.with(|held| held.set(held.get() + 1));
        hooks::began();
        GateGuard {
            line: &self.line,
            state: &self.state,
            hold,
            of_thread: PhantomData,
        }
    }
}

/// Nothing panics with this lock held, so what it guards is whole.
fn lines(line: &Mutex<Line>) -> MutexGuard<'_, Line> {
    line.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A place in the line. Its drop leaves the line, and then the one behind it does not wait for it.
struct Place<'g> {
    line: &'g Mutex<Line>,
    number: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut line = lines(self.line);
        line.waits.retain(|(number, _)| *number != self.number);
        line.wake_first();
    }
}

/// The gate, held. Only a guard gives a [`Turn`], and it lets the gate go when it drops.
pub struct GateGuard<'g, W> {
    line: &'g Mutex<Line>,
    state: &'g W,
    hold: u64,
    /// The guard stays on the thread that took the gate, as the count of that thread does.
    of_thread: PhantomData<MutexGuard<'g, ()>>,
}

impl<W> GateGuard<'_, W> {
    /// The turn of this hold. It borrows the guard, so it ends before the guard goes.
    pub fn turn(&self) -> Turn<'_, W> {
        Turn {
            state: self.state,
            hold: self.hold,
        }
    }

    /// Whether the gate still takes writers: nothing closed it.
    pub fn is_open(&self) -> bool {
        lines(self.line).open == Open::Open
    }

    /// Close the gate for every later holder. Nothing opens it again.
    pub fn close(&mut self) {
        lines(self.line).open = Open::Closed;
    }
}

impl<W> Drop for GateGuard<'_, W> {
    /// Give the gate to the first one that waits, and count it as no longer held by this thread, in a
    /// build with debug assertions.
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        HELD.with(|held| held.set(held.get().saturating_sub(1)));
        hooks::ended();
        let mut line = lines(self.line);
        line.is_held = false;
        line.wake_first();
    }
}

/// The turn of a held gate: the one way to its state. It lives no longer than the guard that gave
/// it, and it reaches the state of that gate alone.
pub struct Turn<'t, W> {
    state: &'t W,
    hold: u64,
}

impl<'t, W> Turn<'t, W> {
    /// The state of the gate, for as long as the guard of this turn holds it.
    pub fn state(self) -> &'t W {
        self.state
    }

    /// The number of the hold that gave this turn. No other hold of the gate has it, so what is
    /// proven under it can be told from what an earlier hold proved.
    pub(crate) fn hold(self) -> u64 {
        self.hold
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
pub(crate) mod hooks {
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
    #[cfg(debug_assertions)]
    pub(crate) fn take_holds() -> Vec<Duration> {
        HOLDS.take()
    }

    impl<W> super::Gate<W> {
        /// Whether a holder has the gate now, as a test of the applier asks.
        pub(crate) fn held_for_tests(&self) -> bool {
            super::lines(&self.line).is_held
        }
    }
}
/// The bodies of the hooks in a build that is no test.
#[cfg(not(test))]
mod hooks {
    #[inline(always)]
    pub(super) fn began() {}

    #[inline(always)]
    pub(super) fn ended() {}
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// Wait until `count` callers stand in the line.
    fn wait_for(gate: &Gate<Mutex<Vec<u8>>>, count: usize) {
        let end = Instant::now() + Duration::from_secs(10);
        while gate.waiting() != count {
            assert!(Instant::now() < end, "{} wait", gate.waiting());
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The callers get the gate in the order in which they came, also those whose wait can end. One
    /// that gave up in between keeps nobody behind it.
    /// Breaks: the last one first. A place that stays after its caller left.
    #[test]
    fn each_caller_has_its_turn_in_the_order_of_coming() {
        let gate = Gate::new(Mutex::new(Vec::new()));
        let ended = AtomicBool::new(false);
        std::thread::scope(|threads| {
            let held = gate.lock();
            for number in 0..6_u8 {
                let (gate, ended) = (&gate, &ended);
                threads.spawn(move || {
                    let guard = match number % 3 {
                        0 => gate.lock_until(None, || ended.load(Ordering::SeqCst)),
                        1 => gate
                            .lock_until(Some(Instant::now() + Duration::from_secs(20)), || false),
                        _ => Some(gate.lock()),
                    };
                    if let Some(guard) = guard {
                        guard.turn().state().lock().unwrap().push(number);
                    }
                });
                wait_for(gate, usize::from(number) + 1);
            }
            ended.store(true, Ordering::SeqCst);
            gate.wake();
            wait_for(&gate, 4);
            drop(held);
        });
        assert_eq!(*gate.lock().turn().state().lock().unwrap(), [1, 2, 4, 5]);
    }

    /// Each turn of one hold has its number, and no later hold has it, also after a panic.
    /// Break: a new hold keeps the number of the last one.
    #[test]
    fn each_hold_has_a_number_of_its_own() {
        let gate = Gate::new(());
        let guard = gate.lock();
        let first = guard.turn().hold();
        assert_eq!(guard.turn().hold(), first);
        drop(guard);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let guard = gate.lock();
            assert_ne!(guard.turn().hold(), first);
            std::panic::panic_any(guard.turn().hold());
        }));
        let second = *panicked.unwrap_err().downcast::<u64>().unwrap();
        let third = gate.lock().turn().hold();
        assert!(third != first && third != second);
    }

    /// A stop that comes after the first question and before the caller stands in the line wakes nobody.
    /// The caller hears it all the same.
    /// Break: the caller asks only once it was woken.
    #[test]
    fn a_wake_before_the_place_is_heard() {
        let gate = Gate::new(());
        let _held = gate.lock();
        let calls = std::cell::Cell::new(0);
        let ends = || {
            calls.set(calls.get() + 1);
            let is_first = calls.get() == 1;
            assert_eq!(gate.waiting(), usize::from(!is_first));
            gate.wake();
            !is_first
        };
        let end = Instant::now() + Duration::from_secs(20);
        assert!(gate.lock_until(Some(end), ends).is_none());
        assert!(Instant::now() < end);
        assert_eq!(gate.waiting(), 0);
    }

    /// The free gate wakes the first caller alone, and that one gives up then. The one behind it gets the
    /// gate all the same.
    /// Break: the one that gives up wakes nobody.
    #[test]
    fn a_caller_that_gives_up_passes_the_gate_on() {
        let gate = Gate::new(Mutex::new(Vec::new()));
        let ended = AtomicBool::new(false);
        std::thread::scope(|threads| {
            let held = gate.lock();
            let first = threads.spawn(|| {
                gate.lock_until(None, || ended.load(Ordering::SeqCst))
                    .is_none()
            });
            wait_for(&gate, 1);
            let behind = threads.spawn(|| {
                let end = Instant::now() + Duration::from_secs(10);
                gate.lock_until(Some(end), || false).is_some()
            });
            wait_for(&gate, 2);
            // Nobody is woken for it, so the first caller hears it with the free gate.
            ended.store(true, Ordering::SeqCst);
            drop(held);
            assert!(first.join().unwrap());
            assert!(behind.join().unwrap(), "nobody woke it");
        });
    }

    /// A caller gives up at its deadline while another one has the gate, and leaves the line.
    /// Break: the wait has no deadline.
    #[test]
    fn a_deadline_ends_the_wait_for_the_gate() {
        let gate = Gate::new(());
        let _held = gate.lock();
        let end = Instant::now() + Duration::from_millis(50);
        // It ends the wait also where the deadline does not.
        let late = end + Duration::from_secs(10);
        assert!(
            gate.lock_until(Some(end), || Instant::now() > late)
                .is_none()
        );
        let now = Instant::now();
        assert!(now >= end && now < late);
        assert_eq!(gate.waiting(), 0);
    }

    /// Writers that follow each other without a pause do not keep another caller out: once it stands in
    /// the line, each writer has one turn at most before it.
    /// Break: a free gate goes to whoever asks first.
    #[test]
    fn steady_writers_keep_nobody_out() {
        const WRITERS: usize = 4;
        /// It ends the writers also where the test fails.
        struct Ends<'a>(&'a AtomicBool);
        impl Drop for Ends<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let gate = Gate::new(());
        let (ended, turns) = (AtomicBool::new(false), AtomicUsize::new(0));
        std::thread::scope(|threads| {
            let _ends = Ends(&ended);
            for _ in 0..WRITERS {
                threads.spawn(|| {
                    while !ended.load(Ordering::SeqCst) {
                        let _held = gate.lock();
                        turns.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                });
            }
            let mut waits = 0;
            let end = Instant::now() + Duration::from_secs(20);
            while waits < 50 {
                // The second question is the first one with a place in the line.
                let (asked, before) = (std::cell::Cell::new(0), std::cell::Cell::new(None));
                let ends = || {
                    asked.set(asked.get() + 1);
                    if asked.get() == 2 {
                        before.set(Some(turns.load(Ordering::SeqCst)));
                    }
                    false
                };
                let held = gate.lock_until(Some(end), ends);
                let after = turns.load(Ordering::SeqCst);
                assert!(held.is_some(), "no turn came");
                let Some(before) = before.get() else {
                    continue;
                };
                waits += 1;
                assert!(after - before <= WRITERS, "{}", after - before);
            }
        });
    }
}
