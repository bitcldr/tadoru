//! What a test holds and sees of the reads of `GET /api/logs`: the count of the reads of the ring,
//! a gate after the snapshot, a panic of the next read, and a hold before the handler takes the
//! page. A test build and a debug build with the feature `test-support` have them. A release build
//! never does. Each wait has a bound, so a test that fails ends rather than hangs.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use super::Served;

/// The longest that a read waits at a gate that a test closed.
const HELD: Duration = Duration::from_secs(30);

/// The hooks of one [`Served`].
#[derive(Debug, Default)]
pub(super) struct Hooks {
    /// The reads of the ring that the blocking thread made.
    reads: AtomicUsize,
    /// A gate that each read waits at after its snapshot, where a test set one.
    gate: Mutex<Option<Arc<Gate>>>,
    /// Whether the next read panics after it took its permit.
    panic: AtomicBool,
    /// A hold of the handler after it took its permit, before it spawns the blocking task.
    spawn: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// A hold of the handler after it spawned the blocking task, before it takes the page.
    collect: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Whether a handler reached the point where it takes the page.
    collecting: AtomicBool,
}

/// A gate after the snapshot of a read.
#[derive(Debug, Default)]
pub struct Gate {
    arrived: AtomicUsize,
    open: Mutex<bool>,
    opened: Condvar,
}

impl Gate {
    /// The reads that reached the gate.
    pub fn arrived(&self) -> usize {
        self.arrived.load(Ordering::SeqCst)
    }

    /// Let every read through, now and later.
    pub fn open(&self) {
        *self.open.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.opened.notify_all();
    }
}

impl Hooks {
    /// Count a read of the ring, and panic where the test asked for it.
    pub(super) fn read(&self) {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.panic.swap(false, Ordering::SeqCst) {
            #[allow(clippy::panic)]
            {
                panic!("hunter2 in a read of the log of a test");
            }
        }
    }

    /// Wait at the gate, where a test set one, until it opens or [`HELD`] passes.
    pub(super) fn gate(&self) {
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(gate) = gate else {
            return;
        };
        gate.arrived.fetch_add(1, Ordering::SeqCst);
        let open = gate.open.lock().unwrap_or_else(PoisonError::into_inner);
        let _open = gate
            .opened
            .wait_timeout_while(open, HELD, |open| !*open)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// Wait, where a test set a hold of the spawn, until it lets the handler go on.
    pub(super) async fn spawn(&self) {
        held(&self.spawn).await;
    }

    /// Say that a handler reached the point where it takes the page, and wait, where a test set a
    /// hold of it, until it lets the handler go on.
    pub(super) async fn collect(&self) {
        self.collecting.store(true, Ordering::SeqCst);
        held(&self.collect).await;
    }
}

/// Wait on the hold in `slot`, where a test set one, for [`HELD`] at most.
async fn held(slot: &Mutex<Option<Arc<tokio::sync::Notify>>>) {
    let hold = slot.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(hold) = hold {
        let _ = tokio::time::timeout(HELD, hold.notified()).await;
    }
}

impl Served {
    /// The reads of the ring that this route made.
    pub fn reads_made(&self) -> usize {
        self.hooks.reads.load(Ordering::SeqCst)
    }

    /// The permits of the reads that are free.
    pub fn permits_left(&self) -> usize {
        self.reads.available_permits()
    }

    /// Hold each read after its snapshot, until the gate opens.
    pub fn hold_reads(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate::default());
        *self
            .hooks
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&gate));
        gate
    }

    /// Make the next read panic after it took its permit.
    pub fn panic_next(&self) {
        self.hooks.panic.store(true, Ordering::SeqCst);
    }

    /// Hold each handler after it took its permit and before it spawns its blocking task, until
    /// the test notifies the hold.
    pub fn hold_spawn(&self) -> Arc<tokio::sync::Notify> {
        set(&self.hooks.spawn)
    }

    /// Hold each handler after it spawned its blocking task and before it takes the page, until
    /// the test notifies the hold.
    pub fn hold_collect(&self) -> Arc<tokio::sync::Notify> {
        set(&self.hooks.collect)
    }

    /// Clear the holds of the spawn and of the take of the page, so later handlers go on.
    pub fn clear_spawn_and_collect_holds(&self) {
        *self
            .hooks
            .spawn
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        *self
            .hooks
            .collect
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Whether a handler reached the point where it takes the page.
    pub fn collecting(&self) -> bool {
        self.hooks.collecting.load(Ordering::SeqCst)
    }
}

/// Set a new hold in `slot`, and give it to the test.
fn set(slot: &Mutex<Option<Arc<tokio::sync::Notify>>>) -> Arc<tokio::sync::Notify> {
    let hold = Arc::new(tokio::sync::Notify::new());
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&hold));
    hold
}
