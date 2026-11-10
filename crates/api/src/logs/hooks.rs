//! What a test sees of the ring. It is built for the tests of this crate, and for a debug build
//! with the feature `test-support`, which the tests of the binary turn on. A release build never
//! has it.
//!
//! The writer never waits on a hook: it records a step only after a test armed the probe, takes
//! the record with `try_lock`, skips it where a reader of the record holds it, and keeps at most
//! [`SEEN`] steps. The close records nothing. The octets of the copies that are alive are one
//! counter, which each copy changes as it is made and as it drops (review LR-7A-003).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{Lines, Reader, Step};

/// The most steps that the probe keeps.
pub(super) const SEEN: usize = 4096;

/// The hooks of one ring.
#[derive(Debug, Default)]
pub(super) struct Hooks {
    /// The lines of the backlog, as the writer last set them.
    waiting: AtomicUsize,
    /// Whether a test asked for the steps.
    armed: AtomicBool,
    /// The octets of the copies that the ring made and that are alive.
    pub(super) live: Arc<AtomicUsize>,
    /// The steps since the probe was armed.
    pub(super) seen: Mutex<Vec<Seen>>,
}

/// One step of the protocol, as a test sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub step: Step,
    /// The octets that the ring and its backlog counted at that step.
    pub accounted: usize,
    /// The octets of the copies that the ring made and that were alive at that step.
    pub live: usize,
}

impl Hooks {
    pub(super) fn waiting(&self, lines: usize) {
        self.waiting.store(lines, Ordering::Release);
    }

    /// Record a step, where a test armed the probe and nobody reads the record now.
    pub(super) fn seen(&self, step: Step, accounted: usize) {
        if !self.armed.load(Ordering::Acquire) {
            return;
        }
        let live = self.live.load(Ordering::Relaxed);
        if let Ok(mut seen) = self.seen.try_lock()
            && seen.len() < SEEN
        {
            seen.push(Seen {
                step,
                accounted,
                live,
            });
        }
    }
}

/// A reader that holds the lock of the ring until this drops.
#[derive(Debug)]
pub struct Hold<'a> {
    #[cfg_attr(not(test), expect(dead_code, reason = "held for its drop"))]
    pub(super) lines: MutexGuard<'a, Lines>,
}

impl Reader {
    /// Hold the lock of the ring, as a read does, until the guard drops.
    #[must_use]
    pub fn hold(&self) -> Hold<'_> {
        Hold {
            lines: self
                .ring
                .lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    /// The lines of the backlog, as the writer last set them.
    #[must_use]
    pub fn backlog(&self) -> usize {
        self.ring.hooks.waiting.load(Ordering::Acquire)
    }

    /// Record each step of the protocol from now on.
    pub fn arm(&self) {
        self.ring.hooks.armed.store(true, Ordering::Release);
    }

    /// Each step of the protocol since the probe was armed, in order.
    #[must_use]
    pub fn seen(&self) -> Vec<Seen> {
        self.ring
            .hooks
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The octets of the copies that the ring made and that are alive now.
    #[must_use]
    pub fn live(&self) -> usize {
        self.ring.hooks.live.load(Ordering::Relaxed)
    }
}
