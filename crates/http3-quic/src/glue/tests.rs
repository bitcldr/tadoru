#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

use super::Budget;

/// A waker that counts its wakes.
#[derive(Default)]
struct Counting(AtomicUsize);

impl Wake for Counting {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A stream that asks again and again while the budget is full keeps one waker, whether each ask
/// brings the same waker or a new one. A release wakes it once, and a stream that ends leaves none
/// (review H3-X-103).
#[test]
fn a_stream_that_waits_keeps_one_waker() {
    let mut budget = Budget::new(100);
    let first = Arc::new(Counting::default());
    let same = Waker::from(Arc::clone(&first));
    assert!(budget.reserve(1, &same, 90));
    for _ in 0..1000 {
        assert!(!budget.reserve(2, &same, 20));
    }
    assert_eq!(budget.waiting.len(), 1);
    let other = Arc::new(Counting::default());
    for _ in 0..1000 {
        assert!(!budget.reserve(2, &Waker::from(Arc::clone(&other)), 20));
    }
    assert_eq!(budget.waiting.len(), 1);
    assert!(!budget.reserve(3, &same, 20));
    assert_eq!(budget.waiting.len(), 2);
    budget.waiting.remove(&3);
    assert_eq!(budget.waiting.len(), 1);

    for waker in budget.release(90).into_values() {
        waker.wake();
    }
    assert_eq!(budget.waiting.len(), 0);
    assert_eq!(
        other.0.load(Ordering::SeqCst),
        1,
        "the last waker kept wakes once"
    );
    assert_eq!(
        first.0.load(Ordering::SeqCst),
        0,
        "a waker that was replaced does not"
    );
    assert!(
        budget.reserve(2, &same, 20),
        "room once the holder gave it back"
    );
    assert_eq!(budget.held, 20);
}

/// An empty budget always gives, so a frame larger than the bound still passes alone.
#[test]
fn an_empty_budget_gives_one_frame_whatever_its_size() {
    let mut budget = Budget::new(10);
    let waker = Waker::noop();
    assert!(budget.reserve(1, waker, 100));
    assert!(!budget.reserve(2, waker, 1));
    let _ = budget.release(100);
    assert!(budget.reserve(2, waker, 1));
}
