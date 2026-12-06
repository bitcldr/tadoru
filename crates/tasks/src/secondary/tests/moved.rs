//! A deadline that moved under the task: the expiry of a copy that a newer copy replaced, where the
//! task never read the cell of the newer one.

use super::*;

/// A load of a newer copy whose try gives no read of the book at its end, as one whose read timed
/// out, leaves the task with the cell of the copy before. At the deadline of that cell, the task
/// asks the applier once to expire the copy, which answers that the deadline moved, and the task
/// follows the newer copy from then on: the state is never `expired`, and the zone serves on.
/// Breaks: an answer that the deadline moved, which leaves the expiry to start again; the cell of
/// the copy before, kept after that answer.
#[tokio::test(start_paused = true)]
async fn a_deadline_that_moved_under_a_newer_copy_expires_nothing() {
    let (primary, running) = one((1000, 100, 1100)).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.served("copy.test"), (Some(10), None));
    let first = running.deadline("copy.test");
    let hooks = &running.shared.hooks;
    hooks.lose_book.store(true, Ordering::SeqCst);
    primary.set("copy.test", |served| served.serial = 11);
    running.tries_end(2, Duration::from_secs(1100)).await;
    assert!(
        !hooks.lose_book.load(Ordering::SeqCst),
        "the try of the newer copy gave no book"
    );
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert!(running.deadline("copy.test") > first);
    assert_eq!(hooks.expiries.load(Ordering::SeqCst), 0);
    // The clock moves by hand, a second at a time: a task that asks the applier again and again
    // keeps a blocking thread busy, which holds a paused clock, so the test fails at the second
    // call and does not wait for good.
    let real = std::time::Instant::now() + Duration::from_secs(20);
    while running.shared.wall.now() <= first + Duration::from_secs(60) {
        assert!(
            hooks.expiries.load(Ordering::SeqCst) <= 1,
            "the expiry of the deadline before started again"
        );
        assert!(
            std::time::Instant::now() < real,
            "waited for the deadline of the copy before"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(
        hooks.expiries.load(Ordering::SeqCst),
        1,
        "one call of the applier for the deadline of the copy before"
    );
    assert_eq!(running.state("copy.test"), CopyState::Fresh);
    assert_eq!(running.served("copy.test"), (Some(11), None));
    assert_eq!(running.ended(), 2, "no try came between");
}
