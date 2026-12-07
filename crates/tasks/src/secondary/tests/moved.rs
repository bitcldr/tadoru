//! A deadline that moved under the task: the expiry of a copy whose cell a check moved later while
//! the expiry waited for the applier.

use super::notified::from_host;
use super::*;

/// The race that a check wins. Copy 10 has 30 seconds left, and at its deadline the call of its
/// expiry waits at its hook. A NOTIFY starts a try, whose check moves the cell of the copy two
/// hours later. The hook then lets the call go with the deadline that passed, and the applier
/// answers that the deadline moved. The zone serves on and stays `fresh`, and no other call comes,
/// as the cell moved later. Coverage of the race, with no break of its own: the tests of the gate and of
/// a cell that moves back hold the rest.
#[tokio::test(start_paused = true)]
// The test holds the lock of the hook across its waits on purpose: the call waits on it on its
// blocking thread, not on this one.
#[allow(clippy::await_holding_lock)]
async fn a_check_during_an_expiry_keeps_the_zone_serving() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: (3600, 600, 7200),
            expire: Some(30),
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let first = running.deadline("copy.test");
    let hooks = &running.shared.hooks;
    let held = hooks.hold_expiry.lock().unwrap();
    // The clock moves by hand, as a call that waits holds a blocking thread, which holds a paused
    // clock.
    let real = std::time::Instant::now() + Duration::from_secs(20);
    while hooks.expiries.load(Ordering::SeqCst) == 0 {
        assert!(
            std::time::Instant::now() < real,
            "waited for the call of the expiry"
        );
        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    primary.set("copy.test", |served| served.expire = None);
    assert!(running.notify("copy.test", from_host(&primary), None).await);
    until_stopped("the check", || running.deadline("copy.test") > first).await;
    drop(held);
    until_stopped("the answer of the expiry", || {
        hooks.expiry_answers.load(Ordering::SeqCst) == 1
    })
    .await;
    until_stopped("the end of the try", || running.ended() == 2).await;
    for _ in 0..120 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(hooks.expiries.load(Ordering::SeqCst), 1, "one call");
    assert_eq!(running.state("copy.test"), CopyState::Fresh);
    assert_eq!(running.served("copy.test"), (Some(10), None));
    assert_eq!(running.ended(), 2, "no try came between");
}
