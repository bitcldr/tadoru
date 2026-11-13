//! The tests of the shared steps: the edge of the deadline, on a clock that only the test moves.

use std::time::Duration;

use tokio::time::Instant;

use super::*;

/// A step that is done exactly at the deadline does not count, and one done a millisecond before it
/// does, the control (review DT-003). Each step is a timer of the paused clock, so it ends at the
/// instant that the test names.
#[tokio::test(start_paused = true)]
async fn a_step_done_at_the_deadline_is_late() {
    let deadline = Instant::now() + Duration::from_millis(100);
    let at = within(deadline, async {
        tokio::time::sleep_until(deadline).await;
        7
    })
    .await;
    assert!(matches!(at, Within::Late(7)), "{at:?}");

    let deadline = Instant::now() + Duration::from_millis(100);
    let before = within(deadline, async {
        tokio::time::sleep_until(deadline - Duration::from_millis(1)).await;
        7
    })
    .await;
    assert!(matches!(before, Within::Done(7)), "{before:?}");

    let deadline = Instant::now() + Duration::from_millis(100);
    let never = within(deadline, std::future::pending::<u8>()).await;
    assert!(matches!(never, Within::Expired), "{never:?}");
    assert!(matches!(
        within(Instant::now(), async { 7 }).await,
        Within::Expired
    ));
}

/// At the connect of a stream, a port in use and an address that this machine does not hold are a
/// failed bind, and the rest is the mapping of every other step (review DT-A-007).
#[test]
fn a_connect_that_cannot_bind_is_a_failed_bind() {
    let heard = Heard::default();
    for kind in [ErrorKind::AddrInUse, ErrorKind::AddrNotAvailable] {
        assert_eq!(
            connect_failed(kind, &heard),
            AttemptOutcome::Local(Local::Bind(kind))
        );
    }
    assert_eq!(
        connect_failed(ErrorKind::ConnectionRefused, &heard),
        AttemptOutcome::Unreachable(ErrorKind::ConnectionRefused)
    );
    assert_eq!(
        connect_failed(ErrorKind::PermissionDenied, &heard),
        AttemptOutcome::Local(Local::Socket(ErrorKind::PermissionDenied))
    );
}

/// A verdict that the clock reads at the deadline or after it is late: it gives the octets that
/// came, or the silence where none came, and one before the deadline stands (review DH10-003).
#[test]
fn a_verdict_at_the_deadline_is_late() {
    let heard = Heard::default();
    let deadline = Instant::now() + Duration::from_secs(1);
    let verdict = || AttemptOutcome::Malformed(Broken::Keepalive);
    assert_eq!(
        judged(
            verdict(),
            12,
            deadline,
            deadline - Duration::from_millis(1),
            &heard
        ),
        verdict()
    );
    assert_eq!(
        judged(verdict(), 12, deadline, deadline, &heard),
        AttemptOutcome::Timeout(Timeout::Partial { got: 12 })
    );
    assert_eq!(
        judged(
            verdict(),
            0,
            deadline,
            deadline + Duration::from_secs(1),
            &heard
        ),
        AttemptOutcome::Timeout(Timeout::Silent)
    );
}
