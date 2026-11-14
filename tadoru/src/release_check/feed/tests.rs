//! The deadline of a page alone: a step that is ready at or past it is refused.

use super::*;

fn deadline(after: Duration) -> Deadline {
    Deadline {
        at: Instant::now() + after,
        page: 1,
        whole: false,
    }
}

#[tokio::test(start_paused = true)]
async fn a_step_ready_at_its_deadline_is_refused() {
    let deadline = deadline(Duration::from_secs(1));
    // The step and the timer are due at one instant, and tokio polls the step first.
    let step = async {
        tokio::time::sleep_until(deadline.at).await;
        5
    };
    let failure = deadline.within(step).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::Timeout);
}

#[tokio::test(start_paused = true)]
async fn a_step_ready_past_its_deadline_is_refused() {
    let deadline = deadline(Duration::from_secs(1));
    tokio::time::advance(Duration::from_secs(2)).await;
    let failure = deadline.within(std::future::ready(5)).await.unwrap_err();
    assert_eq!(failure.reason(), Reason::Timeout);
    assert!(deadline.check().is_err());
}

#[tokio::test(start_paused = true)]
async fn a_step_ready_before_its_deadline_passes() {
    let deadline = deadline(Duration::from_secs(1));
    assert_eq!(deadline.within(std::future::ready(5)).await.unwrap(), 5);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(deadline.check().is_err(), "the deadline itself is past");
}

#[tokio::test(start_paused = true)]
async fn a_parse_that_ends_past_the_deadline_is_timeout_whether_it_read_or_failed() {
    let deadline = deadline(Duration::from_secs(1));
    assert_eq!(parsed(b"[]", deadline).unwrap().elements, 0);
    assert_eq!(parsed(b"{", deadline).unwrap_err().reason(), Reason::Body);
    // The parse ended after the deadline: the clock wins over its result.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        parsed(b"[]", deadline).unwrap_err().reason(),
        Reason::Timeout
    );
    assert_eq!(
        parsed(b"{", deadline).unwrap_err().reason(),
        Reason::Timeout
    );
}
