//! The deadlines of a [`Watch`], on a paused clock that the test moves by hand, and the body that
//! it hands back.

use std::sync::mpsc;

use http_body_util::BodyExt as _;

use super::*;

/// A gate of a test in the gap of [`Watch::expired`] between the read of the deadlines and the
/// wait: it says that a wait arrived, and holds it until the test lets it go.
pub(super) struct Gap {
    arrived: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

/// Hold a wait of `watch` at its gap, where a test set one.
pub(super) fn gap(watch: &Watch) {
    let gate = watch
        .0
        .gap
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(gate) = gate {
        let _ = gate.arrived.send(());
        let _ = gate.release.recv_timeout(Duration::from_secs(10));
    }
}

/// The bytes of a body of a test, with a token that says whether they are alive.
struct Held {
    octets: Vec<u8>,
    _alive: Arc<()>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.octets
    }
}

/// Bytes of `length` octets, and the weak handle of their token.
fn held(length: usize) -> (Held, Weak<()>) {
    let alive = Arc::new(());
    let weak = Arc::downgrade(&alive);
    (
        Held {
            octets: vec![b'x'; length],
            _alive: alive,
        },
        weak,
    )
}

/// Let the tasks of this runtime run until each waits again.
async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// The earliest deadline is that of a body that waits, `overdue` holds from it on, and the bodies
/// that went out are pruned. Break: a `due` or an `overdue` that counts a body that went out.
#[tokio::test(start_paused = true)]
async fn a_watch_names_the_earliest_body_that_waits() {
    let watch = Watch::new();
    assert_eq!(watch.due(), None);
    let start = Instant::now();
    let first = watch.register_by(held(1).0, start + Duration::from_secs(10));
    let second = watch.register_by(held(1).0, start + Duration::from_secs(20));
    let third = watch.register_by(held(1).0, start + Duration::from_secs(30));
    assert_eq!(watch.due(), Some(start + Duration::from_secs(10)));
    drop(first);
    assert_eq!(watch.due(), Some(start + Duration::from_secs(20)));
    assert!(!watch.overdue(start + Duration::from_secs(19)));
    assert!(watch.overdue(start + Duration::from_secs(20)));
    assert!(
        !watch.overdue(start + Duration::from_secs(10)),
        "a body that went out"
    );
    drop((second, third));
    assert_eq!(watch.due(), None);
    assert!(
        watch.bodies().is_empty(),
        "the bodies that went out are pruned"
    );
    assert!(!watch.overdue(start + Duration::from_secs(60)));
}

/// `register` gives a body the deadline of 30 seconds from now (review LB1-A-003). Break: another
/// deadline.
#[tokio::test(start_paused = true)]
async fn a_body_has_thirty_seconds() {
    let watch = Watch::new();
    let start = Instant::now();
    let _body = watch.register(held(1).0);
    assert_eq!(watch.due(), Some(start + Duration::from_secs(30)));
}

/// `expired` resolves at the deadline of a body that waits, and not a moment before. Break: a wait
/// that resolves at the first deadline whether or not its body waits.
#[tokio::test(start_paused = true)]
async fn a_body_that_waits_expires_at_its_deadline() {
    let watch = Watch::new();
    let _body = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(30));
    let waiting = tokio::spawn({
        let watch = watch.clone();
        async move { watch.expired().await }
    });
    settle().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    settle().await;
    assert!(!waiting.is_finished(), "it expired before its deadline");
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert!(waiting.is_finished(), "it did not expire at its deadline");
}

/// A body that goes out in time never expires, and the wait goes on for the next body. Break: an
/// `expired` that resolves at a deadline of a body that went out.
#[tokio::test(start_paused = true)]
async fn a_body_that_went_out_never_expires() {
    let watch = Watch::new();
    let body = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(30));
    let waiting = tokio::spawn({
        let watch = watch.clone();
        async move { watch.expired().await }
    });
    settle().await;
    tokio::time::advance(Duration::from_secs(10)).await;
    let read = body.collect().await.unwrap().to_bytes();
    assert_eq!(read.len(), 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert!(!waiting.is_finished(), "a body that went out expired");
    let _next = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(30));
    settle().await;
    tokio::time::advance(Duration::from_secs(30)).await;
    settle().await;
    assert!(waiting.is_finished(), "the next body did not expire");
}

/// A body registered while a wait sleeps on a later deadline wakes it, so the earlier deadline
/// holds. Break: no notification at a registration.
#[tokio::test(start_paused = true)]
async fn a_body_registered_while_the_wait_sleeps_wakes_it() {
    let watch = Watch::new();
    let _later = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(300));
    let waiting = tokio::spawn({
        let watch = watch.clone();
        async move { watch.expired().await }
    });
    settle().await;
    let _sooner = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(5));
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
    assert!(
        waiting.is_finished(),
        "the sooner body did not wake the wait"
    );
}

/// A body registered in the gap between the read of the deadlines, which found none, and the wait
/// still wakes the wait, because the notification is kept for it (reviews LB1-001 and LB1-A-001).
/// The wait is held at that gap by a gate of the test. Break: `notify_waiters`, which wakes only
/// the waits that already wait, in place of `notify_one`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_registered_in_the_gap_wakes_the_wait() {
    let watch = Watch::new();
    let (arrived, at_gap) = mpsc::channel();
    let (release, released) = mpsc::channel();
    *watch.0.gap.lock().unwrap() = Some(Gap {
        arrived,
        release: released,
    });
    let waiting = tokio::spawn({
        let watch = watch.clone();
        async move { watch.expired().await }
    });
    tokio::task::spawn_blocking(move || at_gap.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the wait reached the gap");
    let _body = watch.register_by(held(1).0, Instant::now() + Duration::from_millis(100));
    release.send(()).unwrap();
    let done = tokio::time::timeout(Duration::from_secs(10), waiting).await;
    assert!(
        matches!(done, Ok(Ok(()))),
        "the body registered in the gap was lost"
    );
}

/// The watch drops the bytes of a body that is not sent at its deadline, at once, and the body
/// then ends with an error. A body whose deadline is later keeps its bytes. Break: `drop_overdue`
/// that leaves the bytes in place.
#[tokio::test(start_paused = true)]
async fn an_overdue_body_loses_its_bytes_at_once() {
    let watch = Watch::new();
    let start = Instant::now();
    let (bytes, alive) = held(4);
    let mut late = watch.register_by(bytes, start + Duration::from_secs(30));
    let (bytes, kept) = held(4);
    let mut later = watch.register_by(bytes, start + Duration::from_secs(60));
    assert_eq!(watch.drop_overdue(start + Duration::from_secs(29)), 0);
    assert!(alive.strong_count() > 0);
    assert_eq!(watch.drop_overdue(start + Duration::from_secs(30)), 1);
    assert_eq!(
        alive.strong_count(),
        0,
        "the bytes of the overdue body are alive"
    );
    assert!(kept.strong_count() > 0, "a later body lost its bytes");
    assert!(matches!(late.frame().await, Some(Err(NotTaken))));
    assert!(matches!(later.frame().await, Some(Ok(_))));
    assert!(
        !watch.overdue(start + Duration::from_secs(45)),
        "a dropped body is overdue"
    );
}

/// A body copies its bytes out in chunks of 16 KiB, with its exact size, and drops them with its
/// last chunk. So the transport keeps copies, and the bytes go as the last chunk goes out. Break:
/// the bytes kept until the body drops.
#[tokio::test]
async fn a_body_sends_its_bytes_in_chunks() {
    let watch = Watch::new();
    let (bytes, alive) = held(40 * 1024);
    let mut body = watch.register_by(bytes, Instant::now() + Duration::from_secs(30));
    assert_eq!(hyper::body::Body::size_hint(&body).exact(), Some(40 * 1024));
    let mut sizes = Vec::new();
    while let Some(frame) = body.frame().await {
        let chunk = frame.unwrap().into_data().unwrap();
        sizes.push(chunk.len());
        if sizes.len() < 3 {
            assert!(
                alive.strong_count() > 0,
                "the bytes went before the last chunk"
            );
        }
    }
    assert_eq!(sizes, [16 * 1024, 16 * 1024, 8 * 1024]);
    assert_eq!(alive.strong_count(), 0, "the bytes outlived the last chunk");
    assert!(hyper::body::Body::is_end_stream(&body));
    drop(body);
    assert_eq!(watch.due(), None);
}

/// A lock that a panic poisoned is taken back, and the watch goes on.
#[tokio::test(start_paused = true)]
async fn a_poisoned_watch_goes_on() {
    let watch = Watch::new();
    let held_watch = watch.clone();
    let _ = std::thread::spawn(move || {
        let _bodies = held_watch.0.bodies.lock().unwrap();
        #[allow(clippy::panic)]
        {
            panic!("a panic of a test under the lock of a watch");
        }
    })
    .join();
    assert!(watch.0.bodies.is_poisoned());
    let _body = watch.register_by(held(1).0, Instant::now() + Duration::from_secs(1));
    assert!(watch.due().is_some());
}
