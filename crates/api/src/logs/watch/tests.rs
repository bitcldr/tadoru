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

thread_local! {
    /// A step of a test that runs in the drop of a body, between the drop of its source and its
    /// wait for a flush, once.
    static IN_DROP: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the step of a test in the drop of a body, where one is set on this thread.
pub(super) fn in_drop() {
    if let Some(step) = IN_DROP.with(|slot| slot.borrow_mut().take()) {
        step();
    }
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

/// `register` gives a body the deadline of 30 seconds from now. Break: another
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
/// still wakes the wait, because the notification is kept for it. The wait is held at that gap by a
/// gate of the test. Break: `notify_waiters`, which wakes only the waits that already wait, in
/// place of `notify_one`.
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

/// A store of the query log on the disk of a temporary directory, with `rows` rows, and the
/// source of the chunks of a page of every row, each chunk with a share of the lease of its read.
#[cfg(debug_assertions)]
fn leased_page(
    rows: u64,
) -> (
    tempfile::TempDir,
    query_log::Running,
    impl FnMut() -> Option<query_log::BodyChunk> + Send + 'static,
) {
    let dir = tempfile::tempdir().unwrap();
    let running = query_log::testing::store_on_disk(dir.path(), query_log::Privacy::STORE_ALL);
    for n in 0..rows {
        let mut facts = query_log::testing::facts(1_000 + n as i64, 1, 0, query_log::Source::Cache);
        facts.name = Some(query_log::testing::name(&format!("host-{n}.example.")));
        running.log.record_stamped(query_log::testing::row(facts));
    }
    query_log::testing::until_rows(&running.store, usize::try_from(rows).unwrap());
    let flow = running.store.flow().unwrap();
    let filter = query_log::Filter::default();
    let mut body = flow
        .page(&query_log::Ask {
            from: i64::MIN,
            to: i64::MAX,
            order: query_log::Order {
                sort: query_log::Sort::Time,
                direction: query_log::Direction::Descending,
            },
            cursor: query_log::Cursor::Newest,
            limit: 1000,
            filter: &filter,
        })
        .unwrap();
    (dir, running, move || body.next_chunk())
}

/// The leases of the reads of `running` that are out now.
#[cfg(debug_assertions)]
fn leases(running: &query_log::Running) -> u64 {
    query_log::testing::leases(&running.store).unwrap()
}

/// A leased body whose source gave its last chunk stays out while the transport holds that
/// chunk, also once the body itself dropped, and so does the lease of its read. Once the
/// transport drops the chunk, the body is done and the lease goes. Break: let the slot stop
/// waiting once its source ended, and the watch forgets the chunk that the transport holds.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_leased_body_waits_while_the_transport_holds_its_last_chunk() {
    let (_dir, running, next) = leased_page(3);
    let watch = Watch::new();
    let mut body = watch.register_leased_by(next, Instant::now() + Duration::from_secs(30));
    let mut held = Vec::new();
    while let Some(frame) = body.frame().await {
        held.push(frame.unwrap().into_data().unwrap());
    }
    assert!(!held.is_empty(), "the page gave no chunk");
    drop(body);
    assert!(watch.due().is_some(), "the transport holds a chunk");
    assert!(
        leases(&running) > 0,
        "the chunk holds no share of the lease"
    );
    drop(held);
    assert_eq!(watch.due(), None, "the body is done");
    assert_eq!(leases(&running), 0);
}

/// A leased body past its deadline, with a chunk that the transport still holds, fires its expiry
/// once: the watch drops its source, and a later wait of the watch does not wake for it again,
/// though the chunk is still out until the close of the connection drops it. Break: keep the
/// slot waiting past its expiry, and the next wait wakes at once, on every turn.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_leased_body_past_its_deadline_fires_its_expiry_once() {
    let (_dir, running, next) = leased_page(3);
    let watch = Watch::new();
    let mut body = watch.register_leased_by(next, Instant::now() + Duration::from_secs(1));
    let chunk = body.frame().await.unwrap().unwrap().into_data().unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(1), watch.expired())
        .await
        .expect("the expiry fired at the deadline");
    assert_eq!(watch.drop_overdue(Instant::now()), 1);
    let again = tokio::spawn({
        let watch = watch.clone();
        async move { watch.expired().await }
    });
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    settle().await;
    assert!(!again.is_finished(), "the expiry fired again");
    assert_eq!(watch.drop_overdue(Instant::now()), 0);
    again.abort();
    assert!(
        leases(&running) > 0,
        "the chunk that is out holds its share"
    );
    drop((chunk, body));
    assert_eq!(leases(&running), 0);
}

/// A transport of a test whose flush waits while its gate is shut, as a socket whose peer reads
/// nothing, and which takes every write.
#[cfg(debug_assertions)]
struct Gated(Arc<std::sync::atomic::AtomicBool>);

#[cfg(debug_assertions)]
impl tokio::io::AsyncRead for Gated {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

#[cfg(debug_assertions)]
impl tokio::io::AsyncWrite for Gated {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            true => Poll::Ready(Ok(())),
            false => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A flush of `io`, once: whether it ended.
#[cfg(debug_assertions)]
fn flush(io: &mut Flushed<Gated>) -> bool {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    tokio::io::AsyncWrite::poll_flush(Pin::new(io), &mut cx).is_ready()
}

/// A leased body on a transport that counts its flushes keeps the lease of its read past the drop
/// of its last chunk and of itself, while the transport can still hold its bytes, as in a buffer
/// of TLS: until a flush that ends after the last chunk dropped. A flush that ended before it
/// does not count, and one that waits does not either. The watch sees the body as out
/// meanwhile, so its expiry can still fire. Break: give the lease back as the body drops, and it
/// goes while the transport still holds the bytes.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_leased_body_keeps_its_lease_until_a_flush_of_its_transport_ends() {
    let (_dir, running, next) = leased_page(3);
    let watch = Watch::new();
    let open = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut io = watch.io(Gated(Arc::clone(&open)));
    let mut body = watch.register_leased_by(next, Instant::now() + Duration::from_secs(30));
    let mut held = Vec::new();
    while let Some(frame) = body.frame().await {
        held.push(frame.unwrap().into_data().unwrap());
    }
    assert!(!held.is_empty(), "the page gave no chunk");
    // A flush before the last chunk dropped says nothing of the bytes of that chunk.
    assert!(flush(&mut io));
    drop((held, body));
    assert!(leases(&running) > 0, "the lease went with the last chunk");
    assert!(watch.due().is_some(), "the watch forgot the body");
    open.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(!flush(&mut io));
    assert!(
        leases(&running) > 0,
        "a flush that waits gave the lease back"
    );
    open.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(flush(&mut io));
    assert_eq!(leases(&running), 0, "a flush that ended kept the lease");
    assert_eq!(watch.due(), None, "the body is done");
    drop(io);
}

/// A leased body whose transport never flushes past its deadline fires its expiry once, and the
/// lease stays until the transport drops, as the close of the connection drops it by the shutdown
/// bound from the deadline: the bytes can still be in its buffers. The deadline that the close
/// counts from is the deadline of the body, also seen 3 seconds late. A body that drops after the
/// transport dropped gives its lease back at once. Breaks: let the drop of the transport leave the
/// holds that wait, and the lease stays for ever; count the bound from the moment of the look.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_leased_body_whose_transport_drops_gives_its_lease_back() {
    let (_dir, running, next) = leased_page(3);
    let watch = Watch::new();
    let io = watch.io(Gated(Arc::new(std::sync::atomic::AtomicBool::new(false))));
    let at = Instant::now() + Duration::from_secs(1);
    let mut body = watch.register_leased_by(next, at);
    while let Some(frame) = body.frame().await {
        drop(frame.unwrap());
    }
    drop(body);
    assert!(leases(&running) > 0, "the lease went before a flush");
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::timeout(Duration::from_secs(1), watch.expired())
        .await
        .expect("the expiry fired at the deadline");
    // The task can see the expiry late: the bound counts from the deadline, not from that look.
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(watch.overdue_since(Instant::now()), Some(at));
    assert_eq!(watch.drop_overdue(Instant::now()), 1);
    assert!(leases(&running) > 0, "the expiry gave the lease back early");
    drop(io);
    assert_eq!(
        leases(&running),
        0,
        "the drop of the transport kept the lease"
    );

    let (_dir, running, next) = leased_page(3);
    let mut body = watch.register_leased_by(next, Instant::now() + Duration::from_secs(30));
    let chunk = body.frame().await.unwrap().unwrap();
    drop((chunk, body));
    assert_eq!(
        leases(&running),
        0,
        "a body with no transport kept the lease"
    );
}

/// A leased body that drops while its transport has not flushed its last chunk stays out at each
/// moment of the drop, so the connection never prunes it: in the drop, between the drop of the
/// source and the wait for a flush, the watch still names its deadline. Break: let a slot whose
/// hold is there stop waiting, and the watch forgets the body in that moment.
#[cfg(debug_assertions)]
#[tokio::test(start_paused = true)]
async fn a_leased_body_stays_out_through_its_drop() {
    let (_dir, running, next) = leased_page(3);
    let watch = Watch::new();
    let io = watch.io(Gated(Arc::new(std::sync::atomic::AtomicBool::new(false))));
    let mut body = watch.register_leased_by(next, Instant::now() + Duration::from_secs(30));
    while let Some(frame) = body.frame().await {
        drop(frame.unwrap());
    }
    let seen = Arc::new(Mutex::new(None));
    IN_DROP.with(|slot| {
        let (watch, seen) = (watch.clone(), Arc::clone(&seen));
        *slot.borrow_mut() = Some(Box::new(move || {
            *seen.lock().unwrap() = Some(watch.due());
        }));
    });
    drop(body);
    assert!(
        matches!(*seen.lock().unwrap(), Some(Some(_))),
        "the watch forgot the body in its drop"
    );
    assert!(watch.due().is_some(), "the body waits for its flush");
    assert!(leases(&running) > 0);
    drop(io);
    assert_eq!(leases(&running), 0);
}
