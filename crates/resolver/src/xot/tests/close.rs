//! The close of a link over TLS under a paused clock: a fake that holds back its close-notify, and a
//! close that reads its wait before each poll.

use std::future::Future;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::mpsc;
use std::task::Poll;
use std::time::Duration;

use rustls::RootCertStore;
use tokio::time::Instant;

use super::exchange::{Primary, answer, apex, soa, until};
use super::fake::{CLOSE_WAIT, Fake, Reply, Setup, self_signed};
use super::{NAME, by_name, link, open, zone_policy};
use crate::UpstreamError;
use crate::check_soa::CheckFailed;
use crate::xot::hooks::{HOLDS, Holds};
use crate::xot::{LinkFailed, XotCheckFailed, XotClients, ZoneTls};

/// The longest real time that a wait of these tests takes.
const CAP: Duration = Duration::from_secs(5);

/// Two milliseconds, past the rounded tick of the timer of tokio.
pub(super) const TICK: Duration = Duration::from_millis(2);

/// A blocking task that runs until the guard drops. A paused clock of a current-thread runtime
/// does not move on its own while it runs, so only `tokio::time::advance` moves it.
pub(super) struct Still {
    _stop: mpsc::Sender<()>,
}

impl Still {
    pub(super) fn hold() -> Self {
        let (stop, stopped) = mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let _ = stopped.recv();
        });
        Self { _stop: stop }
    }
}

/// Yield to the runtime until `done`, within [`CAP`] of real time, never through the tokio clock.
pub(super) async fn waited_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(start.elapsed() < CAP, "{what} did not come within {CAP:?}");
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The longest real time of a whole paused test, past the caps of its own waits.
const WATCHDOG: Duration = Duration::from_secs(20);

/// Run `test` on a current-thread runtime whose clock is paused, on a thread of its own, and fail
/// where it does not end within [`WATCHDOG`] of real time. A test that waits on the tokio clock
/// while it holds the clock still never ends, and this fails it at the watchdog. Such a test leaves
/// its thread behind.
pub(super) fn paused<F>(test: impl FnOnce() -> F + Send + 'static)
where
    F: Future<Output = ()>,
{
    let (ended, done) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(test());
        let _ = ended.send(());
    });
    match done.recv_timeout(WATCHDOG) {
        Ok(()) => thread.join().unwrap(),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            if let Err(panic) = thread.join() {
                std::panic::resume_unwind(panic);
            }
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("the paused test did not end within {WATCHDOG:?} of real time")
        }
    }
}

/// One poll of `future` by hand, so no advance of the clock polls it.
async fn polled<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

/// A fake that holds its close, and its entry, its policy, its clients and the TLS of its zone.
struct Holding {
    fake: Fake,
    hold: super::fake::CloseHold,
    entry: tadoru_core::EncryptedPrimary,
    policy: crate::xot::PrimaryPolicy,
    clients: XotClients,
    zone: ZoneTls,
}

impl Holding {
    async fn start() -> Self {
        let leaf = self_signed(&[NAME]);
        let mut setup = Setup::dot(leaf.certified());
        let hold = setup.hold_close();
        let fake = Fake::start(setup).await;
        let entry = by_name(NAME, &fake);
        let policy = zone_policy(&entry, &[leaf.pin()], false);
        let clients = XotClients::new(Arc::new(RootCertStore::empty()));
        let zone = ZoneTls::new(&clients, policy.clone()).unwrap();
        Self {
            fake,
            hold,
            entry,
            policy,
            clients,
            zone,
        }
    }
}

/// A fake that holds its close keeps the end of the client at once, which `seen_now` reads with
/// no wait, with its close-notify. It sends none of its own, so the close of the client ends at
/// its bound and not before, and the fake closes its side only at the release.
///
/// Break: a fake that keeps its `Seen` through the tokio clock, a hold that still sends its
/// close-notify, or a hold that ends at the close-notify of the client.
#[test]
fn a_held_close_keeps_the_seen_at_once_and_the_close_waits_to_its_bound() {
    paused(held_close_waits_to_its_bound);
}

async fn held_close_waits_to_its_bound() {
    let _still = Still::hold();
    let mut held = Holding::start().await;
    let gate = open();
    let link = link(
        &held.clients,
        &mut held.zone,
        &held.policy,
        &held.entry,
        &gate,
    )
    .await
    .unwrap();
    let mut closing = pin!(link.close(Instant::now() + super::UNTIL));
    assert!(polled(closing.as_mut()).await.is_pending());
    waited_for("the end of the client", || held.fake.seen_now().len() == 1).await;
    assert!(held.fake.seen_now()[0].clean_close);
    tokio::time::advance(CLOSE_WAIT - TICK).await;
    assert!(
        polled(closing.as_mut()).await.is_pending(),
        "the close ended before its bound"
    );
    tokio::time::advance(TICK * 2).await;
    assert!(polled(closing.as_mut()).await.is_ready());
    assert_eq!(held.hold.closed(), 0, "the fake closed before the release");
    held.hold.release();
    waited_for("the close of the fake", || held.hold.closed() == 1).await;
}

/// A close whose write of the close-notify comes ready only after its wait writes nothing: the
/// wait is read before the poll. The control releases the write before the wait, and the
/// close-notify goes out.
///
/// Break: the close of TLS under `timeout_at`, which polls the write before its timer.
#[test]
fn a_close_whose_write_comes_ready_after_its_wait_writes_nothing() {
    paused(late_write_writes_nothing);
}

async fn late_write_writes_nothing() {
    for late in [true, false] {
        let _still = Still::hold();
        let mut held = Holding::start().await;
        let holds = Arc::new(Holds::default());
        let gate = open();
        let link = HOLDS
            .scope(
                Arc::clone(&holds),
                link(
                    &held.clients,
                    &mut held.zone,
                    &held.policy,
                    &held.entry,
                    &gate,
                ),
            )
            .await
            .unwrap();
        holds.hold_writes();
        let written = holds.written();
        let mut closing = pin!(link.close(Instant::now() + Duration::from_millis(300)));
        assert!(polled(closing.as_mut()).await.is_pending());
        assert_eq!(
            holds.pended(),
            1,
            "the write of the close-notify did not wait"
        );
        let to = match late {
            true => Duration::from_millis(400),
            false => Duration::from_millis(200),
        };
        tokio::time::advance(to).await;
        holds.release_held();
        let ended = polled(closing.as_mut()).await;
        match late {
            true => {
                assert!(ended.is_ready(), "the close went on after its wait");
                assert_eq!(holds.written(), written, "the close wrote after its wait");
            }
            false => assert!(holds.written() > written, "the control wrote nothing"),
        }
    }
}

/// A hold holds only a connection that the client ended. A reply that closes the connection
/// closes it as it says, also while a hold is set: the next exchange of the client finds it
/// closed at once, and the hold closed nothing.
///
/// Break: a hold of every connection, however it ended.
#[tokio::test]
async fn a_reply_that_closes_closes_also_under_a_hold() {
    for abrupt in [true, false] {
        let mut hold = None;
        let mut primary = Primary::with(
            move |_, query| {
                let mut reply = Reply::of(vec![answer(query, vec![soa(7)])]);
                reply.close = true;
                reply.abrupt = abrupt;
                reply
            },
            |setup| hold = Some(setup.hold_close()),
        )
        .await;
        let hold = hold.unwrap();
        let gate = open();
        let mut link = primary.link(&gate).await;
        link.check_soa(&apex(), None, until()).await.unwrap();
        let again = tokio::time::timeout(CAP, link.check_soa(&apex(), None, until())).await;
        // A closed connection, never the end of the wait of the check.
        let lost = |error: &UpstreamError| matches!(error, UpstreamError::ConnectionLost { .. });
        assert!(
            match &again {
                Ok(Err(XotCheckFailed::Link(LinkFailed::Socket(error)))) => lost(error),
                Ok(Err(XotCheckFailed::Check { failed, .. })) => {
                    matches!(&**failed, CheckFailed::Socket(error) if lost(error))
                }
                _ => false,
            },
            "the connection stayed open after a reply that closed it: {again:?}"
        );
        let seen = primary.fake.seen(1).await;
        assert!(!seen[0].clean_close, "the client ended its side");
        assert_eq!(hold.closed(), 0, "the hold closed a connection");
    }
}
