//! The points of the hooks of `xot` in a test, which only a test build holds.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// A point that one call reaches, where a test can hold it until it lets it go.
#[derive(Debug, Default)]
pub(crate) struct Step {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

impl Step {
    /// A step that holds the call that reaches it.
    pub(crate) fn held() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A step that only tells that a call reached it.
    pub(crate) fn passing() -> Arc<Self> {
        let step = Self::default();
        step.release();
        Arc::new(step)
    }

    pub(crate) fn reach(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = true;
        self.changed.notify_all();
        while !state.1 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait until a call reached the step.
    pub(crate) fn wait_reached(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.0 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait until a call reached the step, at most `cap`. `false` where none reached it in time.
    pub(crate) fn wait_reached_for(&self, cap: std::time::Duration) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (state, _) = self
            .changed
            .wait_timeout_while(state, cap, |state| !state.0)
            .unwrap_or_else(PoisonError::into_inner);
        state.0
    }

    /// Let the call that reached the step go on.
    pub(crate) fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.1 = true;
        self.changed.notify_all();
    }
}

/// The steps of the next calls of `show`, or of a send of a gated socket, one of each list for
/// each call, in the order of the calls: one before the lock, one inside it, between the gate or
/// the take of the turn and the send or the store.
#[derive(Debug, Default)]
pub(crate) struct Pauses {
    before_lock: Mutex<VecDeque<Option<Arc<Step>>>>,
    inside_lock: Mutex<VecDeque<Option<Arc<Step>>>>,
}

impl Pauses {
    /// Give the next call that has none yet the step `before_lock` and the step `inside_lock`.
    pub(crate) fn plan(&self, before_lock: Option<Arc<Step>>, inside_lock: Option<Arc<Step>>) {
        held(&self.before_lock).push_back(before_lock);
        held(&self.inside_lock).push_back(inside_lock);
    }

    pub(crate) fn before_lock(&self) {
        // The step is taken first, so the lock of the list is gone before the call waits.
        let step = held(&self.before_lock).pop_front().flatten();
        if let Some(step) = step {
            step.reach();
        }
    }

    pub(crate) fn inside_lock(&self) {
        // The step is taken first, so the lock of the list is gone before the call waits.
        let step = held(&self.inside_lock).pop_front().flatten();
        if let Some(step) = step {
            step.reach();
        }
    }
}

fn held<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

tokio::task_local! {
    /// The holds of the stream of the links that a test starts in this scope.
    pub(crate) static HOLDS: Arc<Holds>;
    /// Called before each read of a frame of an exchange, in a test that sets it.
    pub(crate) static BEFORE_FRAME: Arc<dyn Fn() + Send + Sync>;
    /// Called as an exchange gives its result or opens the link again, in a test that sets it.
    pub(crate) static BEFORE_RESULT: Arc<dyn Fn() + Send + Sync>;
}

/// `tcp` as the stream of a link: held where the scope of the test sets holds.
pub(crate) fn wrapped(tcp: TcpStream) -> Held {
    Held {
        inner: tcp,
        holds: HOLDS.try_with(Arc::clone).ok(),
    }
}

/// Call the hook of the scope before a read of a frame.
pub(crate) fn before_frame() {
    let _ = BEFORE_FRAME.try_with(|hook| hook());
}

/// Call the hook of the scope as an exchange gives its result.
pub(crate) fn before_result() {
    let _ = BEFORE_RESULT.try_with(|hook| hook());
}

/// What a test holds of the writes of a stream, and the octets that reached the TCP stream.
#[derive(Debug, Default)]
pub(crate) struct Holds {
    state: Mutex<HoldState>,
}

#[derive(Debug, Default)]
struct HoldState {
    /// Every write waits until the test lets it go.
    writes: bool,
    /// The next write answers `Pending` once, and wakes its task at once.
    pend_once: bool,
    /// The octets that reached the TCP stream since the make.
    written: usize,
    /// The writes that the hold answered with `Pending`.
    pended: usize,
    waker: Option<Waker>,
}

impl Holds {
    /// The writes that the hold answered with `Pending`.
    pub(crate) fn pended(&self) -> usize {
        held(&self.state).pended
    }

    /// Let the writes go, where the hold answered `Pending` to one before: a test of an I/O that
    /// comes ready late proves nothing if the I/O never waited.
    pub(crate) fn release_held(&self) {
        assert!(self.pended() > 0, "the hold answered no write with Pending");
        self.release();
    }

    /// Hold each write from now on.
    pub(crate) fn hold_writes(&self) {
        held(&self.state).writes = true;
    }

    /// Let the writes go.
    pub(crate) fn release(&self) {
        let mut state = held(&self.state);
        state.writes = false;
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
    }

    /// Answer `Pending` once to the next write.
    pub(crate) fn pend_once(&self) {
        held(&self.state).pend_once = true;
    }

    /// The octets that reached the TCP stream.
    pub(crate) fn written(&self) -> usize {
        held(&self.state).written
    }
}

/// The TCP stream of a link under the holds of a test.
#[derive(Debug)]
pub(crate) struct Held {
    inner: TcpStream,
    holds: Option<Arc<Holds>>,
}

impl AsyncRead for Held {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Held {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(holds) = &this.holds {
            let mut state = held(&holds.state);
            if state.writes {
                state.waker = Some(cx.waker().clone());
                state.pended += 1;
                return Poll::Pending;
            }
            if state.pend_once {
                state.pend_once = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let (Some(holds), Poll::Ready(Ok(octets))) = (&this.holds, &polled) {
            held(&holds.state).written += octets;
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

tokio::task_local! {
    /// The gated sockets of the links over QUIC that a test makes in this scope.
    pub(crate) static SOCKETS: Arc<Mutex<Vec<Arc<crate::xot::socket::GatedSocket>>>>;
    /// Called after the write of a query over QUIC and before its FIN, in a test that sets it.
    pub(crate) static BEFORE_FINISH: Arc<dyn Fn() + Send + Sync>;
    /// Called once a stream of a query over QUIC is open, before its write, in a test that sets it.
    pub(crate) static AFTER_OPEN: Arc<dyn Fn() + Send + Sync>;
    /// Called after the setup of the endpoint of a link over QUIC, before its connect, in a test
    /// that sets it.
    pub(crate) static BEFORE_CONNECT: Arc<dyn Fn() + Send + Sync>;
    /// Called right before the bind of the socket of a link over QUIC, in a test that sets it.
    pub(crate) static BEFORE_BIND: Arc<dyn Fn() + Send + Sync>;
    /// Called once the connection of a link is up, before the last read of its wait, in a test
    /// that sets it.
    pub(crate) static BEFORE_GIVEN: Arc<dyn Fn() + Send + Sync>;
    /// The holds of the writes of the streams over QUIC of the links that a test uses in this
    /// scope.
    pub(crate) static STREAM_WRITES: Arc<Holds>;
}

/// A write of a stream over QUIC: `Pending` while the holds of the scope hold it, with its task
/// woken at the release. A write that goes on counts its octets as written, the octets that reach
/// quinn.
pub(crate) fn stream_write(cx: &mut Context<'_>, buf: &[u8]) -> Poll<()> {
    let Ok(holds) = STREAM_WRITES.try_with(Arc::clone) else {
        return Poll::Ready(());
    };
    let mut state = held(&holds.state);
    if state.writes {
        state.waker = Some(cx.waker().clone());
        state.pended += 1;
        return Poll::Pending;
    }
    state.written += buf.len();
    Poll::Ready(())
}

/// Call the hook of the scope before a connect over QUIC.
pub(crate) fn before_connect() {
    let _ = BEFORE_CONNECT.try_with(|hook| hook());
}

/// Call the hook of the scope before the bind of a link over QUIC.
pub(crate) fn before_bind() {
    let _ = BEFORE_BIND.try_with(|hook| hook());
}

/// Call the hook of the scope before a link is given.
pub(crate) fn before_given() {
    let _ = BEFORE_GIVEN.try_with(|hook| hook());
}

/// Call the hook of the scope once a stream of a query over QUIC is open.
pub(crate) fn after_open() {
    let _ = AFTER_OPEN.try_with(|hook| hook());
}

/// Call the hook of the scope before the FIN of a query over QUIC.
pub(crate) fn before_finish() {
    let _ = BEFORE_FINISH.try_with(|hook| hook());
}

/// Keep `socket` for the test of the scope, where it set one.
pub(crate) fn made_socket(socket: &Arc<crate::xot::socket::GatedSocket>) {
    let _ = SOCKETS.try_with(|sockets| held(sockets).push(Arc::clone(socket)));
}

tokio::task_local! {
    /// The hold of the sends of the links over QUIC that a test makes in this scope.
    pub(crate) static SENDS: Arc<SendHold>;
}

/// A hold of the sends of a socket: while it holds, each send answers `WouldBlock` and the
/// poller of the socket answers `Pending`, so quinn keeps the datagram that it built and sends it
/// at the release.
#[derive(Debug, Default)]
pub(crate) struct SendHold {
    /// Whether the sends wait, and the tasks that wait for the release.
    state: Mutex<(bool, Vec<Waker>)>,
    /// The sends that waited: a poll of the poller that answered `Pending`, or a send that answered
    /// `WouldBlock`.
    blocked: AtomicUsize,
}

impl SendHold {
    /// Hold each send from now on.
    pub(crate) fn hold(&self) {
        held(&self.state).0 = true;
    }

    /// Let the sends go, and wake the drivers that wait.
    pub(crate) fn release(&self) {
        let wakers = {
            let mut state = held(&self.state);
            state.0 = false;
            std::mem::take(&mut state.1)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    /// The sends that waited.
    pub(crate) fn blocked(&self) -> usize {
        self.blocked.load(Ordering::SeqCst)
    }

    fn holds(&self) -> bool {
        held(&self.state).0
    }
}

/// `socket` under the gate of a link, under the hold of the scope where the test set one.
pub(crate) fn under_gate(socket: Arc<dyn quinn::AsyncUdpSocket>) -> Arc<dyn quinn::AsyncUdpSocket> {
    match SENDS.try_with(Arc::clone) {
        Ok(hold) => Arc::new(Holdable {
            inner: socket,
            hold,
        }),
        Err(_) => socket,
    }
}

/// A socket whose sends a test holds.
#[derive(Debug)]
struct Holdable {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    hold: Arc<SendHold>,
}

impl quinn::AsyncUdpSocket for Holdable {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(HoldPoller {
            inner: Arc::clone(&self.inner).create_io_poller(),
            hold: Arc::clone(&self.hold),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        if self.hold.holds() {
            self.hold.blocked.fetch_add(1, Ordering::SeqCst);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        context: &mut Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(context, buffers, meta)
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

/// The poller of a socket under a hold: `Pending` while the hold holds.
#[derive(Debug)]
struct HoldPoller {
    inner: Pin<Box<dyn quinn::UdpPoller>>,
    hold: Arc<SendHold>,
}

impl quinn::UdpPoller for HoldPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut state = held(&self.hold.state);
            if state.0 {
                state.1.push(cx.waker().clone());
                self.hold.blocked.fetch_add(1, Ordering::SeqCst);
                return Poll::Pending;
            }
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

/// The hooks of a gated socket: the pauses of a send.
pub(crate) type SocketHooks = Pauses;

/// The pause of a send before its lock.
pub(crate) fn send_before_lock(hooks: &SocketHooks) {
    hooks.before_lock();
}

/// The pause of a send between its gate and its system call.
pub(crate) fn send_inside_lock(hooks: &SocketHooks) {
    hooks.inside_lock();
}

/// The counts of the sends of a gated socket: the datagrams that went on to the socket below it,
/// and the sends that its gate refused.
#[derive(Debug, Default)]
pub(crate) struct SendCounts {
    passed: AtomicUsize,
    refused: AtomicUsize,
}

impl SendCounts {
    /// The datagrams that went on to the socket below the gate.
    pub(crate) fn passed(&self) -> usize {
        self.passed.load(Ordering::SeqCst)
    }

    /// The sends that the gate refused.
    pub(crate) fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }
}

/// One more datagram that went on to the socket below the gate.
pub(crate) fn send_passed(counts: &SendCounts) {
    counts.passed.fetch_add(1, Ordering::SeqCst);
}

/// One more send that the gate refused.
pub(crate) fn send_refused(counts: &SendCounts) {
    counts.refused.fetch_add(1, Ordering::SeqCst);
}

/// The pauses of a show of the identity.
pub(crate) type ShowPauses = Pauses;

/// The pause of a show before its lock.
pub(crate) fn show_before_lock(pauses: &ShowPauses) {
    pauses.before_lock();
}

/// The pause of a show between the take of its turn and its store.
pub(crate) fn show_inside_lock(pauses: &ShowPauses) {
    pauses.inside_lock();
}

/// The step that a fence of a test reaches where its first try of the lock found a send in
/// flight, before it waits for the lock.
#[derive(Debug, Default)]
pub(crate) struct FencePause {
    contended: Mutex<Option<Arc<Step>>>,
}

impl FencePause {
    /// Give the next fence that finds a send in flight `step`.
    pub(crate) fn plan(&self, step: Arc<Step>) {
        *held(&self.contended) = Some(step);
    }
}

/// The pause of a fence that found a send in flight.
pub(crate) fn fence_contended(pause: &FencePause) {
    // The step is taken first, so the lock of the plan is gone before the fence waits.
    let step = held(&pause.contended).take();
    if let Some(step) = step {
        step.reach();
    }
}

/// The stream under TLS of a link in a test.
pub(crate) type Io = Held;

/// The count of the full handshakes of a verifier in a test.
pub(crate) type Count = AtomicUsize;

/// One more full handshake.
pub(crate) fn count(count: &Count) {
    count.fetch_add(1, Ordering::SeqCst);
}

/// The IDs that the next draws of a link give, before the random ones, in a test.
pub(crate) type Drawn = VecDeque<u16>;

/// The next ID that a test set for a draw of a link.
pub(crate) fn drawn_id(drawn: &mut Drawn) -> Option<u16> {
    drawn.pop_front()
}
