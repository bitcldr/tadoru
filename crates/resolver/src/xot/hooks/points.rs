//! The points of the hooks of `xot` in a test, which only a test build holds.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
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

    fn reach(&self) {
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

    /// Let the call that reached the step go on.
    pub(crate) fn release(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.1 = true;
        self.changed.notify_all();
    }
}

/// The steps of the next calls of `show`, one of each list for each call, in the order of the
/// calls: one before the lock, one inside it, between the take of the turn and the store.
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
    waker: Option<Waker>,
}

impl Holds {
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

/// The stream under TLS of a link in a test.
pub(crate) type Io = Held;

/// The IDs that the next draws of a link give, before the random ones, in a test.
pub(crate) type Drawn = VecDeque<u16>;

/// The next ID that a test set for a draw of a link.
pub(crate) fn drawn_id(drawn: &mut Drawn) -> Option<u16> {
    drawn.pop_front()
}
