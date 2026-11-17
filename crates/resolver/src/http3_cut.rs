//! The guard of the reads of a response of HTTP/3 against a panic of `h3` 0.0.8 (decision 685,
//! review CH-A-001).
//!
//! `h3` 0.0.8 panics where a server cuts a DATA frame short. The glue gives octets and the end of a
//! stream in separate reads (`http3_quic.rs`). Where `h3` reads the end only after it handed out
//! the last octets of the frame, `FrameStream::poll_data` returns `Ok(None)` and leaves
//! `remaining_data` above 0 (`h3-0.0.8/src/frame.rs:112-113`). The body then reads as a whole one,
//! and the next read of a frame, which `recv_trailers` makes, starts with
//! `assert!(self.remaining_data == 0, "There is still data to read, …")`
//! (`h3-0.0.8/src/frame.rs:57-60`). The assert holds in a release build too, so a server could make
//! the task of a query panic. Where the end is already read when the octets are taken, there is no
//! panic: `h3` fails the stream as `UnexpectedEnd`.
//!
//! So the body and the trailers of each response are read under [`guard`], which catches that panic
//! alone and gives [`CutFrame`], a malformed answer of the server. Any other panic goes on. Drop the
//! guard where a version of `h3` that fails such a stream with an error comes in.

use std::any::Any;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::task::Poll;

/// A read of a response of HTTP/3 that panicked: the server ended its stream inside a DATA frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CutFrame;

impl CutFrame {
    /// The reason of the failure, in the words of an error. It holds no text of the server.
    pub(crate) const REASON: &'static str = "a DATA frame cut by the end of the stream";
}

/// The start of the message of the assert of `h3` 0.0.8 (`h3-0.0.8/src/frame.rs:57-60`).
const ASSERT_MESSAGE: &str = "There is still data to read";

/// Run `read`, the reads of the body and of the trailers of one request stream of `h3`, and give
/// [`CutFrame`] where a poll of it panics at the assert of `h3`. A read that panicked is never
/// polled again, and the caller drops its stream: the state of the frames of `h3` is no longer
/// sound. Any other panic unwinds on, so a fault of this server is never blamed on the peer.
///
/// The catch is sound: the assert is the first statement of `FrameStream::poll_next`, so it leaves
/// the stream alone in a bad state, and the stream drops with the future. No lock of `h3` or of
/// quinn is held at the assert.
pub(crate) async fn guard<F: Future>(read: F) -> Result<F::Output, CutFrame> {
    let mut read = pin!(read);
    std::future::poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| read.as_mut().poll(cx))) {
            Ok(Poll::Ready(output)) => Poll::Ready(Ok(output)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) if is_the_assert(payload.as_ref()) => Poll::Ready(Err(CutFrame)),
            Err(payload) => resume_unwind(payload),
        },
    )
    .await
}

/// Whether `payload` is the panic of the assert of `h3`. Its message is a literal with no
/// argument, so its payload is a `&'static str`. The payload is compared with the start of that
/// message alone, and never written or kept: a panic that is not the assert goes on to the panic
/// hook, the one writer of a payload (task 8s of `04-logs-and-stats.md`).
fn is_the_assert(payload: &(dyn Any + Send)) -> bool {
    payload
        .downcast_ref::<&'static str>()
        .is_some_and(|message| message.starts_with(ASSERT_MESSAGE))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A read that ends gives its output, a read that waits first gives it too, and a read that
    /// panics at the assert of `h3` gives `CutFrame`. Break: let the panic go on, or answer
    /// `Pending` with `CutFrame`.
    #[tokio::test]
    async fn a_read_that_panics_at_the_assert_gives_a_cut_frame() {
        assert_eq!(guard(async { 7 }).await, Ok(7));
        let waited = guard(async {
            tokio::task::yield_now().await;
            8
        })
        .await;
        assert_eq!(waited, Ok(8));
        let panicked = guard(async {
            tokio::task::yield_now().await;
            let remaining_data = 90_usize;
            assert!(
                remaining_data == 0,
                "There is still data to read, please call poll_data() until it returns None."
            );
            9
        })
        .await;
        assert_eq!(panicked, Err(CutFrame));
    }

    /// Any other panic unwinds on and ends its task (review HP-A-001). Break: map every panic to
    /// `CutFrame`.
    #[tokio::test]
    async fn another_panic_unwinds_on() {
        let joined = tokio::spawn(guard(async {
            tokio::task::yield_now().await;
            panic!("other");
        }))
        .await;
        // A `CutFrame` would end the task with `Ok`, so only a panic that went on passes.
        assert!(joined.unwrap_err().is_panic());
    }
}
