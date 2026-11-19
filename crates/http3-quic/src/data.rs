//! The data of a request, to its true end (ADR-367 point 9, review H3-Q-004).
//!
//! `h3` 0.0.8 gives `None` from `recv_data` for an empty DATA frame, for trailers and for the end
//! of the stream alike. The reader of the glue counts each empty DATA frame before `h3` sees its
//! head, and `h3` decodes the frames in order and holds none between two calls, so when `h3` says
//! `None` for the end, every empty DATA frame before it has said `None` already. A `None` is the
//! end once the count of them passes the count of empty frames. The trailers are read then, so a
//! DATA frame after them is an error of `h3`.

use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use h3::error::StreamError;
use h3::server::RequestStream;

use crate::glue::Progress;

/// The reader of the data of one request.
pub struct DataReader {
    progress: Progress,
    /// The `None` results of `recv_data` so far.
    seen: u64,
    /// The data ended, and the trailers are next.
    trailers: bool,
    done: bool,
}

impl DataReader {
    /// The reader of the data of the request whose [`Progress`] this is.
    #[must_use]
    pub const fn new(progress: Progress) -> Self {
        Self {
            progress,
            seen: 0,
            trailers: false,
            done: false,
        }
    }

    /// The next part of the data of `stream`, or `None` at its end, after its trailers, which are
    /// dropped. A part is never empty.
    ///
    /// # Errors
    ///
    /// The error of `h3`: a reset, a breach of the glue, or a frame out of order.
    pub fn poll_next<S, B>(
        &mut self,
        stream: &mut RequestStream<S, B>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamError>>
    where
        S: h3::quic::RecvStream,
        B: Buf,
    {
        loop {
            if self.done {
                return Poll::Ready(Ok(None));
            }
            if self.trailers {
                ready!(stream.poll_recv_trailers(cx))?;
                self.done = true;
                continue;
            }
            match ready!(stream.poll_recv_data(cx))? {
                Some(mut part) if part.has_remaining() => {
                    return Poll::Ready(Ok(Some(part.copy_to_bytes(part.remaining()))));
                }
                Some(_) => {}
                None => {
                    self.seen += 1;
                    if self.seen > self.progress.empty_data() {
                        self.trailers = true;
                    }
                }
            }
        }
    }

    /// [`DataReader::poll_next`], as a future.
    ///
    /// # Errors
    ///
    /// As [`DataReader::poll_next`].
    pub async fn next<S, B>(
        &mut self,
        stream: &mut RequestStream<S, B>,
    ) -> Result<Option<Bytes>, StreamError>
    where
        S: h3::quic::RecvStream,
        B: Buf,
    {
        std::future::poll_fn(|cx| self.poll_next(stream, cx)).await
    }
}
