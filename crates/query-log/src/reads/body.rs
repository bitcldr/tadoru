//! The bodies of the answers of the store: each holds its raw answer and a share of the lease of
//! the read that made it, and writes the JSON of the answer a part at a time, in owned chunks of
//! at most [`CHUNK_BYTES`].
//!
//! A body is the one way out of the store for an answer. The raw answer stays inside it, so no
//! code outside the crate sees a row. The lease lasts until the body and each of its chunks
//! dropped, so a job of a redaction waits until the last byte that the server holds is gone. A
//! chunk copies its bytes out of the buffer of the body, and holds a clone of the one share of
//! the body: [`PageBody::next_chunk`] never touches the barrier.
//!
//! The call that gives the last bytes ends the body: it drops the writer, with the answer, and
//! the share before it returns. A writer that panics ends the body as well, by the guard of the
//! call, and a body that panicked panics again at each later call: half of a JSON document must
//! never look like a whole one.

use std::sync::Arc;

use super::Lease;
use super::page_json::PageWriter;
use crate::cursor::{Order, Page};

/// The most bytes of one chunk of a body.
pub const CHUNK_BYTES: usize = 16 * 1024;

/// What a body writes: the JSON of one answer, as a head, its parts in order, and a tail.
pub(crate) trait Write: Send + 'static {
    /// The count of the parts.
    fn parts(&self) -> usize;
    /// The bytes before the first part.
    fn head(&self, out: &mut Vec<u8>);
    /// The bytes of part `at`, with what goes between it and the part before it.
    fn part(&self, at: usize, out: &mut Vec<u8>);
    /// The bytes after the last part.
    fn tail(&self, out: &mut Vec<u8>);
}

#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
thread_local! {
    /// The most chunks of one body alive at once that a cut on this thread saw, by the count of
    /// its chunks that are alive, for a test that shows that no answer is whole in memory.
    pub(crate) static MOST_LIVE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The one share of the lease of a body, which each of its chunks clones.
struct Share {
    _lease: Lease,
    /// The chunks of the body that are alive, for a test: a hold of the share is no chunk.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    live: std::sync::atomic::AtomicUsize,
}

/// What a body writes next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Head,
    Part(usize),
    Tail,
    Ended,
}

/// What a body holds until it ends.
struct Live<W> {
    writer: W,
    step: Step,
    /// The bytes of the part that the body cuts, from `at` on.
    buffer: Vec<u8>,
    at: usize,
    share: Arc<Share>,
}

/// A body of the answer that `W` writes.
pub(crate) struct Body<W> {
    live: Option<Live<W>>,
    panicked: bool,
    parts: usize,
    given: usize,
    chunks: usize,
}

/// Ends the body where the call that holds it unwinds.
struct Unwind<'b, W> {
    body: &'b mut Body<W>,
    armed: bool,
}

impl<W> Drop for Unwind<'_, W> {
    fn drop(&mut self) {
        if self.armed {
            self.body.live = None;
            self.body.panicked = true;
        }
    }
}

impl<W: Write> Body<W> {
    /// A body of `writer`, with `lease` as its share.
    pub(crate) fn new(writer: W, lease: Lease) -> Self {
        let parts = writer.parts();
        Self {
            live: Some(Live {
                writer,
                step: Step::Head,
                buffer: Vec::new(),
                at: 0,
                share: Arc::new(Share {
                    _lease: lease,
                    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
                    live: std::sync::atomic::AtomicUsize::new(0),
                }),
            }),
            panicked: false,
            parts,
            given: 0,
            chunks: 0,
        }
    }

    /// The next chunk of at most [`CHUNK_BYTES`] and at least 1 byte, made now, or none at the
    /// end.
    ///
    /// # Panics
    ///
    /// Where the writer of the body panicked in an earlier call.
    pub(crate) fn next_chunk(&mut self) -> Option<BodyChunk> {
        assert!(
            !self.panicked,
            "a body of the query log whose writer panicked gives no more chunks"
        );
        let mut guard = Unwind {
            body: self,
            armed: true,
        };
        let chunk = guard.body.cut();
        guard.armed = false;
        chunk
    }

    fn cut(&mut self) -> Option<BodyChunk> {
        let live = self.live.as_mut()?;
        let mut bytes = Vec::new();
        loop {
            let left = &live.buffer[live.at..];
            if !left.is_empty() {
                let room = CHUNK_BYTES - bytes.len();
                let take = left.len().min(room);
                bytes.extend_from_slice(&left[..take]);
                live.at += take;
                if bytes.len() == CHUNK_BYTES {
                    break;
                }
                continue;
            }
            live.buffer.clear();
            live.at = 0;
            let step = live.step;
            if step == Step::Ended {
                break;
            }
            // The step is ended while the writer writes, and moves on only once it returned.
            live.step = Step::Ended;
            let next = match step {
                Step::Head => {
                    live.writer.head(&mut live.buffer);
                    first_part(self.parts)
                }
                Step::Part(at) => {
                    live.writer.part(at, &mut live.buffer);
                    if at + 1 < self.parts {
                        Step::Part(at + 1)
                    } else {
                        Step::Tail
                    }
                }
                Step::Tail => {
                    live.writer.tail(&mut live.buffer);
                    Step::Ended
                }
                Step::Ended => Step::Ended,
            };
            live.step = next;
        }
        let done = live.step == Step::Ended && live.at == live.buffer.len();
        let share = (!bytes.is_empty()).then(|| Arc::clone(&live.share));
        if done {
            // The writer, the answer and the share of the body go in the call of the last bytes.
            self.live = None;
        }
        let share = share?;
        self.given += bytes.len();
        self.chunks += 1;
        // The chunks of the body that are alive now, this one included.
        #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
        {
            let live = share.live.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            MOST_LIVE.with(|most| most.set(most.get().max(live)));
        }
        Some(BodyChunk {
            bytes,
            _share: share,
        })
    }
}

const fn first_part(parts: usize) -> Step {
    if parts == 0 {
        Step::Tail
    } else {
        Step::Part(0)
    }
}

/// The `Debug` of a body gives its sizes alone.
impl<W> std::fmt::Debug for Body<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Body")
            .field("parts", &self.parts)
            .field("given_bytes", &self.given)
            .field("chunks", &self.chunks)
            .field("ended", &self.live.is_none())
            .field("panicked", &self.panicked)
            .finish()
    }
}

/// An owned part of the JSON of an answer. It holds a share of the lease of the read, so a job of
/// a redaction waits until it drops.
pub struct BodyChunk {
    bytes: Vec<u8>,
    _share: Arc<Share>,
}

impl BodyChunk {
    /// The bytes of the chunk.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// A hold of the share of the lease of the chunk, apart from its bytes: a transport that
    /// copies the bytes keeps it until the peer has them, or until it gives up on the peer.
    #[must_use]
    pub fn hold(&self) -> BodyHold {
        BodyHold(Arc::clone(&self._share))
    }
}

/// A chunk that drops is no longer alive, for the count of a test.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
impl Drop for BodyChunk {
    fn drop(&mut self) {
        self._share
            .live
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A share of the lease of a body with no bytes: a job of a redaction waits until it drops.
pub struct BodyHold(#[expect(dead_code, reason = "held for its drop alone")] Arc<Share>);

/// The `Debug` of a hold gives nothing of the read.
impl std::fmt::Debug for BodyHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyHold").finish_non_exhaustive()
    }
}

impl AsRef<[u8]> for BodyChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// The `Debug` of a chunk gives its size alone.
impl std::fmt::Debug for BodyChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyChunk")
            .field("bytes", &self.bytes.len())
            .finish()
    }
}

/// The body of one page of `GET /api/queries`: the JSON of the route, from the rows of the page.
pub struct PageBody(Body<PageWriter>);

impl PageBody {
    /// The body of `page`, read in `order`, with `lease` as its share.
    pub(crate) fn new(page: Page, order: Order, lease: Lease) -> Self {
        Self(Body::new(PageWriter::new(page, order), lease))
    }

    /// The next part of the JSON of the answer, made now, of at most [`CHUNK_BYTES`], or none at
    /// the end.
    ///
    /// # Panics
    ///
    /// Where an earlier call panicked: the body then gives no more bytes, as the JSON that it
    /// gave is cut.
    pub fn next_chunk(&mut self) -> Option<BodyChunk> {
        self.0.next_chunk()
    }
}

/// The `Debug` of a page body gives its sizes alone.
impl std::fmt::Debug for PageBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PageBody").field(&self.0).finish()
    }
}

// A body and a chunk go to the thread that writes them to the socket.
const _: () = {
    const fn sent<T: Send + 'static>() {}
    sent::<PageBody>();
    sent::<BodyChunk>();
    sent::<BodyHold>();
};
