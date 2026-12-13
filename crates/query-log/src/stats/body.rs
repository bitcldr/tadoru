//! The bodies of the four answers of the stats. Each holds its raw answer and a share of the
//! lease of the read that made it, and writes the JSON of its route in owned chunks of at most
//! [`crate::CHUNK_BYTES`], as the body of a page does.
//!
//! A body is the one way out of the store for an answer of the stats: the names of a top list
//! stay inside it, and a job of a redaction waits until the body and each of its chunks dropped.

use super::json::{BlockedWriter, HoursWriter, LatencyWriter, TopWriter};
use super::{HourStats, Rounded};
use crate::reads::{Body, BodyChunk, Lease};
use crate::{BlockedTop, Latency, RankedTop};

/// One body of the stats, with its maker, `next_chunk` and a `Debug` of its sizes alone.
macro_rules! stats_body {
    ($(#[$doc:meta])* $name:ident, $writer:ident, $answer:ty, $kind:literal) => {
        $(#[$doc])*
        pub struct $name(Body<$writer>);

        impl $name {
            /// The body of `answer`, with `lease` as its share.
            #[cfg_attr(
                all(not(test), feature = "bench-internals"),
                expect(
                    dead_code,
                    reason = "the methods of the flow make the bodies in the next stage"
                )
            )]
            pub(crate) fn new(answer: $answer, lease: Lease) -> Self {
                Self(Body::new($writer::new(answer), lease))
            }

            /// The next part of the JSON of the answer, made now, of at most
            /// [`crate::CHUNK_BYTES`], or none at the end.
            ///
            /// # Panics
            ///
            /// Where an earlier call panicked: the body then gives no more bytes, as the JSON
            /// that it gave is cut.
            pub fn next_chunk(&mut self) -> Option<BodyChunk> {
                self.0.next_chunk()
            }
        }

        /// The `Debug` of a body of the stats gives its sizes alone.
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_tuple($kind).field(&self.0).finish()
            }
        }
    };
}

stats_body!(
    /// The body of `GET /api/stats/hourly`: the JSON of the route, from the hours of a read.
    HourlyBody,
    HoursWriter,
    Vec<HourStats>,
    "HourlyBody"
);

stats_body!(
    /// The body of `GET /api/stats/latency`: the JSON of the route, from the bands of a read.
    LatencyBody,
    LatencyWriter,
    Latency,
    "LatencyBody"
);

stats_body!(
    /// The body of `GET /api/stats/top`: the JSON of the route, from the ranks of a read.
    TopBody,
    TopWriter,
    Rounded<RankedTop>,
    "TopBody"
);

stats_body!(
    /// The body of `GET /api/stats/top-blocked`: the JSON of the route, from the names of a read.
    BlockedBody,
    BlockedWriter,
    Rounded<BlockedTop>,
    "BlockedBody"
);

// A body goes to the thread that writes it to the socket.
const _: () = {
    const fn sent<T: Send + 'static>() {}
    sent::<HourlyBody>();
    sent::<LatencyBody>();
    sent::<TopBody>();
    sent::<BlockedBody>();
};
