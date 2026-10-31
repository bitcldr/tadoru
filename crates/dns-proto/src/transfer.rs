//! The messages of a zone transfer (RFC 5936): the writer of a primary and the reader of a
//! secondary.
//!
//! A transfer answers one query with a stream of messages. [`Pack`] writes them from the records
//! of a zone, in the order it is given, and touches no name of the zone. The order and the content
//! of a transfer belong to `zone`, and the stream over TCP to `pipeline` and `server`. No IO here,
//! as in the rest of the crate (`docs/12-zone-replication/02-axfr.md`).

mod pack;

pub use pack::{Oversized, Pack, TRANSFER_MESSAGE};
