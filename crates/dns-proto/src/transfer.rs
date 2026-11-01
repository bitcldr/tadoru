//! The messages of a zone transfer (RFC 5936): the writer of a primary and the reader of a
//! secondary.
//!
//! A transfer answers one query with a stream of messages. [`Pack`] writes them from the records
//! of a zone, in the order it is given, and touches no name of the zone. [`Reader`] reads them
//! back, checks each one, and gives the records once the answer is whole. The order and the content
//! of a transfer belong to `zone`, and the stream over TCP to `pipeline` and `server`. No IO here,
//! as in the rest of the crate (`docs/12-zone-replication/02-axfr.md`).

mod difference;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
mod pack;
mod read;

pub use difference::{Difference, SequenceError};
pub use pack::{Oversized, Pack, TRANSFER_MESSAGE};
pub use read::{Bound, Limits, Mode, Reader, Step, TransferError, Transferred};

use crate::Record;

/// What makes two records one: the owner in lowercase, the type, the class, and the data in
/// canonical form, each in full, without the TTL. Data whose canonical form does not write, which a
/// record that read never holds, keeps its bytes in full: two copies of it are still one, and no
/// record is lost to the fallback. [`Reader`] drops copies by it, and [`Difference::new`] refuses
/// them by it.
fn identity(record: &Record<'_>) -> Box<[u8]> {
    let mut key = Vec::with_capacity(record.wire_len());
    record.name.write_canonical(&mut key);
    key.extend_from_slice(&record.record_type().value().to_be_bytes());
    key.extend_from_slice(&record.class.value().to_be_bytes());
    let at = key.len();
    if record.rdata.write_canonical(&mut key).is_err() {
        key.truncate(at);
        record.rdata.write(&mut key);
    }
    key.into_boxed_slice()
}
