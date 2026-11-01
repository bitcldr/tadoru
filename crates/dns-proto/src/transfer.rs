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

/// Whether two SOA records of one answer are one record in full: the same owner in any case, and
/// the class, the TTL and the data octet for octet, every name of the data in its case. `Record ==`
/// folds the case of the names of the data too (RFC 4343), so it cannot tell two SOA records apart
/// that differ in the case of MNAME alone (IX-001 of the plan of `03-ixfr.md`). The owner is held
/// to the apex already, which compares in any case, so its case decides nothing here (R-IXA-002).
/// The reader compares every SOA that must be the same by this.
fn same_in_full(one: &Record<'_>, other: &Record<'_>) -> bool {
    let data = |record: &Record<'_>| {
        let mut out = Vec::with_capacity(record.rdata.wire_len());
        record.rdata.write(&mut out);
        out
    };
    one.class == other.class
        && one.ttl == other.ttl
        && one.name == other.name
        && one.record_type() == other.record_type()
        && data(one) == data(other)
}
