//! The sample of the questions: one question in N kept as a row, and the count of a question that
//! the log keeps no row of, which holds no name and no client and allocates nothing.

use std::num::NonZeroU32;
use std::time::Duration;

use dns_proto::{Rcode, RecordType};
use tadoru_core::{Transport, UnixMillis};

use super::{Privacy, QueryFacts, Source};

/// Keep one question in this many as a row. 1 keeps every row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OneIn(NonZeroU32);

impl OneIn {
    /// Every question is a row.
    pub const EVERY: Self = Self(NonZeroU32::MIN);

    /// One in `n`, where 0 is taken as 1.
    pub fn of(n: u32) -> Self {
        NonZeroU32::new(n).map_or(Self::EVERY, Self)
    }

    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl Default for OneIn {
    fn default() -> Self {
        Self::EVERY
    }
}

/// A question that the log keeps no row of: what its counts need, and nothing that names a machine
/// or a name. `Copy`, so handing it over allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCount {
    pub(crate) at: UnixMillis,
    pub(crate) qtype: Option<RecordType>,
    pub(crate) rcode: Rcode,
    pub(crate) source: Source,
    pub(crate) authoritative: bool,
    pub(crate) elapsed: Duration,
    /// `None` where `store_clients` was off: on a network with one client of DNS over HTTPS, the
    /// transport names that machine.
    pub(crate) transport: Option<Transport>,
    /// The flow that made the count, and its count of the offs of `store_clients` then. `None` for
    /// a count of [`QueryCount::new`], whose transport the store never keeps.
    pub(crate) stamp: Option<Stamp>,
}

/// The proof that a flow gave a count or a row at its construction: the serial of the flow, and
/// its counts of the offs of `store_clients` and of `store_names` at that moment. Each count stays
/// under [`crate::OFFS_LIMIT`], so it fits a `u32`, and the stamp takes 16 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    /// Not zero, so an `Option` of a stamp takes no more room than the stamp.
    pub(crate) flow: std::num::NonZeroU64,
    offs: u32,
    names_offs: u32,
}

impl Stamp {
    /// The stamp of the flow `flow` at the counts of the offs of `reading`.
    pub(crate) fn of(flow: std::num::NonZeroU64, reading: crate::Switched) -> Self {
        // A count past a `u32` cannot come, as both stay under the limit. Where it did, the stamp
        // holds `u32::MAX`, which no reading holds, so it fails closed.
        let narrow = |offs: u64| u32::try_from(offs).unwrap_or(u32::MAX);
        Self {
            flow,
            offs: narrow(reading.offs),
            names_offs: narrow(reading.names_offs),
        }
    }

    /// The count of the offs of `store_clients` of the stamp.
    pub(crate) fn offs(self) -> u64 {
        u64::from(self.offs)
    }

    /// The count of the offs of `store_names` of the stamp.
    pub(crate) fn names_offs(self) -> u64 {
        u64::from(self.names_offs)
    }
}

impl QueryCount {
    /// When the question arrived, in milliseconds since the Unix epoch.
    pub(crate) const fn at(&self) -> i64 {
        self.at.value()
    }

    /// The count of the question that `facts` describe, holding only what `privacy` lets the store
    /// hold. Only the time, the type, the code, the source, the AA bit, the time it took and the
    /// transport are read, so the facts need no name and no client.
    ///
    /// The count carries no proof of a flow, so the store keeps no transport of it. The query
    /// path makes its counts with [`crate::QueryLog::count_of`].
    pub fn new(facts: &QueryFacts<'_>, privacy: Privacy) -> Self {
        Self {
            at: facts.at,
            qtype: facts.qtype,
            rcode: facts.rcode,
            source: facts.source,
            authoritative: facts.authoritative == Some(true),
            elapsed: facts.elapsed,
            transport: facts.transport.filter(|_| privacy.store_clients),
            stamp: None,
        }
    }

    /// The count with no transport. Every other fact stays.
    pub(crate) const fn without_transport(self) -> Self {
        Self {
            transport: None,
            ..self
        }
    }
}

/// The questions of one hour in the map, and the span of their times, for a flush that is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) questions: u64,
    pub(crate) first_at: i64,
    pub(crate) last_at: i64,
}
