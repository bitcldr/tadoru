//! The stop of a zone at the clock of a query.
//!
//! A copy of a secondary answers by its deadline cell ([`zone::Zone::copy_deadline`]). Past it, the
//! copy answers as a zone stopped `expired`, on every path that reads the stop. The query path reads
//! the cell itself, with no lock of `config` and no wait for the refresh task. The task still
//! publishes the stop later, for the report, the API, NOTIFY and the next start.
//!
//! [`served`] is the one read of the stop. It loads the cell once, and gives both the stop and what
//! is left of the deadline from that load. So an answer never carries data after a load that saw the
//! cell passed, and never EDNS EXPIRE 0 with data.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The reason of a copy past its deadline: the text of the stop that `config` publishes for it.
pub(crate) const EXPIRED: &str = "expired";

/// The wall clock of one query: read once, at its first use, and the same for every read of the
/// query. A query that meets no copy never reads it.
///
/// It is the wall clock, `SystemTime::now()`, because the refresh task stamps the deadline cell with
/// that clock. A wall clock that jumps back makes a copy serve longer by the size of the jump, as
/// the deadline itself does. A published stop stays.
pub(crate) struct Clock {
    at: OnceLock<SystemTime>,
    // Where a test clock reads its time.
    #[cfg(test)]
    wall: Wall,
}

impl Clock {
    /// The clock of one query, which reads the wall at its first use.
    pub(crate) fn new() -> Self {
        Self {
            at: OnceLock::new(),
            #[cfg(test)]
            wall: Wall::Real,
        }
    }

    /// The moment of the query: the wall clock at the first call, and the same moment after it.
    pub(crate) fn now(&self) -> SystemTime {
        *self.at.get_or_init(|| self.read_wall())
    }

    #[cfg(not(test))]
    fn read_wall(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// The answer of [`crate::DnsService::handle`] from what the body of the entry points gave.
pub(crate) fn single(streamed: crate::Streamed, out: &mut Vec<u8>) -> crate::Response {
    match streamed {
        crate::Streamed::Once(response) => response,
        // Never reached: the transport check of a transfer refuses every one that comes through
        // this entry point. Dropping it gives its places back.
        crate::Streamed::Transfer(transfer) => {
            drop(transfer);
            out.clear();
            crate::Response::Drop
        }
    }
}

#[cfg(test)]
impl crate::DnsService {
    /// [`crate::DnsService::handle`] at `clock`, the clock that the reads of the query take.
    pub(crate) async fn handle_at(
        &self,
        query: &[u8],
        ctx: crate::QueryContext,
        out: &mut Vec<u8>,
        clock: &Clock,
    ) -> crate::Response {
        let streamed = self
            .answer(query, ctx, out, crate::Entry::Single, clock)
            .await;
        single(streamed, out)
    }
}

/// What a zone answers at the clock of a query, from one load of its deadline cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Served<'z> {
    /// SERVFAIL for every name: the stop that `config` published, or [`EXPIRED`] for a copy whose
    /// cell passed and whose stop is not published yet.
    Stopped(&'z str),
    /// The zone answers. `left` is what the cell held at the same load, in whole seconds, for EDNS
    /// EXPIRE, and `None` for a zone with no cell.
    Serves { left: Option<Duration> },
}

/// What `zone` answers at `clock`. A published stop comes first, and the clock is not read for it.
/// A zone with no cell, such as a primary, a stub, a zone of this build or a copy that `config` gave
/// no cell, serves, and the clock is not read for it either. A copy with a cell reads the cell once:
/// it passed where nothing is left at the moment of the query, as `CopyDeadline::expired` reads it.
pub(crate) fn served<'z>(zone: &'z zone::Zone, clock: &Clock) -> Served<'z> {
    if let Some(reason) = zone.stopped() {
        return Served::Stopped(reason);
    }
    let Some(deadline) = zone.copy_deadline() else {
        return Served::Serves { left: None };
    };
    let at = deadline.at();
    #[cfg(test)]
    tests::loaded();
    match whole_seconds(at).saturating_sub(whole_seconds(clock.now())) {
        0 => Served::Stopped(EXPIRED),
        left => Served::Serves {
            left: Some(Duration::from_secs(left)),
        },
    }
}

/// The whole seconds since 1970 of `at`, and 0 for a time before 1970, as the cell holds them.
fn whole_seconds(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Where the clock of a test reads its time.
#[cfg(test)]
#[derive(Clone)]
pub(crate) enum Wall {
    /// The wall clock, as outside a test. Each read counts on the thread that reads it
    /// ([`tests::wall_reads`]), whichever clock reads it.
    Real,
    /// No read: the test fails where the clock is read.
    Unread,
}

#[cfg(test)]
impl Clock {
    /// A clock that reads its time from `wall`.
    pub(crate) fn of_wall(wall: Wall) -> Self {
        Self {
            at: OnceLock::new(),
            wall,
        }
    }

    fn read_wall(&self) -> SystemTime {
        match &self.wall {
            Wall::Real => {
                tests::count_read();
                SystemTime::now()
            }
            Wall::Unread => panic!("the clock of this query was read"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
