//! S-ok: the public surface of the reads compiles from outside the crate, and each enum of an
//! answer is matched with no wildcard, so a new variant fails this case until a caller names it.

use query_log::flow::Flow;
use query_log::{
    Ask, BlockedBody, BodyChunk, Busy, CHUNK_BYTES, Cursor, Fault, FaultKind, Filter, HourStats,
    HourlyBody, LatencyBody, Order, PageBody, READ_THREADS, READ_TIME, ReadError, Rounded,
    STATS_AT_ONCE, StatsError, TopBody,
};

pub fn page(flow: &Flow, filter: &Filter) -> Result<Vec<u8>, ReadError> {
    let ask = Ask {
        from: 0,
        to: i64::MAX,
        order: Order::NEWEST_FIRST,
        cursor: Cursor::Newest,
        limit: 100,
        filter,
    };
    let mut body: PageBody = flow.page(&ask)?;
    let mut out = Vec::new();
    while let Some(chunk) = body.next_chunk() {
        let chunk: BodyChunk = chunk;
        assert!(chunk.bytes().len() <= CHUNK_BYTES);
        out.extend_from_slice(chunk.as_ref());
    }
    Ok(out)
}

pub fn read_error(error: &ReadError) -> &'static str {
    match error {
        ReadError::Busy(Busy::Threads | Busy::Cache | Busy::NoProgress) => "busy",
        ReadError::Refused(_) => "refused",
        ReadError::Fault(fault) => fault_kind(fault),
        ReadError::Clearing => "clearing",
    }
}

pub fn stats_error(error: &StatsError) -> &'static str {
    match error {
        StatsError::Busy => "busy",
        StatsError::Range => "range",
        StatsError::Fault(fault) => fault_kind(fault),
        StatsError::Refused(_) => "refused",
        StatsError::Clearing => "clearing",
    }
}

fn fault_kind(fault: &Fault) -> &'static str {
    match fault.kind() {
        FaultKind::Io => "io",
        FaultKind::Damaged => "damaged",
        FaultKind::NoRoom => "no room",
        FaultKind::Busy => "busy",
        FaultKind::Ended => "ended",
    }
}

pub fn bounds() -> (usize, std::time::Duration, usize) {
    (READ_THREADS, READ_TIME, STATS_AT_ONCE)
}

pub fn named(_hour: Option<&HourStats>, _rounded: Option<&Rounded<u64>>) {}

/// The bodies of the stats are named from outside the crate, and each gives its chunks.
pub fn stats_bodies(
    hourly: &mut HourlyBody,
    latency: &mut LatencyBody,
    top: &mut TopBody,
    blocked: &mut BlockedBody,
) -> Vec<u8> {
    let mut out = Vec::new();
    for next in [
        hourly.next_chunk(),
        latency.next_chunk(),
        top.next_chunk(),
        blocked.next_chunk(),
    ]
    .into_iter()
    .flatten()
    {
        out.extend_from_slice(next.bytes());
    }
    out
}
