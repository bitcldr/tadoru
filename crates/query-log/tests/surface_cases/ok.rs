//! S-ok: the public surface of the reads compiles from outside the crate, and each enum of an
//! answer is matched with no wildcard, so a new variant fails this case until a caller names it.

use query_log::flow::Flow;
use query_log::{
    Ask, BlockedBody, BodyChunk, Busy, CHUNK_BYTES, Cursor, Fault, FaultKind, Filter, HourStats,
    HourlyBody, LatencyBody, Order, PageBody, READ_THREADS, READ_TIME, ReadError, Rounded,
    STATS_AT_ONCE, StatsError, Top, TopBody,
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

/// The four reads of the stats of a flow, each read to its end.
pub fn stats_of(flow: &Flow) -> Result<Vec<u8>, StatsError> {
    let mut hourly: HourlyBody = flow.hourly(0, 3_600_000)?;
    let mut latency: LatencyBody = flow.latency(0, 3_600_000)?;
    let mut top: TopBody = flow.top(Top::Clients, 0, 3_600_000, 10)?;
    let mut blocked: BlockedBody = flow.top_blocked(0, 3_600_000, 10)?;
    let mut out = Vec::new();
    while let Some(chunk) = hourly.next_chunk() {
        out.extend_from_slice(chunk.bytes());
    }
    while let Some(chunk) = latency.next_chunk() {
        out.extend_from_slice(chunk.bytes());
    }
    while let Some(chunk) = top.next_chunk() {
        out.extend_from_slice(chunk.bytes());
    }
    while let Some(chunk) = blocked.next_chunk() {
        out.extend_from_slice(chunk.bytes());
    }
    Ok(out)
}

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

/// The types that the health of a flow holds, the faults inside a read, and the narrow answers of
/// the backup for a restore, each named by its public path. Each enum is matched with no wildcard.
pub fn health_named(health: &query_log::flow::Health) -> usize {
    use query_log::flow::{
        Aside, AsideRoom, Bound, Damage, DarkBound, Evidence, ListsOwed, More, Retained, Stayed,
        Uncounted,
    };
    let evidence = |evidence: &Evidence| match evidence {
        Evidence::Frame { .. }
        | Evidence::Bytes { .. }
        | Evidence::Trailer { .. }
        | Evidence::Footer
        | Evidence::MonthFrame { .. } => 1,
    };
    let stayed = |stayed: &Stayed| match stayed {
        Stayed::Full | Stayed::Bytes | Stayed::Names | Stayed::Unfinished | Stayed::Failed(_) => 1,
    };
    let dark = |bound: DarkBound| match bound {
        DarkBound::Head | DarkBound::Clock | DarkBound::ClockBefore | DarkBound::Deleted => 1,
    };
    let bound = |bound: Bound| match bound {
        Bound::Days | Bound::Size | Bound::Count => 1,
    };
    let room = |room: &AsideRoom| match room {
        AsideRoom::Unlisted { .. } | AsideRoom::Trimmed { .. } => 1,
    };
    let damaged: usize = health
        .damaged
        .iter()
        .map(|damage: &Damage| evidence(&damage.evidence))
        .sum();
    let aside: usize = health
        .set_aside
        .iter()
        .map(|aside: &Aside| aside.stayed.as_ref().map_or(0, stayed))
        .sum();
    let more = health
        .damaged_more
        .as_ref()
        .map_or(0, |more: &More| usize::from(more.may_repeat));
    let retained = health
        .retention
        .as_ref()
        .map_or(0, |retained: &Retained| bound(retained.bound));
    let owed = health
        .lists_owed
        .as_ref()
        .map_or(0, |owed: &ListsOwed| usize::from(owed.held));
    let uncounted = health
        .uncounted
        .as_ref()
        .map_or(0, |uncounted: &Uncounted| dark(uncounted.bound));
    let room = health.set_aside_room.as_ref().map_or(0, room);
    damaged + aside + more + retained + owed + uncounted + room
}

/// The faults inside a read, by name.
pub fn faults_named(
    _: Option<&query_log::faults::DurableError>,
    _: Option<&query_log::faults::Step>,
    _: Option<&query_log::faults::Untrusted>,
    _: Option<&query_log::faults::Fault>,
    _: Option<&query_log::faults::Refusal>,
    _: Option<&query_log::faults::Unwritable>,
    _: Option<&query_log::faults::CacheFull>,
    _: Option<&query_log::faults::NoRoom>,
    _: Option<&query_log::faults::MonthError>,
    _: Option<&query_log::faults::SegmentError>,
) {
}

/// The answers of the backup for a restore, by name.
pub fn restore_named(root: &std::path::Path) -> Option<usize> {
    let staged: query_log::backup::StagedSegments =
        query_log::backup::staged_segments(root).ok()?;
    let job: Option<query_log::backup::PendingJob> = None;
    let next: Option<&query_log::backup::PendingNext> =
        job.as_ref().and_then(|job| job.next.as_ref());
    let request: Option<&query_log::backup::PendingRequest> =
        next.and_then(|next| next.requests.first());
    let aside = root.join(query_log::backup::SET_ASIDE);
    Some(staged.later.len() + usize::from(request.is_some()) + aside.as_os_str().len())
}
