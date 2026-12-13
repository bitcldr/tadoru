//! The JSON of the four answers of the stats, as their routes answer them: `GET
//! /api/stats/hourly`, `latency`, `top` and `top-blocked`.
//!
//! The names, the order of the fields, the words and the rules of the fields that are left out
//! are those of the routes. A test of the API crate holds the two together: the bytes of each
//! writer and those of the types of its route, for the same answer. Each writer adds the one
//! field that the new store gives and the routes do not have yet: `estimated` last in an hour,
//! and `rounded_to_days` last in a top list. Each is left out where it is false.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{HourStats, Rounded};
use crate::bands::Band;
use crate::reads::Write;
use crate::{BlockedRanked, BlockedTop, Kept, Latency, Ranked, RankedTop, Tallied};

/// The key of the counts of `qtypes` and `rcodes` that an hour leaves out.
const OTHER_KEY: &str = "other";

/// `value` as JSON at the end of `out`.
fn json_into(out: &mut Vec<u8>, value: &impl Serialize) {
    #[expect(
        clippy::expect_used,
        reason = "the types here hold text, numbers, maps and lists alone, which JSON always writes"
    )]
    serde_json::to_writer(out, value).expect("an answer of the stats writes as JSON");
}

/// `value`, an object, as JSON at the end of `out` with no `{`: the rest of an object whose head
/// wrote its `{` and its first field already.
fn rest_into(out: &mut Vec<u8>, value: &impl Serialize) {
    let start = out.len();
    json_into(out, value);
    out.remove(start);
}

/// The word of `kept`, and the N of `one_in` beside `kept: one_in` alone.
fn kept_of(kept: Kept) -> (&'static str, Option<u32>) {
    match kept {
        Kept::All => ("all", None),
        Kept::OneIn(n) => ("one_in", Some(n.get())),
        Kept::Mixed => ("mixed", None),
        Kept::CountsAlone => ("counts_alone", None),
    }
}

/// A list of types or codes of an hour as the route names it: each key by `name`, and every key
/// that `name` cannot name, the remainder too, summed under `other`.
fn named(list: &[Tallied], name: impl Fn(i64) -> Option<String>) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for tallied in list {
        let key = name(tallied.key).unwrap_or_else(|| OTHER_KEY.to_owned());
        let count: &mut u64 = counts.entry(key).or_default();
        *count = count.saturating_add(tallied.queries);
    }
    counts
}

/// The name of a record type, or `None` for a number that is no type.
fn type_name(key: i64) -> Option<String> {
    let value = u16::try_from(key).ok()?;
    Some(dns_proto::RecordType::new(value).to_string())
}

/// The name of a response code, or `None` for a number that is no code.
fn code_name(key: i64) -> Option<String> {
    let value = u16::try_from(key).ok()?;
    dns_proto::Rcode::new(value).map(|code| code.to_string())
}

/// Whether a flag is false, for the fields that the answer leaves out where false.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde gives the field by reference"
)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// One hour, in the fields of `Hour` of the route, and `estimated`.
#[derive(Serialize)]
pub(super) struct HourOut {
    hour: i64,
    queries: u64,
    blocked: u64,
    cached: u64,
    failed: u64,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    devices: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authoritative: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    forwarded: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recursed: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stale: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    synthesized: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failures: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transports: Option<TransportsOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qtypes: Option<BTreeMap<String, u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rcodes: Option<BTreeMap<String, u64>>,
    counting: bool,
    behind: bool,
    kept: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    one_in: Option<u32>,
    #[serde(skip_serializing_if = "is_false")]
    estimated: bool,
}

/// The questions of one hour by transport, in the fields of the route.
#[derive(Serialize)]
struct TransportsOut {
    udp: u64,
    tcp: u64,
    tls: u64,
    https: u64,
    quic: u64,
    h3: u64,
}

impl HourOut {
    pub(super) fn of(stats: &HourStats) -> Self {
        let hour = &stats.hourly;
        let parts = hour.breakdown;
        let (kept, one_in) = kept_of(hour.kept);
        Self {
            hour: hour.hour,
            queries: hour.queries,
            blocked: hour.blocked,
            cached: hour.cached,
            failed: hour.failed,
            p50_us: hour.p50_us,
            p95_us: hour.p95_us,
            p99_us: hour.p99_us,
            devices: hour.devices,
            authoritative: parts.map(|parts| parts.authoritative),
            forwarded: parts.map(|parts| parts.forwarded),
            recursed: parts.map(|parts| parts.recursed),
            local: parts.map(|parts| parts.local),
            stale: parts.map(|parts| parts.stale),
            synthesized: parts.map(|parts| parts.synthesized),
            failures: parts.map(|parts| parts.failures),
            transports: parts.map(|parts| TransportsOut {
                udp: parts.transports.udp,
                tcp: parts.transports.tcp,
                tls: parts.transports.tls,
                https: parts.transports.https,
                quic: parts.transports.quic,
                h3: parts.transports.h3,
            }),
            qtypes: hour.qtypes.as_deref().map(|list| named(list, type_name)),
            rcodes: hour.rcodes.as_deref().map(|list| named(list, code_name)),
            counting: hour.counting,
            behind: hour.behind,
            kept,
            one_in,
            estimated: stats.estimated,
        }
    }
}

/// The writer of `GET /api/stats/hourly`: a list with a part for each hour.
pub(crate) struct HoursWriter {
    hours: Vec<HourStats>,
}

impl HoursWriter {
    pub(crate) const fn new(hours: Vec<HourStats>) -> Self {
        Self { hours }
    }
}

impl Write for HoursWriter {
    fn parts(&self) -> usize {
        self.hours.len()
    }

    fn head(&self, out: &mut Vec<u8>) {
        out.push(b'[');
    }

    fn part(&self, at: usize, out: &mut Vec<u8>) {
        if at > 0 {
            out.push(b',');
        }
        if let Some(hour) = self.hours.get(at) {
            json_into(out, &HourOut::of(hour));
        }
    }

    fn tail(&self, out: &mut Vec<u8>) {
        out.push(b']');
    }
}

/// One band of time, in the fields of the route.
#[derive(Serialize)]
pub(super) struct BandOut {
    from_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    to_us: Option<u64>,
}

impl BandOut {
    const fn of(band: Band) -> Self {
        Self {
            from_us: band.from_us,
            to_us: band.to_us,
        }
    }
}

/// The answer of `GET /api/stats/latency`, in the fields of the route.
#[derive(Serialize)]
pub(super) struct LatencyOut {
    answers: u64,
    queries: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<i64>,
    counting: bool,
    behind: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    p50: Option<BandOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p95: Option<BandOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p99: Option<BandOut>,
}

impl LatencyOut {
    pub(super) fn of(latency: &Latency) -> Self {
        Self {
            answers: latency.answers,
            queries: latency.queries,
            since: latency.since,
            counting: latency.counting,
            behind: latency.behind,
            p50: latency.p50.map(BandOut::of),
            p95: latency.p95.map(BandOut::of),
            p99: latency.p99.map(BandOut::of),
        }
    }
}

/// The writer of `GET /api/stats/latency`: one object, with no part.
pub(crate) struct LatencyWriter {
    latency: Latency,
}

impl LatencyWriter {
    pub(crate) const fn new(latency: Latency) -> Self {
        Self { latency }
    }
}

impl Write for LatencyWriter {
    fn parts(&self) -> usize {
        0
    }

    fn head(&self, out: &mut Vec<u8>) {
        json_into(out, &LatencyOut::of(&self.latency));
    }

    fn part(&self, _at: usize, _out: &mut Vec<u8>) {}

    fn tail(&self, _out: &mut Vec<u8>) {}
}

/// One rank of a top list, in the fields of the route.
#[derive(Serialize)]
pub(super) struct RankOut<'r> {
    key: &'r str,
    queries: u64,
    blocked: u64,
}

impl<'r> RankOut<'r> {
    pub(super) fn of(ranked: &'r Ranked) -> Self {
        Self {
            key: &ranked.key,
            queries: ranked.queries,
            blocked: ranked.blocked,
        }
    }
}

/// The fields of a top list after its ranks.
#[derive(Serialize)]
pub(super) struct TopRest {
    #[serde(skip_serializing_if = "Option::is_none")]
    names_since: Option<i64>,
    names_missing: bool,
    kept: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    one_in: Option<u32>,
    #[serde(skip_serializing_if = "is_false")]
    rounded_to_days: bool,
}

impl TopRest {
    pub(super) fn of(top: &Rounded<RankedTop>) -> Self {
        let (kept, one_in) = kept_of(top.answer.kept);
        Self {
            names_since: top.answer.names_since,
            names_missing: top.answer.names_missing,
            kept,
            one_in,
            rounded_to_days: top.rounded_to_days,
        }
    }
}

/// The writer of `GET /api/stats/top`: `ranks` with a part for each rank, then the rest.
pub(crate) struct TopWriter {
    top: Rounded<RankedTop>,
}

impl TopWriter {
    pub(crate) const fn new(top: Rounded<RankedTop>) -> Self {
        Self { top }
    }
}

impl Write for TopWriter {
    fn parts(&self) -> usize {
        self.top.answer.ranked.len()
    }

    fn head(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"ranks\":[");
    }

    fn part(&self, at: usize, out: &mut Vec<u8>) {
        if at > 0 {
            out.push(b',');
        }
        if let Some(ranked) = self.top.answer.ranked.get(at) {
            json_into(out, &RankOut::of(ranked));
        }
    }

    fn tail(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"],");
        rest_into(out, &TopRest::of(&self.top));
    }
}

/// One blocked name, in the fields of the route.
#[derive(Serialize)]
pub(super) struct BlockedOut<'r> {
    key: &'r str,
    blocked: u64,
}

impl<'r> BlockedOut<'r> {
    pub(super) fn of(ranked: &'r BlockedRanked) -> Self {
        Self {
            key: &ranked.key,
            blocked: ranked.blocked,
        }
    }
}

/// The fields of a list of the most blocked names after its names.
#[derive(Serialize)]
pub(super) struct BlockedRest {
    exact: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    names_since: Option<i64>,
    names_missing: bool,
    kept: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    one_in: Option<u32>,
    #[serde(skip_serializing_if = "is_false")]
    rounded_to_days: bool,
}

impl BlockedRest {
    pub(super) fn of(top: &Rounded<BlockedTop>) -> Self {
        let (kept, one_in) = kept_of(top.answer.kept);
        Self {
            exact: top.answer.exact,
            names_since: top.answer.names_since,
            names_missing: top.answer.names_missing,
            kept,
            one_in,
            rounded_to_days: top.rounded_to_days,
        }
    }
}

/// The writer of `GET /api/stats/top-blocked`: `names` with a part for each name, then the rest.
pub(crate) struct BlockedWriter {
    top: Rounded<BlockedTop>,
}

impl BlockedWriter {
    pub(crate) const fn new(top: Rounded<BlockedTop>) -> Self {
        Self { top }
    }
}

impl Write for BlockedWriter {
    fn parts(&self) -> usize {
        self.top.answer.names.len()
    }

    fn head(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"names\":[");
    }

    fn part(&self, at: usize, out: &mut Vec<u8>) {
        if at > 0 {
            out.push(b',');
        }
        if let Some(ranked) = self.top.answer.names.get(at) {
            json_into(out, &BlockedOut::of(ranked));
        }
    }

    fn tail(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"],");
        rest_into(out, &BlockedRest::of(&self.top));
    }
}

/// The whole of what `writer` writes, as one buffer: what the chunks of its body join to.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
fn whole(writer: &impl Write) -> Vec<u8> {
    let mut out = Vec::new();
    writer.head(&mut out);
    for at in 0..writer.parts() {
        writer.part(at, &mut out);
    }
    writer.tail(&mut out);
    out
}

/// The whole JSON of `GET /api/stats/hourly` for `hours`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn hours_json(hours: Vec<HourStats>) -> Vec<u8> {
    whole(&HoursWriter::new(hours))
}

/// The whole JSON of `GET /api/stats/latency` for `latency`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn latency_json(latency: Latency) -> Vec<u8> {
    whole(&LatencyWriter::new(latency))
}

/// The whole JSON of `GET /api/stats/top` for `top`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn top_json(top: Rounded<RankedTop>) -> Vec<u8> {
    whole(&TopWriter::new(top))
}

/// The whole JSON of `GET /api/stats/top-blocked` for `top`.
#[cfg(any(test, all(debug_assertions, feature = "test-support")))]
#[must_use]
pub fn blocked_json(top: Rounded<BlockedTop>) -> Vec<u8> {
    whole(&BlockedWriter::new(top))
}
