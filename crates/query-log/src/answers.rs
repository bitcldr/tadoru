//! The shapes of the answers of the stats routes, which the log of segments gives and the routes
//! of `api` serialize: the hours, the top lists and the response time of a range.

use crate::Kept;
use crate::bands::Band;

/// The key the remainder of a bucket is written under.
///
/// Not an address and not a name, so it cannot collide with a real one. It is what
/// keeps a top list's total equal to the bucket's total, and without it every
/// percentage a dashboard draws is wrong.
pub const OTHER: &str = "other";

/// How many record types an hour keeps, before the rest goes into one row under [`REMAINDER`].
/// A client chooses the type, out of 65 536 numbers, so the list has a bound.
pub const TOP_TYPES_PER_HOUR: usize = 32;

/// How many response codes an hour keeps, before the rest goes into one row under [`REMAINDER`].
pub const TOP_CODES_PER_HOUR: usize = 16;

/// The key of the row that holds the rest of the types or the codes of an hour. No type and no
/// code is negative, so it cannot collide with one.
pub const REMAINDER: i64 = -1;

/// One hour, as the aggregates hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hourly {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    pub queries: u64,
    pub blocked: u64,
    pub cached: u64,
    pub failed: u64,
    /// The distribution of how long an answer took, in microseconds.
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    /// The distinct devices that asked: a name of `clients.toml` once, and an address with no name
    /// once. `None` where no question of the hour names a client, as with `store_clients` off. A
    /// redaction of `client` keeps the count.
    pub devices: Option<u64>,
    /// How the questions of the hour were answered and how they came. The log of segments always
    /// gives it.
    pub breakdown: Option<Breakdown>,
    /// The record types of the questions of the hour, the most frequent first, with the rest
    /// under [`REMAINDER`]. The rows sum to `queries`. The log of segments always gives them.
    pub qtypes: Option<Vec<Tallied>>,
    /// The response codes the same way.
    pub rcodes: Option<Vec<Tallied>>,
    /// Whether the hour is still being counted: the open hour of the log, the hour after it, or
    /// the hour of the clock. An hour that reads `false` can still change, where a question that
    /// comes late into it moves its counts.
    pub counting: bool,
    /// Always `false`: the log of segments counts each hour from its seals and from the view of
    /// its open hour, so no hour answers behind rows that wait. The writer builds the view again at
    /// once where a seal committed or the open hour moved. Else a counted frame waits for the next
    /// build, no sooner than [`VIEW_EVERY`](crate::stats::VIEW_EVERY) after the last one, and a
    /// build while a seal waits keeps the view of before. So the counts of the open hour can lag
    /// until a newer view is published, and `behind` stays `false` then too. The field keeps the
    /// shape of the answer.
    pub behind: bool,
    /// What the rows that `devices` and the percentiles rest on were kept as. The counts of the
    /// hour count every question, so this says nothing of them.
    pub kept: Kept,
}

/// How the questions of one hour were answered, and the transports they came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Breakdown {
    /// Answered from a zone of this server: `local`, with the AA bit.
    pub authoritative: u64,
    pub forwarded: u64,
    pub recursed: u64,
    /// Any answer that the server wrote, a REFUSED included.
    pub local: u64,
    pub stale: u64,
    pub synthesized: u64,
    /// Not blocked, with a code other than NOERROR and NXDOMAIN, as `failure=true` finds them.
    pub failures: u64,
    pub transports: Transports,
}

/// The questions of an hour by transport. A row written with `store_clients` off has none, so
/// the sum can be less than the questions of the hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Transports {
    pub udp: u64,
    pub tcp: u64,
    pub tls: u64,
    pub https: u64,
    pub quic: u64,
    /// DNS over HTTPS on HTTP/3.
    pub h3: u64,
}

/// One name or one client in a top list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ranked {
    /// The name or the address, or `other` for the remainder of the bucket.
    pub key: String,
    pub queries: u64,
    pub blocked: u64,
}

/// What a top list is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Top {
    Domains,
    Clients,
}

impl Top {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Domains => "domains",
            Self::Clients => "clients",
        }
    }

    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "domains" => Some(Self::Domains),
            "clients" => Some(Self::Clients),
            _ => None,
        }
    }
}

/// One record type or one response code of an hour, and how many questions had it. The key is
/// [`REMAINDER`] for the questions that the list leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tallied {
    pub key: i64,
    pub queries: u64,
}

/// The busiest names or clients of a range, and how far back the list names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedTop {
    /// The busiest first, then one [`OTHER`] row for the rest, where something is left out.
    pub ranked: Vec<Ranked>,
    /// The oldest hour of the range whose list holds a key, clamped to the range. Where the list
    /// of a day stands in for its hours, the oldest key can be older than the range, and the clamp
    /// gives the first hour of the range, which can itself name no key.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had questions and its list names
    /// no key. Where the clamp moved `names_since`, the hour at that edge counts too. False where
    /// `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range.
    pub kept: Kept,
}

/// The most blocked names of a range, whether the list is the whole truth, and how far back it
/// names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTop {
    /// The most blocked first, then one [`OTHER`] row for the rest, where something is left out.
    pub names: Vec<BlockedRanked>,
    /// Whether the list is the whole truth: every hour of the range held its whole list, and the
    /// merge of the lists of the range stayed within its bound. A merge past its bound gives
    /// `false` also where each list of an hour is whole.
    pub exact: bool,
    /// The oldest hour of the range whose list holds a name, clamped to the range, as
    /// [`RankedTop::names_since`] is.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had blocked questions and its list
    /// names no name, with the hour at the edge of a clamp, as [`RankedTop::names_missing`] counts
    /// it. False where `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range.
    pub kept: Kept,
}

/// One blocked name of an hour, and how many of its questions were blocked. The key is [`OTHER`]
/// for the blocked questions that the list leaves out.
///
/// Its own type, and not [`Ranked`]: the list ranks by the blocked questions alone, and keeps no
/// count of every question of the name, so a `queries` would have nothing to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedRanked {
    pub key: String,
    pub blocked: u64,
}

/// The 50th, 95th and 99th percentiles of how long the answers of a range of hours took, each as
/// the band of time that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Latency {
    /// The questions that the figures count: those of the hours of the range that keep bands.
    pub answers: u64,
    /// Every question of the range, as the hourly read sums them. More than `answers` where an
    /// hour of the range keeps no bands.
    pub queries: u64,
    /// The start of the oldest hour of the range that keeps bands. A later hour can keep none.
    pub since: Option<i64>,
    /// Whether an hour of the range is still being counted: the open hour of the log, the hour
    /// after it, or the hour of the clock, where it has questions.
    pub counting: bool,
    /// Always `false`, as [`Hourly::behind`] is.
    pub behind: bool,
    /// The band of each share, or `None` where no answer is counted.
    pub p50: Option<Band>,
    pub p95: Option<Band>,
    pub p99: Option<Band>,
}
