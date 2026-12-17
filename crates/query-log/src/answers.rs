//! The shapes of the answers of the stats routes, which the routes of `api` serialize: the hours,
//! the top lists and the response time of a range.

use crate::Kept;
use crate::bands::Band;
#[cfg(doc)]
use crate::{LIVE_EVERY, LIVE_HOURS, LIVE_ROWS, LIVE_WAIT, Reader};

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
    /// once. `None` where no question of the hour names a client, for an hour first folded with
    /// `store_clients` off, and for a bucket from before migration 15. A fold with the switch off
    /// keeps the count, and so does a redaction of `client`.
    pub devices: Option<u64>,
    /// How the questions of the hour were answered and how they came. `None` for a bucket from
    /// before migration 15 that no new row has reached.
    pub breakdown: Option<Breakdown>,
    /// The record types of the questions of the hour, the most frequent first, with the rest
    /// under [`REMAINDER`]. The rows sum to `queries`. `None` for an hour that a build before
    /// migration 16 folded and that no new row has reached: a folded hour with a question always
    /// has a row.
    pub qtypes: Option<Vec<Tallied>>,
    /// The response codes the same way.
    pub rcodes: Option<Vec<Tallied>>,
    /// Whether the hour is still being counted: it is the hour that holds now, or one of the two
    /// clock hours of [`LIVE_HOURS`] with rows past the watermark. Such an hour comes from its
    /// rows, or from its bucket where the read did not count them: past [`LIVE_ROWS`], or after a
    /// wait of [`LIVE_WAIT`]. An hour that reads `false` can still change, where a later fold or a
    /// row written late into it moves its counts.
    pub counting: bool,
    /// Whether the hour answers its bucket though rows of it wait that the read did not count:
    /// past [`LIVE_ROWS`], or after a wait of [`LIVE_WAIT`]. Such an hour is `counting` too, and
    /// can be minutes behind its rows, where an hour counted from its rows is [`LIVE_EVERY`]
    /// behind them at most. `false` for every other hour, the hour that holds now included where
    /// the folding has reached all of its rows. One exception: after a restart, until the fold
    /// passes the first row that this process wrote, `Live` does not know which rows wait, so a
    /// clock hour past [`LIVE_ROWS`] can read `true` though the folding has reached all of it.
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
    /// DNS over HTTPS on HTTP/3. An hour that a build before migration 19 counted holds 0 here,
    /// and its questions over HTTP/3 in `https`.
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
    /// The oldest hour of the range whose list holds a key, as [`Reader::top`] says.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had questions and its list names
    /// no key, as [`Reader::top`] says. False where `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range, as
    /// [`crate::Reader::top`] says.
    pub kept: Kept,
}

/// The most blocked names of a range, whether the list is the whole truth, and how far back it
/// names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTop {
    /// The most blocked first, then one [`OTHER`] row for the rest, where something is left out.
    pub names: Vec<BlockedRanked>,
    /// Whether every folded hour of the range held its whole list.
    pub exact: bool,
    /// The oldest hour of the range whose list holds a name, as [`Reader::top`] says.
    pub names_since: Option<i64>,
    /// Whether an hour of the range after [`Self::names_since`] had blocked questions and its list
    /// names no name, as [`Reader::top_blocked`] says. False where `names_since` is `None`.
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range, as
    /// [`crate::Reader::top`] says.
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
    /// Every question of the range, as [`Reader::hourly`] sums them. More than `answers` where an
    /// hour keeps no bands: an hour that a build before migration 18 counted and that no new row
    /// has reached, an hour of 2^31 questions or more, or an hour whose blob does not read.
    pub queries: u64,
    /// The start of the oldest hour of the range that keeps bands. A later hour can keep none.
    pub since: Option<i64>,
    /// Whether an hour of the range is still being counted: the hour that holds now where it has
    /// questions, or a clock hour with rows past the watermark. Such an hour is counted from its
    /// rows, up to [`super::LIVE_EVERY`] behind them, or, past [`super::LIVE_ROWS`] or after a wait
    /// of [`super::LIVE_WAIT`], answers what was folded of it, which is nothing before its first
    /// fold. `hourly` marks only the hours that it answers, so this is true also where the hour is
    /// absent there.
    pub counting: bool,
    /// Whether an hour of the range answers what was folded of it, though rows of it wait that
    /// the read did not count: past [`super::LIVE_ROWS`], or after a wait of [`super::LIVE_WAIT`].
    /// The figures can then be minutes behind the rows, and they hold none of the questions of
    /// such an hour before its first fold. `counting` is true then too.
    pub behind: bool,
    /// The band of each share, or `None` where no answer is counted.
    pub p50: Option<Band>,
    pub p95: Option<Band>,
    pub p99: Option<Band>,
}
