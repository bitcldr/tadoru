//! The routes of the statistics: the hourly counts, the busiest names and clients, the most
//! blocked names, and the bands of the time taken, all read from the buckets of the query log.

use crate::guard::Needs;
use std::collections::BTreeMap;
use tadoru_core::rights::Section;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixMillis;

use super::{NOTHING_TO_AGGREGATE, now_seconds};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// What the rows behind a figure were kept as, under `keep_one_row_in` of `server.toml`.
///
/// A log that keeps one question in N as a row counts every other question, so the counts stay
/// exact. A list, a count of devices and the percentiles of an hour rest on the rows, and a row
/// kept one in N stands for N questions, so those figures are estimates.
///
/// - `all`: every question is a row, so nothing is estimated.
/// - `one_in`: each row was kept as one question in `one_in`, and weighs that many.
/// - `mixed`: the rows were kept under more than one N, or beside questions skipped under an N that
///   no row shows, or in an hour that an older build counted while it kept one question in N.
/// - `counts_alone`: no row holds an N, so the questions are counted and no list names them. They
///   are in `other` alone. Such an hour has no devices, and its percentiles come from the counts.
///
/// A change between two N above 1 does not start the count of the questions again. So at each such
/// change, at most (old N - 1) + (new N - 1) questions, on both sides of the change, can be counted
/// in an hour whose rows show the other N, or in an hour of counts alone. The first hour reads
/// `one_in` with the N of its rows. A range that holds the hour of counts alone and hours of the
/// other N reads `one_in` with that N.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Kept {
    /// Every question is a row: nothing is estimated.
    All,
    /// Each row was kept as one question in `one_in`, and weighs that many: the figures are
    /// estimates.
    OneIn,
    /// The rows were kept under more than one N, or beside questions skipped under an N that no
    /// row shows, or in an hour that an older build counted while it kept one question in N.
    Mixed,
    /// No row holds an N, so the questions are counted and no list names them: they are in
    /// `other` alone. An hour of such questions has no devices, and its percentiles come from the
    /// counts.
    CountsAlone,
}

/// `kept` and `one_in` of an answer, from the state of the query log, so `one_in` is there only
/// beside `kept: one_in`.
fn kept_of(kept: query_log::Kept) -> (Kept, Option<u32>) {
    match kept {
        query_log::Kept::All => (Kept::All, None),
        query_log::Kept::OneIn(n) => (Kept::OneIn, Some(n.get())),
        query_log::Kept::Mixed => (Kept::Mixed, None),
        query_log::Kept::CountsAlone => (Kept::CountsAlone, None),
    }
}

/// One hour of the aggregates.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Hour {
    /// The start of the hour, in milliseconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub hour: UnixMillis,
    /// How many queries arrived in that hour.
    pub queries: u64,
    /// How many of them a blocklist answered.
    pub blocked: u64,
    /// How many the cache answered without asking anybody.
    pub cached: u64,
    /// How many were answered with SERVFAIL, such as after a timeout or where no upstream
    /// answered. `failures` counts every code of a failure.
    pub failed: u64,
    /// How long an answer took, in microseconds, at the middle and the tail. Not an
    /// average: a small number of very slow answers is what a person notices, and it
    /// barely moves a mean.
    pub p50_us: u64,
    /// The slowest answer in the fastest 95 out of 100, in microseconds.
    pub p95_us: u64,
    /// The same for 99 out of 100, which is where a person notices.
    pub p99_us: u64,
    /// How many distinct devices asked. A client that `clients.toml` names counts once, whatever
    /// addresses it used. A client with no name counts once for each address, so a phone with
    /// temporary IPv6 addresses can count more than once. Absent for an hour where no question
    /// names a client, for an hour first counted with `store_clients` off, and for an hour that
    /// an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<u64>,
    /// How many this server answered from a zone that it holds: a `local` answer with the AA bit.
    /// At most `local`. An alias of a zone that an upstream finished counts in `forwarded` or
    /// `recursed` alone. A question of an older build has no AA bit, so the count can be short in
    /// the hour of an upgrade. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative: Option<u64>,
    /// How many were asked upstream. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<u64>,
    /// How many were walked from the root, in the recursive mode. Absent for an hour that an
    /// older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recursed: Option<u64>,
    /// How many answers this server wrote itself: those from a zone, and also a REFUSED or a
    /// SERVFAIL of its own. `local` less `authoritative` is the rest of them. Absent for an hour
    /// that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<u64>,
    /// How many the cache answered past the time to live, because no current answer came. Absent
    /// for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<u64>,
    /// How many were made from denials that the server proved before, with no query upstream.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthesized: Option<u64>,
    /// How many failed: not blocked, with a code other than NOERROR and NXDOMAIN. These are the
    /// rows that `failure=true` of `GET /api/queries` finds. `failed` counts SERVFAIL alone.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failures: Option<u64>,
    /// How many came over each transport. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<HourTransports>,
    /// How many asked for each record type, by its name, such as `A`, `AAAA` or `TYPE65280` for a
    /// number with no name. The 32 most frequent types of the hour, and `other` for the rest, so
    /// the counts sum to `queries`. A name of a type is upper case, so `other` is never one.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtypes: Option<BTreeMap<String, u64>>,
    /// How many were answered with each response code, by its name, such as `NOERROR`, `SERVFAIL`
    /// or `RCODE23` for a number with no name. The 16 most frequent codes of the hour, and `other`
    /// for the rest, so the counts sum to `queries`. Absent for an hour that an older build
    /// counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcodes: Option<BTreeMap<String, u64>>,
    /// Whether the hour is still being counted: the hour of the clock, the open hour of the query
    /// log, or the hour after it. Its counts come from what the log counted so far, which a read
    /// sees about a minute after a question: the counts take a row once a flush of the log
    /// appends it, every 60 seconds or sooner on a busy server. A read then sees them once the
    /// view of the counts is built again: a build is due 5 seconds after the start of the last
    /// one, or 20 times the time of the last build after its start where that is longer, and the
    /// view shows its counts once that build ends. An hour that reads `false` can still change: a
    /// late question of it counts as a correction.
    pub counting: bool,
    /// Always `false`: each hour answers every question that the log counted. A client of an
    /// earlier build read `true` as an hour that answered only what was folded of it.
    pub behind: bool,
    /// What the rows that `devices`, `p50_us`, `p95_us` and `p99_us` of the hour rest on were
    /// kept as. The counts of the hour count every question, and this says nothing of them.
    #[schema(example = "all")]
    pub kept: Kept,
    /// The N of `kept: one_in`, from 2 to 1000. Absent for every other `kept`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, minimum = 2, maximum = 1000, example = 10)]
    pub one_in: Option<u32>,
    /// Whether `devices` or a percentile of the hour is an estimate, not an exact figure: past
    /// the bounds of its counts, over more than one part of the hour, or after a correction, a
    /// purge or a part that went. Absent where false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub estimated: bool,
}

/// The key of the counts of `qtypes` and `rcodes` that the hour leaves out.
const OTHER_KEY: &str = "other";

/// A list of types or codes of an hour as the answer names it: each key by `name`, and the
/// remainder, with every key that `name` cannot name, summed under `other`. A key that names
/// nothing is a value of a damaged or foreign file, and summing it keeps the total equal to
/// `queries`.
fn named(
    list: &[query_log::Tallied],
    name: impl Fn(i64) -> Option<String>,
) -> BTreeMap<String, u64> {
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

/// The questions of one hour by the transport that they came over.
///
/// A question with no transport counts in none of them: a question of an older build, and a
/// question written with `store_clients` off. So the sum can be less than `queries`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HourTransports {
    /// DNS over UDP.
    pub udp: u64,
    /// DNS over TCP.
    pub tcp: u64,
    /// DNS over TLS.
    pub tls: u64,
    /// DNS over HTTPS on HTTP/2 or HTTP/1.1, `doh.sock` included. An hour that a build that counted
    /// HTTP/3 as `https` counted holds DNS over HTTPS on HTTP/3 here too.
    pub https: u64,
    /// DNS over QUIC.
    pub quic: u64,
    /// DNS over HTTPS on HTTP/3. 0 for an hour that a build that counted HTTP/3 as `https` counted,
    /// which counted those questions in `https`.
    pub h3: u64,
}

impl From<query_log::Hourly> for Hour {
    fn from(hour: query_log::Hourly) -> Self {
        let parts = hour.breakdown;
        Self {
            hour: UnixMillis::new(hour.hour),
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
            transports: parts.map(|parts| HourTransports {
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
            kept: kept_of(hour.kept).0,
            one_in: kept_of(hour.kept).1,
            estimated: false,
        }
    }
}

/// What a range of hours asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
///
/// Each end is a [`UnixMillis`], so a bare number and a time in seconds do not stand in for it:
///
/// ```compile_fail,E0308
/// let _ = api::routes::Hours { from: Some(1_i64), to: None };
/// ```
///
/// ```compile_fail,E0308
/// let _ = api::routes::Hours {
///     from: Some(tadoru_core::UnixSeconds::new(1)),
///     to: None,
/// };
/// ```
///
/// The same lines with milliseconds build:
///
/// ```
/// let _ = api::routes::Hours { from: Some(tadoru_core::UnixMillis::new(1)), to: None };
/// ```
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Hours {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means the 744 hours
    /// (31 days) that end with the hour of `to`. A range that holds more than 744 hours is
    /// refused.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now. Both ends are
    /// inside, so the hour that starts at `to`, or holds it, is in the answer. The next part of a
    /// long range starts at the start of the hour after the hour of the last `to`.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
}

/// Which list `GET /api/stats/top` answers with.
///
/// The schema's vocabulary for the `kind` parameter. The store has its own type for the
/// same choice, and this one is the wire's: the API says what it accepts without the
/// store having to know about schema documents.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TopKind {
    /// The names that were asked for.
    Domains,
    /// The addresses that asked.
    Clients,
}

/// What a top list asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopOf {
    /// Which list: `domains` for the names asked for, `clients` for the addresses that
    /// asked. `domains` by default.
    // A string in the extractor and an enumeration in the schema. An enumeration here
    // hands a bad value to the framework, which answers without a problem document,
    // while this handler's own message says what the two lists are.
    #[param(value_type = Option<TopKind>, example = "domains")]
    pub kind: Option<String>,
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every
    /// hour the buckets still hold.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
    /// How many at most, and a thousand at the very most. A hundred by default, and
    /// everything the list leaves out is summed into one `other` row.
    #[param(example = 20)]
    pub limit: Option<usize>,
}

/// One name or client in a top list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Rank {
    /// The name or the address, or `other` for everything the list left out. That
    /// row is what makes the totals add up.
    pub key: String,
    /// How many queries that name or client accounted for in the range.
    pub queries: u64,
    /// How many of those a blocklist answered.
    pub blocked: u64,
}

/// The busiest names or clients across a range, and how far back the list names them.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TopList {
    /// The busiest first, then one `other` row for what the answer left out.
    pub ranks: Vec<Rank>,
    /// The start of the oldest hour of the range whose list names a key, in milliseconds since
    /// the Unix epoch: a name, or an address for `kind=clients`. An hour before it holds no list,
    /// so its questions are in `other` alone. An hour after it can hold none either. A list goes
    /// for its share of `retention_mib`, oldest hour first, and an hour counted with `store_names`
    /// or `store_clients` off, or a purge, leaves one out. Absent where no hour of the range names
    /// a key. The hour that holds now counts where the answer counted it from the query log. A
    /// quiet hour has no list either, so names were lost only where `GET /api/stats/hourly` shows
    /// an hour with questions before it, or where `names_missing` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false, example = 1789134000000_i64)]
    pub names_since: Option<UnixMillis>,
    /// Whether an hour of the range after `names_since` had questions and its list names no key:
    /// it holds no list, because `store_names` or `store_clients` was off then or a purge cleared
    /// it, or `other` alone, because its questions named nothing, or because the log keeps one
    /// question in N (`keep_one_row_in` above 1) and kept no row of the hour. Its questions are in
    /// `other` alone. The hour that holds now counts as for `names_since`. False where `names_since` is
    /// absent: then no hour names a key.
    #[schema(example = false)]
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range: `all` where every
    /// question is a row, `one_in` where each row was kept as one question in `one_in` and weighs
    /// that many, so the list is an estimate, `mixed` where the rows of the range were kept under
    /// more than one N, and `counts_alone` where no row of the range holds an N, so its questions
    /// are in `other` alone. The totals of the list stay exact. A change between two N above 1 can
    /// leave a few questions counted in an hour whose rows show the other N, or in an hour of
    /// counts alone, so a range can read `one_in` with one N, as `Kept` says.
    #[schema(example = "all")]
    pub kept: Kept,
    /// The N of `kept: one_in`, from 2 to 1000. Absent for every other `kept`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, minimum = 2, maximum = 1000, example = 10)]
    pub one_in: Option<u32>,
    /// Whether a day of the range took its daily lists, so the hours of that day outside the
    /// range count too. Absent where false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub rounded_to_days: bool,
}

/// The most a top list answers with.
pub const MAX_RANKED: usize = 1000;

/// What happened, hour by hour.
///
/// From the counts of the hours, which the query log keeps for `stats_retention_days` after the
/// hour they count, so they outlive the rows. The hour of the clock, the open hour of the log and
/// the hour after it come from what the log counted so far, which a read sees about a minute
/// after a question, and `counting` marks them. `behind` is always `false`.
///
/// One answer holds 744 hours (31 days) at most, so its size has a bound. Ask for a longer
/// range in parts, and start each part at the start of the hour after the hour of the `to` of
/// the part before.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/stats/hourly",
    tag = "statistics",
    params(Hours),
    responses(
        (status = 200, body = Vec<Hour>, description = "The hours, oldest first", example = json!([{"hour": 1789134000000_i64, "queries": 1842, "blocked": 0, "cached": 1201, "failed": 3, "p50_us": 180, "p95_us": 14200, "p99_us": 31000, "devices": 7, "authoritative": 40, "forwarded": 590, "recursed": 0, "local": 44, "stale": 2, "synthesized": 5, "failures": 6, "transports": {"udp": 1610, "tcp": 12, "tls": 160, "https": 48, "quic": 0, "h3": 12}, "qtypes": {"A": 1020, "AAAA": 690, "HTTPS": 110, "PTR": 21, "other": 1}, "rcodes": {"NOERROR": 1700, "NXDOMAIN": 136, "SERVFAIL": 3, "REFUSED": 3}, "counting": false, "behind": false, "kept": "all"}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range this cannot read, or one that holds more than 744 hours (`range-too-long`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still starting (`query-log-starting`), or a redaction runs (`still-clearing`, with `Retry-After: 1`). A redaction waits for each read that holds a page, so a stalled client can make it last up to its 30 seconds"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The disk of the query log has no room for this read (`no-room`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second, or no room in the catalog of the month files for a refresh (`busy`), with `Retry-After: 1`. Or too many failed attempts with this credential: a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn hourly(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    asked: Result<axum::extract::Query<Hours>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Queries),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // A query that does not read, such as a `from` that is not a number, is a problem document,
    // as on the top lists, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request("from and to come once each, and are whole numbers")
            .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match hourly_window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };

    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_AGGREGATE),
    };
    // On a blocking thread: the read takes a place of the stats, which can wait up to a second.
    let read = tokio::task::spawn_blocking(move || flow.hourly(from, to)).await;
    match read {
        Ok(Ok(mut body)) => super::log_answers::leased(watch, move || body.next_chunk()),
        Ok(Err(error)) => super::log_answers::stats_error(&error),
        Err(error) => Problem::storage(
            "The buckets could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The busiest names or clients across a range.
///
/// From the lists of the hours. The hours that `GET /api/stats/hourly` marks as `counting` come
/// from what the log counted so far, which a read sees about a minute after a question, as
/// `counting` of `GET /api/stats/hourly` says. With
/// `store_names` or `store_clients` off, such an hour names nothing new, and `other` takes its
/// new questions.
///
/// `names_since` says how far back the lists name anything. The oldest hours lose their lists
/// first, to the share of `retention_mib` that the lists may take, and keep their counts.
/// `names_missing` says whether a later hour with questions names nothing.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/stats/top",
    tag = "statistics",
    params(TopOf),
    responses(
        (status = 200, body = TopList, description = "The busiest first, and how far back the list names them", example = json!({"ranks": [{"key": "example.com.", "queries": 412, "blocked": 0}, {"key": "other", "queries": 118, "blocked": 0}], "names_since": 1789134000000_i64, "names_missing": false, "kept": "one_in", "one_in": 10})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A kind or a range this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still starting (`query-log-starting`), or a redaction runs (`still-clearing`, with `Retry-After: 1`). A redaction waits for each read that holds a page, so a stalled client can make it last up to its 30 seconds"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The disk of the query log has no room for this read (`no-room`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second, no thread of the reads, no room in the cache of the index, or no room in the catalog of the month files for a refresh (`busy`), with `Retry-After: 1`. Or too many failed attempts with this credential: a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn top(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    asked: Result<axum::extract::Query<TopOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Queries),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // A query that does not read, such as a `limit` that is not a number, is a problem document,
    // as on `top-blocked`, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "kind, from, to and limit come once each. from and to are whole numbers, and limit \
             is a whole number from 0",
        )
        .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };

    let kind = asked.kind.as_deref().unwrap_or("domains");
    let Some(which) = query_log::Top::from_label(kind) else {
        return Problem::bad_request(format!(
            "{kind:?} is not a list this server keeps. It is domains or clients"
        ))
        .into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };
    let limit = asked.limit.unwrap_or(100).min(MAX_RANKED);

    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_AGGREGATE),
    };
    // A place among the reads that scan the log first, then the thread of the reads. The place
    // goes into the job, so it ends with the read, also past the wait of this route.
    let Some(permit) = super::queries::scanning_place(&state).await else {
        return super::queries::scanning_busy();
    };
    let read =
        tokio::task::spawn_blocking(move || flow.top_holding(which, (from, to), limit, permit))
            .await;
    match read {
        Ok(Ok(mut body)) => super::log_answers::leased(watch, move || body.next_chunk()),
        Ok(Err(error)) => super::log_answers::stats_error(&error),
        Err(error) => Problem::storage(
            "The top list could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(all(test, debug_assertions))]
/// The answer of `GET /api/stats/top` for the list `found`.
pub(super) fn top_list_of(found: query_log::RankedTop) -> TopList {
    TopList {
        ranks: found
            .ranked
            .into_iter()
            .map(|ranked| Rank {
                key: ranked.key,
                queries: ranked.queries,
                blocked: ranked.blocked,
            })
            .collect(),
        names_since: found.names_since.map(UnixMillis::new),
        names_missing: found.names_missing,
        kept: kept_of(found.kept).0,
        one_in: kept_of(found.kept).1,
        rounded_to_days: false,
    }
}

/// What a list of the most blocked names asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopBlockedOf {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every
    /// hour the buckets still hold.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
    /// How many names at most, and a thousand at the very most. A hundred by default, and the
    /// blocked questions the list leaves out are summed into one `other` row.
    #[param(example = 20)]
    pub limit: Option<usize>,
}

/// One blocked name in the list of the most blocked.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BlockedRank {
    /// The name, or `other` for the blocked questions the list left out.
    pub key: String,
    /// How many questions for that name were blocked in the range.
    pub blocked: u64,
}

/// The names with the most blocked questions across a range.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TopBlocked {
    /// The most blocked first, then one `other` row for what the answer left out.
    pub names: Vec<BlockedRank>,
    /// Whether the list is the whole truth. Each hour keeps its 1000 most blocked names, so a
    /// name that was 1001st in each of many hours can have the most blocks in the range and still
    /// be missing. It is `false` where any hour of the range holds a partial list or none: more
    /// than 1000 blocked names in an hour, an hour counted with `store_names` off, or an hour
    /// whose names a purge of `name` dropped. It is `false` too where an hour of the range has no
    /// known count or lost a part, or holds a correction of a late question, and where a day of
    /// the range is not exact by its month file of the counts. It is `false` where the merge of
    /// the lists reached its bound of memory, so later names went to `other`, and where the range
    /// holds hours after the last seal that the log cannot read yet. The hour that holds now
    /// answers from what the log counted so far, and is exact by the same rules. And it is
    /// `false` for an hour of a log that keeps one question in N (`keep_one_row_in` above 1): its
    /// list stands for questions that no row holds.
    pub exact: bool,
    /// The start of the oldest hour of the range whose list names a blocked name, in milliseconds
    /// since the Unix epoch, as on `GET /api/stats/top`. Absent where no hour of the range names
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, nullable = false, example = 1789134000000_i64)]
    pub names_since: Option<UnixMillis>,
    /// Whether an hour of the range after `names_since` had blocked questions and its list names
    /// no blocked name: it holds no list, because `store_names` was off then, a purge cleared it
    /// or an older build counted it, or `other` alone, because its questions named nothing, or
    /// because the log keeps one question in N (`keep_one_row_in` above 1) and kept no blocked row
    /// of the hour. Its blocked questions are in `other` alone. The hour that holds now counts as for
    /// `names_since`. False where `names_since` is absent: then no hour names a blocked name. It
    /// is narrower than `exact`, which is also false for a list cut at 1000 names, an hour before
    /// `names_since` that had blocked questions, and a current hour that the answer did not count
    /// from the query log.
    #[schema(example = false)]
    pub names_missing: bool,
    /// What the rows that the list rests on were kept as, over the range: `all` where every
    /// question is a row, `one_in` where each row was kept as one question in `one_in` and weighs
    /// that many, so the list is an estimate, `mixed` where the rows of the range were kept under
    /// more than one N, and `counts_alone` where no row of the range holds an N, so its questions
    /// are in `other` alone. The totals of the list stay exact. A change between two N above 1 can
    /// leave a few questions counted in an hour whose rows show the other N, or in an hour of
    /// counts alone, so a range can read `one_in` with one N, as `Kept` says.
    #[schema(example = "all")]
    pub kept: Kept,
    /// The N of `kept: one_in`, from 2 to 1000. Absent for every other `kept`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, minimum = 2, maximum = 1000, example = 10)]
    pub one_in: Option<u32>,
    /// Whether a day of the range took its daily lists, so the hours of that day outside the
    /// range count too. Absent where false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub rounded_to_days: bool,
}

/// The names with the most blocked questions across a range.
///
/// Ranked by the blocked questions, so a name that is blocked often and asked less than the
/// busiest names is here, and in the `other` row of `GET /api/stats/top`. The hour that holds
/// now, and the hour before it in the minutes after it ended, come from the query log where the
/// lists do not hold all of it yet, as on `GET /api/stats/top`. `exact` says whether the list is
/// the whole truth, and `names_since` how far back it names anything. `names_missing` says
/// whether a later hour with blocked questions names nothing.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/stats/top-blocked",
    tag = "statistics",
    params(TopBlockedOf),
    responses(
        (status = 200, body = TopBlocked, description = "The most blocked first, and whether the list is exact", example = json!({"names": [{"key": "ads.example.", "blocked": 412}, {"key": "other", "blocked": 18}], "exact": false, "names_since": 1789134000000_i64, "names_missing": false, "kept": "one_in", "one_in": 10})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range or a limit this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still starting (`query-log-starting`), or a redaction runs (`still-clearing`, with `Retry-After: 1`). A redaction waits for each read that holds a page, so a stalled client can make it last up to its 30 seconds"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The disk of the query log has no room for this read (`no-room`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second, no thread of the reads, no room in the cache of the index, or no room in the catalog of the month files for a refresh (`busy`), with `Retry-After: 1`. Or too many failed attempts with this credential: a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn top_blocked(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    asked: Result<axum::extract::Query<TopBlockedOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Queries),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // A query that does not read, such as a `limit` that is not a number, is a problem document
    // too, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "from, to and limit come once each. from and to are whole numbers, and limit is a \
             whole number from 0",
        )
        .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };
    let limit = asked.limit.unwrap_or(100).min(MAX_RANKED);

    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_AGGREGATE),
    };
    let Some(permit) = super::queries::scanning_place(&state).await else {
        return super::queries::scanning_busy();
    };
    let read =
        tokio::task::spawn_blocking(move || flow.top_blocked_holding((from, to), limit, permit))
            .await;
    match read {
        Ok(Ok(mut body)) => super::log_answers::leased(watch, move || body.next_chunk()),
        Ok(Err(error)) => super::log_answers::stats_error(&error),
        Err(error) => Problem::storage(
            "The blocked names could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(all(test, debug_assertions))]
/// The answer of `GET /api/stats/top-blocked` for the list `found`.
pub(super) fn top_blocked_of(found: query_log::BlockedTop) -> TopBlocked {
    TopBlocked {
        names: found
            .names
            .into_iter()
            .map(|ranked| BlockedRank {
                key: ranked.key,
                blocked: ranked.blocked,
            })
            .collect(),
        exact: found.exact,
        names_since: found.names_since.map(UnixMillis::new),
        names_missing: found.names_missing,
        kept: kept_of(found.kept).0,
        one_in: kept_of(found.kept).1,
        rounded_to_days: false,
    }
}

/// What `GET /api/stats/latency` is asked for. The handler takes it as a `Result`, which hides
/// from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LatencyOf {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every hour that
    /// the buckets still hold. There is no bound of hours.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now. Both ends are
    /// inside, so the hour that starts at `to`, or holds it, is in the answer.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
}

/// One band of time: the answers that took at least `from_us` and less than `to_us`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LatencyBand {
    /// The lower edge, in microseconds, inside the band. 0 for the band under 100 µs.
    #[schema(example = 1330)]
    pub from_us: u64,
    /// The upper edge, in microseconds, outside the band. Absent for the last band, 10 s and more.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 1780)]
    pub to_us: Option<u64>,
}

impl From<query_log::bands::Band> for LatencyBand {
    fn from(band: query_log::bands::Band) -> Self {
        Self {
            from_us: band.from_us,
            to_us: band.to_us,
        }
    }
}

/// How long the answers of a range of hours took, at the middle and at the tail.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Latency {
    /// How many answers the figures count: the questions of the hours of the range that keep
    /// their bands of time.
    pub answers: u64,
    /// How many questions the range holds, as `GET /api/stats/hourly` sums them. More than
    /// `answers` where an hour keeps no bands: an hour that an older build counted, before the
    /// bands, and that no new row has reached; an hour of 2^31 questions or more; an hour with a
    /// negative time, which only a damaged file holds; and an hour whose bands in the file do not
    /// read, or do not sum to its questions. Such an hour can come after `since` too.
    pub queries: u64,
    /// The start of the oldest hour of the range that keeps bands, in milliseconds since the Unix
    /// epoch. Absent where no hour of the range keeps them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>, example = 1789134000000_i64)]
    pub since: Option<UnixMillis>,
    /// Whether an hour of the range is still being counted, as `counting` of
    /// `GET /api/stats/hourly`: the hour of the clock, the open hour of the query log, or the hour
    /// after it. Its figures come from what the log counted so far, which a read sees within a
    /// second of a question.
    pub counting: bool,
    /// Always `false`: each hour of the range answers every question that the log counted. A
    /// client of an earlier build read `true` as figures that held only what was folded.
    pub behind: bool,
    /// The band of time that holds the median: at least half of the answers took less than its
    /// `to_us`, and fewer than half took less than its `from_us`. Absent where `answers` is 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50: Option<LatencyBand>,
    /// The band that holds the 95th percentile, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95: Option<LatencyBand>,
    /// The band that holds the 99th percentile, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p99: Option<LatencyBand>,
}

impl From<query_log::Latency> for Latency {
    fn from(read: query_log::Latency) -> Self {
        Self {
            answers: read.answers,
            queries: read.queries,
            since: read.since.map(UnixMillis::new),
            counting: read.counting,
            behind: read.behind,
            p50: read.p50.map(LatencyBand::from),
            p95: read.p95.map(LatencyBand::from),
            p99: read.p99.map(LatencyBand::from),
        }
    }
}

/// How long the answers of a range of hours took: the 50th, 95th and 99th percentiles.
///
/// Each figure is the band of time that holds it. Each hour keeps how many of its answers took
/// each band of time, in 42 bands: under 0.1 ms, eight bands a decade up to 10 s, and 10 s or
/// more. The bands of the hours add up, so the exact percentile of the same answers is inside the
/// band of the answer. Two edges next to each other differ by at most 34 %. The exact percentiles
/// of each hour stay in `GET /api/stats/hourly`.
///
/// Any range of hours, with no bound: the answer has one size. Hours that an older build counted
/// keep no bands, and are left out: `answers` against `queries` says so, and `since` names the
/// oldest hour that keeps them. The hour that holds now is counted as on `GET /api/stats/hourly`.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/stats/latency",
    tag = "statistics",
    params(LatencyOf),
    responses(
        (status = 200, body = Latency, description = "The band of each percentile, and the answers that they count", example = json!({"answers": 51234, "queries": 51300, "since": 1789134000000_i64, "counting": true, "behind": false, "p50": {"from_us": 0, "to_us": 100}, "p95": {"from_us": 31600, "to_us": 42200}, "p99": {"from_us": 10000000}})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still starting (`query-log-starting`), or a redaction runs (`still-clearing`, with `Retry-After: 1`). A redaction waits for each read that holds a page, so a stalled client can make it last up to its 30 seconds"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The disk of the query log has no room for this read (`no-room`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second, or no room in the catalog of the month files for a refresh (`busy`), with `Retry-After: 1`. Or too many failed attempts with this credential: a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn latency(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    asked: Result<axum::extract::Query<LatencyOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Queries),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // A query that does not read is a problem document, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request("from and to come once each, and are whole numbers")
            .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };

    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_AGGREGATE),
    };
    let read = tokio::task::spawn_blocking(move || flow.latency(from, to)).await;
    match read {
        Ok(Ok(mut body)) => super::log_answers::leased(watch, move || body.next_chunk()),
        Ok(Err(error)) => super::log_answers::stats_error(&error),
        Err(error) => Problem::storage(
            "The bands of time could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The range a stats question asks about, checked.
///
/// The ends come typed. The query log reads plain milliseconds, so they go out as numbers.
fn window(from: Option<UnixMillis>, to: Option<UnixMillis>) -> Result<(i64, i64), Problem> {
    let to = to.map_or_else(|| now_seconds().saturating_mul(1000), UnixMillis::value);
    let from = from.map_or(0, UnixMillis::value);
    if from > to {
        return Err(Problem::bad_request(format!(
            "{from} is after {to}, so that range holds nothing"
        )));
    }
    Ok((from, to))
}

/// The most hours that one answer of `GET /api/stats/hourly` holds: 744, which is 31 days.
///
/// Each hour of the answer carries its counts and its lists, so an answer over every hour that the
/// buckets hold has no bound on its size. The console asks for 24 hours, 7 days or 30 days, 720
/// hours at most, and 744 holds the longest of them with a day to spare. The maintainer chose
/// this on 2026-11-03.
///
/// The bound counts the hours that the answer can hold, and not the time between the ends. Both
/// ends are inside, so a range of exactly 744 hours from the start of an hour holds 745 starts of
/// an hour, which is one too many. Review found it.
pub const MAX_HOURLY_HOURS: i64 = 744;

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The first start of an hour at or after `from`, in milliseconds.
fn first_start(from: i64) -> i64 {
    let hours = from.div_euclid(HOUR_MS) + i64::from(from.rem_euclid(HOUR_MS) != 0);
    hours.saturating_mul(HOUR_MS)
}

/// How many starts of an hour lie in `from..=to`: the buckets that a read of the range can find.
fn hours_in(from: i64, to: i64) -> i64 {
    let first = first_start(from) / HOUR_MS;
    let last = to.div_euclid(HOUR_MS);
    last.saturating_sub(first).saturating_add(1)
}

/// The range of `GET /api/stats/hourly`, checked: [`window`], with `from` at the start of the
/// hour 743 hours before the hour of `to` where it is left out, so the default holds 744 hours,
/// and a range that holds more than [`MAX_HOURLY_HOURS`] refused.
fn hourly_window(from: Option<UnixMillis>, to: Option<UnixMillis>) -> Result<(i64, i64), Problem> {
    let to = to.map_or_else(|| now_seconds().saturating_mul(1000), UnixMillis::value);
    let from = from.map_or_else(
        || {
            to.div_euclid(HOUR_MS)
                .saturating_sub(MAX_HOURLY_HOURS - 1)
                .saturating_mul(HOUR_MS)
        },
        UnixMillis::value,
    );
    let (from, to) = window(Some(UnixMillis::new(from)), Some(UnixMillis::new(to)))?;
    let hours = hours_in(from, to);
    if hours > MAX_HOURLY_HOURS {
        // The first part ends at the start of its last hour. The next part starts at the start of
        // the hour after the hour of that `to`, whether or not that `to` is on the hour.
        let first = first_start(from);
        let part_to = first.saturating_add((MAX_HOURLY_HOURS - 1).saturating_mul(HOUR_MS));
        let next = part_to.saturating_add(HOUR_MS);
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "range-too-long",
            "The range is too long",
            format!(
                "a range of hourly counts holds 744 hours (31 days) at most, and {from} to {to} \
                 holds {hours}. Both ends are inside. Ask for {from} to {part_to} first, and start \
                 the next part at {next}, the start of the hour after the hour of that to"
            ),
        ));
    }
    Ok((from, to))
}

/// The one answer when there is no query log to aggregate.
fn no_stats() -> Problem {
    Problem::unavailable(NOTHING_TO_AGGREGATE)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "stats_tests.rs"]
mod tests;
