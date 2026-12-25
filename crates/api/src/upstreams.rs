//! `GET /api/stats/upstreams`: how each upstream did in the last hour.
//!
//! The handler holds no count. A request travels over a channel to a task in the binary, which
//! reads the counts of the query path and answers on a oneshot, because `api` must not depend on
//! `pipeline`. A pointer that the API held would name counts that nothing writes after a reload.

use crate::guard::Needs;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use serde::Serialize;
use tadoru_core::upstream_report::{AttemptCounts, UpstreamFigures, UpstreamReport, UpstreamState};
use tadoru_core::{Transport, UnixMillis};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::problem::Problem;
use crate::routes::{LatencyBand, QueryStepProtocol};
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The end of the channel the API holds.
///
/// One read at a time. The permit travels inside the request until the read ends, so a handler
/// that gave up at its wait does not free it while the first read still runs.
#[derive(Debug, Clone)]
pub struct UpstreamsControl {
    asks: mpsc::Sender<UpstreamsAsk>,
    reading: Arc<Semaphore>,
    /// How long a handler waits for its answer.
    wait: Duration,
}

impl UpstreamsControl {
    /// The API's end and the task's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<UpstreamsAsk>) {
        // Room for one read, which is all the permit lets in at once.
        let (asks, received) = mpsc::channel(1);
        let control = Self {
            asks,
            reading: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        };
        (control, received)
    }

    /// The same, waiting `wait` for an answer. For the tests of a read that outlasts it.
    #[cfg(test)]
    fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }
}

/// One read, for the task that answers it.
#[derive(Debug)]
pub struct UpstreamsAsk {
    pub reply: oneshot::Sender<UpstreamReport>,
    /// Held until the read ends, and dropped then.
    pub permit: OwnedSemaphorePermit,
}

/// How each upstream did in the last hour.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Upstreams {
    /// The span that the counts are for, in seconds. They are kept in steps of 5 minutes, so they can
    /// reach up to 5 minutes further back. `since` says how far.
    #[schema(example = 3600)]
    pub window_seconds: u64,
    /// One row for each upstream of each route, in the order of the settings. Empty where nothing
    /// forwards.
    pub upstreams: Vec<UpstreamRow>,
    /// Every server that the walk from the root asked, together. Absent where the server does not
    /// recurse.
    ///
    /// One attempt is one exchange with one server, also where it takes more than one query. Where a
    /// server changes the case of the name and no other server of its zone gives an answer, it is
    /// asked again over TCP, and that is one more attempt. Where it is the only server to ask, the TCP
    /// query is part of the same attempt.
    ///
    /// A network error after the question left counts as failed, and one before it does not count. A
    /// wait that the deadline of a question cut short does not count. In a race, an attempt that ended
    /// counts by how it ended. One that was sent, and that the server stopped while it waited, counts
    /// as dropped.
    ///
    /// The questions for the list of the root servers do not count, so where no root server answers,
    /// `asked` can stay at 0 while clients get SERVFAIL. The walks of stub zones do not count, but the
    /// lookup of the address of a stub server on the walk from the root does. The probes of the server
    /// and their lookups of an address do not count. The DS and DNSKEY lookups that a probe needs, and
    /// that the cache does not hold, can count in `walk` or in the row of a forwarder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub walk: Option<Attempts>,
}

/// One upstream of one route.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UpstreamRow {
    /// The route of the upstream: `ordinary`, or the suffix of a `[[forward]]`.
    ///
    /// `upstream` and `protocol` are labels of the metrics. `route` is a label of
    /// `dns_upstream_rests_total` and `dns_upstream_suspects_total` alone. `dns_upstream_chosen_total`
    /// and `dns_upstream_duration_seconds` have no `route`, so they add up an upstream that is in two
    /// routes.
    #[schema(example = "ordinary")]
    pub route: String,
    /// The address and port of the upstream, such as `192.0.2.1:53` or `[2001:db8::1]:853`, or its
    /// name and port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5
    /// proxy reaches by its name.
    #[schema(example = "192.0.2.1:853")]
    pub upstream: String,
    /// How the server asks it.
    pub protocol: QueryStepProtocol,
    /// Whether the server asks it in its turn.
    pub state: UpstreamUse,
    #[serde(flatten)]
    pub attempts: Attempts,
}

/// Whether the server asks an upstream in its turn: `in-use` for one that takes its turn,
/// `suspect` for one that was silent several times in a row, and `resting` for one that the server
/// asks after the others. The probes of a resting upstream are not counted, so `failed` can stay
/// at 0 while it is down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamUse {
    InUse,
    Suspect,
    Resting,
}

/// How the attempts of the last hour ended, and how long the usable replies took.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Attempts {
    /// The start of what the counts cover, in milliseconds since the Unix epoch. It is less than
    /// an hour ago after a start of the server, because a start empties the counts. A reload keeps the
    /// counts of an upstream that stays in its route with nothing about it changed. A new address,
    /// protocol, server name, path or proxy starts its counts again.
    #[schema(value_type = i64, example = 1789134000000_i64)]
    pub since: UnixMillis,
    /// The attempts that count: the sum of `answered`, `failed` and `dropped`. A probe of the server
    /// does not count, and an attempt that ends because this machine has no socket or no room left
    /// does not count. An attempt with a known result counts, also where a bound on the queries stops
    /// the retry after it.
    pub asked: u64,
    /// The attempts with a usable reply. The percentiles count these alone.
    pub answered: u64,
    /// The attempts with no usable reply: a timeout, a failure code, a reply that the rules refuse,
    /// such as a referral, a broken connection or certificate, or a route that the transport does
    /// not take.
    pub failed: u64,
    /// The attempts that the server dropped because another upstream answered first. Where this is
    /// high, the percentiles look better than the upstream is.
    pub dropped: u64,
    /// The band of time that holds the median of the usable replies. Absent where `answered` is 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50: Option<LatencyBand>,
    /// The band that holds the 95th percentile, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95: Option<LatencyBand>,
}

impl From<UpstreamReport> for Upstreams {
    fn from(report: UpstreamReport) -> Self {
        Self {
            window_seconds: report.window.as_secs(),
            upstreams: report
                .upstreams
                .into_iter()
                .map(UpstreamRow::from)
                .collect(),
            walk: report.walk.as_ref().map(Attempts::from),
        }
    }
}

impl From<UpstreamFigures> for UpstreamRow {
    fn from(figures: UpstreamFigures) -> Self {
        Self {
            attempts: Attempts::from(&figures.counts),
            route: figures.route,
            upstream: figures.upstream,
            protocol: match figures.protocol {
                Transport::Udp => QueryStepProtocol::Udp,
                Transport::Tcp => QueryStepProtocol::Tcp,
                Transport::Tls => QueryStepProtocol::Tls,
                Transport::Https => QueryStepProtocol::Https,
                Transport::Quic => QueryStepProtocol::Quic,
                Transport::Http3 => QueryStepProtocol::H3,
            },
            state: match figures.state {
                UpstreamState::InUse => UpstreamUse::InUse,
                UpstreamState::Suspect => UpstreamUse::Suspect,
                UpstreamState::Resting => UpstreamUse::Resting,
            },
        }
    }
}

impl From<&AttemptCounts> for Attempts {
    fn from(counts: &AttemptCounts) -> Self {
        Self {
            since: counts.since,
            asked: counts.asked(),
            answered: counts.answered,
            failed: counts.failed,
            dropped: counts.dropped,
            p50: counts.times.percentile(50).map(LatencyBand::from),
            p95: counts.times.percentile(95).map(LatencyBand::from),
        }
    }
}

/// How each upstream did in the last hour: the attempts, the failures, and how long it took.
///
/// Each percentile is the band of time that holds it, in the bands of `GET /api/stats/latency`.
/// The counts are in memory, so the route answers with the query log off, and a start of the
/// server empties them. With few answers the percentiles jump, and `answered` says how few.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/stats/upstreams",
    tag = "statistics",
    responses(
        (status = 200, body = Upstreams, description = "The upstreams in the order of the settings, and the walk from the root", example = json!({"window_seconds": 3600, "upstreams": [{"route": "ordinary", "upstream": "192.0.2.1:853", "protocol": "tls", "state": "in-use", "since": 1789134000000_i64, "asked": 812, "answered": 805, "failed": 7, "dropped": 0, "p50": {"from_us": 13300, "to_us": 17800}, "p95": {"from_us": 42200, "to_us": 56200}}], "walk": {"since": 1789134000000_i64, "asked": 0, "answered": 0, "failed": 0, "dropped": 0}})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another read of the upstreams is running (`busy`). The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers this route, or the read outlasted the wait"),
    ),
)]
pub(crate) async fn upstreams(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Queries),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let Some(control) = state.upstreams.clone() else {
        return nobody_answers().into_response();
    };
    let Ok(permit) = Arc::clone(&control.reading).try_acquire_owned() else {
        return busy();
    };
    let (reply, answer) = oneshot::channel();
    let read = tokio::time::timeout(control.wait, async {
        control
            .asks
            .send(UpstreamsAsk { reply, permit })
            .await
            .ok()?;
        answer.await.ok()
    })
    .await;
    match read {
        Ok(Some(report)) => Json(Upstreams::from(report)).into_response(),
        Ok(None) => nobody_answers().into_response(),
        Err(_) => too_slow().into_response(),
    }
}

fn nobody_answers() -> Problem {
    Problem::unavailable("nothing answers for the upstreams, so there is nothing to read")
}

fn too_slow() -> Problem {
    Problem::unavailable("the read of the upstreams did not end in time. Try again")
}

/// A refusal because another read is running.
fn busy() -> Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        "another read of the upstreams is running. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

#[cfg(test)]
#[path = "upstreams/tests.rs"]
mod tests;
