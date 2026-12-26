//! The cache routes: a browse of what the cache holds at a name, a search over every cached name,
//! and a flush.
//!
//! The handlers write nothing and hold no store. A request travels over a channel to a task in the
//! binary, which runs it against the query path and answers on a oneshot. `api` must not depend on
//! `pipeline`, and the delegation store in force is one only the policy knows, so a pointer the API
//! held would name a store nothing reads after a reload.

use crate::acts::{self, Ended, Reach, What};
use crate::guard::Needs;
use std::sync::Arc;
use std::time::Duration;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use dns_proto::Name;
use serde::Serialize;
use tadoru_core::cached::{Flush, Flushed, Label, Order, Page, Survey};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

pub mod names;

use crate::problem::Problem;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The end of the channel the API holds.
///
/// One browse or search at a time and one flush at a time, each with its own permit, so a viewer
/// who browses in a loop cannot hold off an operator's flush. The permit travels inside the request until the
/// work ends. A handler that gave up at its wait otherwise frees it while the first flush still
/// runs, and a retry then runs beside it.
#[derive(Debug, Clone)]
pub struct CacheControl {
    asks: mpsc::Sender<CacheAsk>,
    browsing: Arc<Semaphore>,
    flushing: Arc<Semaphore>,
    /// How long a handler waits for its answer.
    wait: Duration,
}

impl CacheControl {
    /// The API's end and the task's end of a new channel.
    pub fn channel() -> (Self, mpsc::Receiver<CacheAsk>) {
        // Room for one browse and one flush, which is all the permits let in at once.
        let (asks, received) = mpsc::channel(2);
        let control = Self {
            asks,
            browsing: Arc::new(Semaphore::new(1)),
            flushing: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        };
        (control, received)
    }

    /// The same, waiting `wait` for an answer. For the tests of a flush that outlasts it.
    #[cfg(test)]
    pub(crate) fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }
}

/// One request for the task that answers the cache routes.
#[derive(Debug)]
pub enum CacheAsk {
    Survey(SurveyAsk),
    Search(names::SearchAsk),
    Flush(FlushAsk),
}

/// A browse of one name.
#[derive(Debug)]
pub struct SurveyAsk {
    pub name: Name<'static>,
    pub page: Page,
    pub reply: oneshot::Sender<Survey>,
    /// Held until the browse ends, and dropped then.
    pub permit: OwnedSemaphorePermit,
}

/// A flush, and the confirmation that the snapshot on disk no longer holds what it removed.
#[derive(Debug)]
pub struct FlushAsk {
    pub flush: Flush,
    pub reply: oneshot::Sender<FlushOutcome>,
    /// Held until the flush and the deletion of the snapshot end, and dropped then.
    pub permit: OwnedSemaphorePermit,
}

/// What a flush did, in memory and on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlushOutcome {
    pub flushed: Flushed,
    pub on_disk: OnDisk,
}

/// Whether the snapshot on disk still holds what the flush removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDisk {
    /// The file is gone, so no later start loads a flushed entry.
    Removed,
    /// Nothing confirmed the file is gone, so the next start can load the removed entries again.
    Unconfirmed,
}

/// What `GET /api/cache` asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct Browse {
    /// The name to look at, in ASCII. An internationalized name is sent as its A-label. The root,
    /// `.`, by default.
    #[param(example = "example.com")]
    pub name: Option<String>,
    /// The most labels `below` lists, from 1 to 1000, and 100 by default.
    #[param(value_type = Option<u32>, example = 100)]
    pub limit: Option<String>,
    /// List the labels after this one, which is the `more` of the page before.
    #[param(example = "www")]
    pub after: Option<String>,
    /// The order of the labels: `name` by default, or `most-names` for the label with the most names
    /// first. The order `most-names` has one page, so it takes no `after`, and `below_total` says
    /// how many labels there are.
    #[param(value_type = Option<LabelOrder>, example = "name")]
    pub order: Option<String>,
}

/// The order in which a browse lists the labels below a name.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum LabelOrder {
    Name,
    MostNames,
}

/// What a value of one type is.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    /// Records, in `records`.
    Records,
    /// The name holds nothing of this type. `soa` says where the time to live came from.
    NoRecords,
    /// Asking did not work, and the failure is held so clients that ask again do not each ask
    /// upstream.
    Failed,
    /// The name does not exist, for a question of this type alone, in the part of the cache that
    /// `stub` names: the part that this type goes to is not the part of the name, as for DS at
    /// the apex of a stub zone. `soa` says where the time to live came from.
    NoName,
}

/// What DNSSEC says of a value. `unchecked` where validation is off, and the four states of RFC
/// 4035 otherwise. `secure`: a chain of signed keys runs to the value. `insecure`: no chain can.
/// `bogus`: a chain has to, and it is broken. `indeterminate`: the server cannot decide now.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationState {
    Unchecked,
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

/// One value the cache holds at the name, for one type.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CacheEntry {
    /// The record type, such as `A` or `TYPE65280`.
    #[serde(rename = "type")]
    pub rtype: String,
    pub kind: EntryKind,
    /// The time to live a client is told now. For a stale value, the time to live a stale answer
    /// goes out with.
    pub ttl: u32,
    /// Past its time to live, and kept to answer while the upstreams do not.
    pub stale: bool,
    pub validation: ValidationState,
    /// The records, one master file line each, with the time to live that is left. Only for
    /// `records`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<String>>,
    /// The SOA the denial came with, as one master file line. Only for `no-records` and `no-name`,
    /// and absent for a denial that came with no SOA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soa: Option<String>,
    /// The apex of the stub zone whose part of the cache holds this value, which a query of this
    /// type reads. At the apex of a stub, a DS value is in the part of the route above it. Absent
    /// for the shared part, and where `store_names` is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stub: Option<String>,
    /// The suffix of the `[[forward]]` whose part of the cache holds this value, at the trust epoch
    /// of the forward. Absent for every other part, and where `store_names` is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
}

/// The denial of the whole name: it does not exist, for any type.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NameDenied {
    pub ttl: u32,
    pub stale: bool,
    pub validation: ValidationState,
    /// The SOA the denial came with, as one master file line. Absent for a denial that came with no
    /// SOA.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub soa: Option<String>,
}

/// One answer stored for one client network.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TailoredEntry {
    #[serde(rename = "type")]
    pub rtype: String,
    /// The network the answer is for. Absent where `store_clients` is off, because it comes from a
    /// client's address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    pub ttl: u32,
    pub records: Vec<String>,
}

/// One server of a zone cut, and the addresses held for it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CutServer {
    pub name: String,
    pub addresses: Vec<String>,
}

/// The servers of the zone cut at the name, as the walk of its route holds them: the walk from the
/// root, or the walk of its stub.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CutEntry {
    /// What is left of the time to live of the servers' names. Zero where it ran out, which the
    /// cut outlives.
    pub ttl: u32,
    /// Whether every server of the zone is failing now.
    pub failing: bool,
    /// The servers. Empty where `store_names` is off, because their names are names the caller
    /// did not send.
    pub servers: Vec<CutServer>,
}

/// One label below the name, and how many names at or below it hold something.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BelowEntry {
    pub label: String,
    pub names: usize,
    /// What the answer cache holds at the name of the label itself, one per type. Empty where it
    /// holds nothing there, as where only the names below the label are cached.
    pub types: Vec<names::TypeState>,
    /// The state of the denial of the name of the label, `live` or `stale`, and `null` where the
    /// cache holds none.
    pub does_not_exist: Option<names::NameState>,
}

/// How much the answer cache holds.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AnswerTotals {
    /// Owner names of the configuration running now, in the shared part and in the part of each
    /// stub zone at its trust epoch, each once.
    pub names: usize,
    /// Owner names of another part, each once: an older configuration, or an older trust epoch of
    /// a stub zone, which moves where the stub gets a new chain of trust. No query reaches them.
    /// They stay until eviction or their time to live removes them.
    pub older: usize,
    pub bytes: usize,
    /// How many of `names` have a type that failed.
    pub failed: usize,
    /// How many of `names` hold something stale.
    pub stale: usize,
}

/// How much the store of tailored answers holds.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TailoredTotals {
    pub answers: usize,
    /// The records and the names, not the tables that hold them.
    pub bytes: usize,
}

/// How much the stores of zone cuts hold: the store of the walk from the root and that of the walk
/// of each stub zone.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CutTotals {
    /// The names of the cuts, each once, though several stores hold it.
    pub cuts: usize,
    pub bytes: usize,
}

/// How much the store of checked denials holds: the ranges of names that a signed NSEC or NSEC3
/// record proves absent.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SpanTotals {
    /// Zones of the configuration running now that hold ranges. A zone counts once for each route
    /// that proved its ranges: the ordinary upstreams or the walk, and each `[[forward]]` entry.
    /// With `aggressive_nsec` off, a lookup that was in flight at the change can still leave one
    /// zone here. No answer reads it.
    pub zones: usize,
    /// Zones of an older configuration, or of an older trust epoch of a stub zone, which no lookup
    /// reaches. They stay until the bound of the store removes them.
    pub older: usize,
    pub bytes: usize,
}

/// How much each store holds, whole.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CacheTotals {
    pub answers: AnswerTotals,
    pub tailored: TailoredTotals,
    pub delegations: CutTotals,
    pub spans: SpanTotals,
}

/// What the cache holds at one name, and which labels below it hold something.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CacheView {
    pub name: String,
    /// The apex of the stub zone whose part of the cache holds the name, where a stub routes it.
    /// The entries, the denial above and the cut are then those that the walk of the stub stored,
    /// which a query of the name reads. Absent for the shared part, and where `store_names` is off,
    /// because it is a name the caller did not send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stub: Option<String>,
    /// The suffix of the `[[forward]]` whose part of the cache holds the name, where one routes it,
    /// at the trust epoch of the forward. Absent for every other part, and where `store_names` is
    /// off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward: Option<String>,
    /// One per type.
    pub entries: Vec<CacheEntry>,
    pub does_not_exist: Option<NameDenied>,
    /// The closest name above that holds a denial of the whole name, which answers this name too.
    pub denied_by: Option<String>,
    pub tailored: Vec<TailoredEntry>,
    /// The zone cut at this exact name, from the walk of its route: the walk of its stub zone, or
    /// the walk from the root. Absent where neither holds one, as where the server forwards and no
    /// stub routes the name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<CutEntry>,
    /// The labels directly below the name, in the order that `order` asks for.
    pub below: Vec<BelowEntry>,
    /// How many labels are directly below the name, on this page or not. 0 where `store_names` is
    /// off.
    pub below_total: usize,
    /// The `after` of the next page, or `null` on the last page.
    pub more: Option<String>,
    /// `true` where `store_names` is off. Then `below` lists nothing, so the answer names no name
    /// the caller did not send.
    pub names_hidden: bool,
    pub totals: CacheTotals,
}

/// What `POST /api/cache/flush` asks for: a name, a name and every name below it, or everything.
///
/// Unknown fields are refused, because a misread body here removes more than the caller meant. A
/// body with both `name` and `all`, with neither, or with `all: false` is refused too.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FlushCache {
    /// The name to flush, in ASCII.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// With `name`, flush every name below it as well. `false` by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub below: Option<bool>,
    /// `true` to flush everything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all: Option<bool>,
}

/// How much a flush removed from each store.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct FlushCounts {
    /// Names of the answer cache, of every configuration, and names above that lost a denial.
    pub answers: usize,
    /// Answers stored for one client network.
    pub tailored: usize,
    /// Zone cuts.
    pub delegations: usize,
    /// Links of the chains of trust, which is what the signature check proved about a zone.
    pub links: usize,
    /// Zones that lost the ranges of names that their checked denials prove absent.
    pub spans: usize,
}

/// What a flush removed.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CacheFlushed {
    pub flushed: FlushCounts,
}

/// What the cache holds at one name, and which labels below it hold something.
///
/// A reader's credentials, because the cache holds the same kind of fact as the query log: which
/// names this network asked. A name the cache holds nothing at answers 200 with empty lists.
#[utoipa::path(
    get,
    path = "/api/cache",
    tag = "cache",
    params(Browse),
    responses(
        (status = 200, body = CacheView, description = "What the cache holds at the name"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`name` is not a name, `after` is not a label, or `limit` is outside 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another browse is running. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers cache requests, or the browse outlasted the wait"),
    ),
)]
pub(crate) async fn browse(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    axum::extract::Query(asked): axum::extract::Query<Browse>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::Cache),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let Some(control) = state.cache.clone() else {
        return nobody_answers().into_response();
    };
    let text = asked.name.as_deref().unwrap_or(".");
    let Some(name) = name_of(text) else {
        return Problem::bad_request(format!("name: {text:?} is not a name")).into_response();
    };
    let page = match page_of(&asked) {
        Ok(page) => page,
        Err(detail) => return Problem::bad_request(detail).into_response(),
    };
    let Ok(permit) = Arc::clone(&control.browsing).try_acquire_owned() else {
        return busy("another browse is running");
    };
    let (reply, answer) = oneshot::channel();
    let asked = CacheAsk::Survey(SurveyAsk {
        name,
        page,
        reply,
        permit,
    });
    let survey = match ask(&control, asked, answer).await {
        Ok(survey) => survey,
        Err(_) => {
            return Problem::unavailable("the browse outlasted the wait, and nothing answered")
                .into_response();
        }
    };
    // Both switches read again from what is running, and the stricter reading wins. A switch
    // turned off while a slow browse ran then still hides what it covers.
    let snapshot = state.live.snapshot();
    let names = snapshot.server.store_names() && !survey.names_hidden;
    let clients = snapshot.server.store_clients();
    drop(snapshot);
    Json(view_of(survey, names, clients)).into_response()
}

/// The page that a browse asks for, or why it asks for none.
fn page_of(asked: &Browse) -> Result<Page, String> {
    let limit = limit_of(asked.limit.as_deref())?;
    let after = match asked.after.as_deref() {
        None => None,
        Some(text) => {
            Some(label_of(text).ok_or_else(|| format!("after: {text:?} is not one label"))?)
        }
    };
    let order = match (asked.order.as_deref(), &after) {
        (None | Some("name"), _) => Order::Name,
        (Some("most-names"), None) => Order::MostNames,
        (Some("most-names"), Some(_)) => {
            return Err(String::from(
                "order: `most-names` has one page, so it takes no `after`",
            ));
        }
        (Some(other), _) => {
            return Err(format!("order: {other:?} is not `name` or `most-names`"));
        }
    };
    Page::new(limit, after)
        .map(|page| page.ordered(order))
        .ok_or_else(|| format!("limit: {limit} is outside 1 to {}", Page::MOST))
}

/// The number of a `limit`, whose range the page checks.
fn limit_of(limit: Option<&str>) -> Result<usize, String> {
    match limit {
        None => Ok(Page::DEFAULT),
        Some(text) => text
            .parse()
            .map_err(|_| format!("limit: {text:?} is not a number")),
    }
}

/// Remove entries from the cache: at one name, at a name and every name below it, or everything.
///
/// Runtime state rather than configuration: nothing replays it and nothing replicates it, and a
/// second flush of one name leaves what the first left. So it takes no `If-Match` and no
/// `Idempotency-Key`. Each name above the one flushed also loses what answers it from above: a
/// denial of a whole name, a DNAME, and the closest zone cut unless that is the root's. The answer
/// counts what went. The audit has a row for each flush, which never holds the
/// name, and the log has a line with the counts.
#[utoipa::path(
    post,
    path = "/api/cache/flush",
    tag = "cache",
    request_body(content = FlushCache, description = "What to flush", example = json!({"name": "example.com", "below": true})),
    responses(
        (status = 200, body = CacheFlushed, description = "The flush ran, and the answer counts what it removed", example = json!({"flushed": {"answers": 3, "tailored": 1, "delegations": 1, "links": 2, "spans": 1}})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No body, or a body that is not JSON"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to do this"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "An unknown field, `name` and `all` together, neither, `all: false`, `below` with `all`, or a bad `name`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another flush is running. The answer carries `Retry-After: 1`"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The memory is flushed, and the snapshot on disk can still hold what went, so the next start can load it again"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers cache requests, or the flush outlasted the wait and its outcome is unknown"),
    ),
)]
pub(crate) async fn flush(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    // Read after the credential is checked, so a stranger learns about their rights rather than
    // about their JSON.
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Cache),
        crate::routes::now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if body.is_empty() {
        return Problem::bad_request("the body is empty. Send a `name`, or `all: true`")
            .into_response();
    }
    let asked: FlushCache = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let flush = match flush_of(asked) {
        Ok(flush) => flush,
        Err(detail) => return unusable_flush(detail).into_response(),
    };
    let Some(control) = state.cache.clone() else {
        return nobody_answers().into_response();
    };
    let Ok(permit) = Arc::clone(&control.flushing).try_acquire_owned() else {
        return busy("another flush is running");
    };
    let reach = match &flush {
        Flush::Name(_) => Reach::Name,
        Flush::Below(_) => Reach::Below,
        Flush::All => Reach::All,
    };
    let begun = match acts::begin(&state, &caller.acting, What::Flush(reach)).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    let (reply, answer, untaken) = begun.relay(|outcome: &FlushOutcome| match outcome.on_disk {
        OnDisk::Removed => Ended::Done,
        // The memory is flushed, and the next start can load the entries again.
        OnDisk::Unconfirmed => Ended::Unknown,
    });
    let asked = CacheAsk::Flush(FlushAsk {
        flush: flush.clone(),
        reply,
        permit,
    });
    let outcome = match ask(&control, asked, answer).await {
        Ok(outcome) => Some(outcome),
        Err(Lost::Unsent) => {
            untaken.because("not-taken");
            None
        }
        Err(Lost::Unanswered) => None,
    };
    let Some(outcome) = outcome else {
        tracing::warn!(caller = %caller.id, "a cache flush outlasted the wait");
        return Problem::unavailable(
            "the flush outlasted the wait, so whether it ran is unknown. A second flush is safe",
        )
        .into_response();
    };

    // The name only where `store_names` is on, because a name in a log line is a record of what
    // the house asked, which that switch withholds.
    let named = state.live.snapshot().server.store_names();
    let (reach, name) = match &flush {
        Flush::Name(name) => ("name", Some(name)),
        Flush::Below(name) => ("below", Some(name)),
        Flush::All => ("all", None),
    };
    let Flushed {
        answers,
        tailored,
        delegations,
        links,
        spans,
    } = outcome.flushed;
    match name.filter(|_| named) {
        Some(name) => tracing::warn!(
            caller = %caller.id, reach, %name, answers, tailored, delegations, links, spans,
            "the cache was flushed"
        ),
        None => tracing::warn!(
            caller = %caller.id, reach, answers, tailored, delegations, links, spans,
            "the cache was flushed"
        ),
    }
    match outcome.on_disk {
        OnDisk::Removed => Json(CacheFlushed {
            flushed: FlushCounts {
                answers,
                tailored,
                delegations,
                links,
                spans,
            },
        })
        .into_response(),
        OnDisk::Unconfirmed => {
            tracing::warn!(caller = %caller.id, "the cache snapshot on disk could still hold what a flush removed");
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "snapshot-not-removed",
                "The memory is flushed, and the snapshot on disk is not",
                "the next start can load the removed entries again. Flush again, or delete \
                 cache/snapshot.bin under the state root while the server is stopped",
            )
            .into_response()
        }
    }
}

/// The flush a body asks for, or why it asks for none or for two things.
fn flush_of(asked: FlushCache) -> Result<Flush, String> {
    match (asked.name, asked.below, asked.all) {
        (Some(text), below, None) => {
            let name = name_of(&text).ok_or_else(|| format!("name: {text:?} is not a name"))?;
            Ok(match below {
                Some(true) => Flush::Below(name),
                _ => Flush::Name(name),
            })
        }
        (None, None, Some(true)) => Ok(Flush::All),
        (Some(_), _, Some(_)) => Err(String::from(
            "name and all together ask for two things. Send one of them",
        )),
        (None, Some(_), Some(true)) => Err(String::from(
            "below goes with a name. `all` flushes everything already",
        )),
        (None, _, Some(false)) => Err(String::from(
            "all: false asks for nothing. Send `all: true`, or a `name`",
        )),
        (None, _, None) => Err(String::from(
            "the body names nothing to flush. Send a `name`, or `all: true`",
        )),
    }
}

/// A name in ASCII text, or `None`. An internationalized name comes as its A-label, so text that is
/// not ASCII is refused rather than guessed at.
pub(crate) fn name_of(text: &str) -> Option<Name<'static>> {
    if !text.is_ascii() || text.is_empty() {
        return None;
    }
    Name::from_text(text)
}

/// One label in ASCII text, or `None`.
fn label_of(text: &str) -> Option<Label> {
    let name = name_of(text)?;
    let mut labels = name.labels();
    let label = labels.next()?;
    match labels.next() {
        Some(_) => None,
        None => Label::new(label),
    }
}

/// Why a request has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lost {
    /// It never got into the queue, so nothing ran.
    Unsent,
    /// It was sent, and no answer came in time.
    Unanswered,
}

/// Send one request and wait for its answer, at most the control's wait.
async fn ask<T>(
    control: &CacheControl,
    asked: CacheAsk,
    answer: oneshot::Receiver<T>,
) -> Result<T, Lost> {
    let until = tokio::time::Instant::now() + control.wait;
    match tokio::time::timeout_at(until, control.asks.send(asked)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => return Err(Lost::Unsent),
    }
    match tokio::time::timeout_at(until, answer).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(_)) | Err(_) => Err(Lost::Unanswered),
    }
}

fn nobody_answers() -> Problem {
    Problem::unavailable("nothing answers cache requests, so there is nothing to read or flush")
}

/// A refusal because another request of the kind is running.
fn busy(detail: &str) -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        format!("{detail}. Try again in a second"),
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// A body this route read but cannot use.
fn unusable_flush(detail: String) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "unusable-flush",
        "That is not a flush this server can run",
        detail,
    )
}

/// The answer of a browse, with what each switch withholds left out.
fn view_of(survey: Survey, names: bool, clients: bool) -> CacheView {
    let validation = |validation: tadoru_core::Validation| match validation {
        tadoru_core::Validation::Unchecked => ValidationState::Unchecked,
        tadoru_core::Validation::Secure => ValidationState::Secure,
        tadoru_core::Validation::Insecure(_) => ValidationState::Insecure,
        tadoru_core::Validation::Bogus(_) => ValidationState::Bogus,
        tadoru_core::Validation::Indeterminate(_) => ValidationState::Indeterminate,
    };
    let entries = survey
        .entries
        .into_iter()
        .map(|entry| {
            let (kind, records, soa) = match entry.kind {
                tadoru_core::cached::Kind::Records(records) => (
                    EntryKind::Records,
                    Some(records.iter().map(ToString::to_string).collect()),
                    None,
                ),
                tadoru_core::cached::Kind::NoRecords { soa } => (
                    EntryKind::NoRecords,
                    None,
                    soa.as_ref().map(ToString::to_string),
                ),
                tadoru_core::cached::Kind::Failed => (EntryKind::Failed, None, None),
                tadoru_core::cached::Kind::NoName { soa } => (
                    EntryKind::NoName,
                    None,
                    soa.as_ref().map(ToString::to_string),
                ),
            };
            CacheEntry {
                stub: entry.stub.filter(|_| names).map(|apex| apex.to_string()),
                forward: entry
                    .forward
                    .filter(|_| names)
                    .map(|suffix| suffix.to_string()),
                rtype: entry.rtype.to_string(),
                kind,
                ttl: entry.ttl.seconds(),
                stale: entry.stale,
                validation: validation(entry.validation),
                records,
                soa,
            }
        })
        .collect();
    let does_not_exist = survey.does_not_exist.map(|denied| NameDenied {
        ttl: denied.ttl.seconds(),
        stale: denied.stale,
        validation: validation(denied.validation),
        soa: denied.soa.as_ref().map(ToString::to_string),
    });
    let tailored = survey
        .tailored
        .into_iter()
        .map(|answer| TailoredEntry {
            rtype: answer.rtype.to_string(),
            network: answer
                .network
                .filter(|_| clients)
                .map(|network| network.to_string()),
            ttl: answer.ttl.seconds(),
            records: answer.records.iter().map(ToString::to_string).collect(),
        })
        .collect();
    let delegation = survey.delegation.map(|cut| CutEntry {
        ttl: cut.ttl.seconds(),
        failing: cut.failing,
        servers: cut
            .servers
            .into_iter()
            .filter(|_| names)
            .map(|server| CutServer {
                name: server.name.to_string(),
                addresses: server.addresses.iter().map(ToString::to_string).collect(),
            })
            .collect(),
    });
    let below_total = if names { survey.labels } else { 0 };
    let (below, more) = match names {
        true => (
            survey
                .below
                .into_iter()
                .map(|below| {
                    let (types, does_not_exist) = names::states_of(below.held);
                    BelowEntry {
                        label: below.label.to_string(),
                        names: below.names,
                        types,
                        does_not_exist,
                    }
                })
                .collect(),
            survey.more.map(|more| more.to_string()),
        ),
        false => (Vec::new(), None),
    };
    let totals = survey.totals;
    CacheView {
        name: survey.name.to_string(),
        stub: survey.stub.filter(|_| names).map(|apex| apex.to_string()),
        forward: survey
            .forward
            .filter(|_| names)
            .map(|suffix| suffix.to_string()),
        entries,
        does_not_exist,
        denied_by: survey
            .denied_by
            .filter(|_| names)
            .map(|name| name.to_string()),
        tailored,
        delegation,
        below,
        below_total,
        more,
        names_hidden: !names,
        totals: CacheTotals {
            answers: AnswerTotals {
                names: totals.answers.names,
                older: totals.answers.older,
                bytes: totals.answers.bytes,
                failed: totals.states.failed,
                stale: totals.states.stale,
            },
            tailored: TailoredTotals {
                answers: totals.tailored.answers,
                bytes: totals.tailored.bytes,
            },
            delegations: CutTotals {
                cuts: totals.delegations.cuts,
                bytes: totals.delegations.bytes,
            },
            spans: SpanTotals {
                zones: totals.spans.zones,
                older: totals.spans.older,
                bytes: totals.spans.bytes,
            },
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::Request;
    use dns_proto::{Class, RData, Record, RecordType, Ttl};
    use tadoru_core::Role;
    use tadoru_core::cached::{
        Below, Found, Held, HeldCounts, HeldName, HeldState, HeldType, Kind, TailoredAnswer, Totals,
    };
    use tower::ServiceExt as _;

    /// What the fake task answers a browse with: a record at the name, a tailored answer with its
    /// network, and one label below, `hiddenlabel`, which a browse with `store_names` off must not
    /// carry.
    fn canned(name: &Name<'static>) -> Survey {
        let record = Record::new(
            name.clone(),
            Class::IN,
            Ttl::new(200).unwrap(),
            RData::A([192, 0, 2, 1].into()),
        );
        Survey {
            stub: Some(Name::from_text("hiddenstub.example").unwrap()),
            forward: Some(Name::from_text("hiddenforward.example").unwrap()),
            name: name.clone(),
            entries: vec![tadoru_core::cached::Entry {
                rtype: RecordType::A,
                kind: Kind::Records(vec![record.clone()]),
                ttl: Ttl::new(200).unwrap(),
                stale: false,
                validation: tadoru_core::Validation::Unchecked,
                stub: Some(Name::from_text("hiddenstub.example").unwrap()),
                forward: Some(Name::from_text("hiddenforward.example").unwrap()),
            }],
            does_not_exist: None,
            denied_by: Some(Name::from_text("hiddendenier.example").unwrap()),
            tailored: vec![TailoredAnswer {
                rtype: RecordType::A,
                network: Some(dns_proto::IpNet::parse("198.51.100.0/24").unwrap()),
                ttl: Ttl::new(20).unwrap(),
                records: vec![record],
            }],
            delegation: Some(tadoru_core::cached::Cut {
                ttl: Ttl::new(60).unwrap(),
                failing: false,
                servers: vec![tadoru_core::cached::CutServer {
                    name: Name::from_text("hiddenserver.example").unwrap(),
                    addresses: vec!["192.0.2.53".parse().unwrap()],
                }],
            }),
            below: vec![Below {
                label: Label::new(b"hiddenlabel").unwrap(),
                names: 2,
                held: mixed(),
            }],
            labels: 41,
            more: Some(Label::new(b"hiddenlabel").unwrap()),
            names_hidden: false,
            totals: Totals {
                states: HeldCounts {
                    failed: 24,
                    stale: 39,
                },
                ..Totals::default()
            },
        }
    }

    /// A live type, a failed type, and a stale denial of the whole name.
    fn mixed() -> Held {
        let held = |rtype, state| HeldType { rtype, state };
        Held {
            types: vec![
                held(RecordType::A, HeldState::Live),
                held(RecordType::AAAA, HeldState::Failed),
            ],
            does_not_exist: Some(HeldState::Stale),
        }
    }

    /// What the fake task answers a search with: one name and a next page.
    fn found() -> Found {
        let name = Name::from_text("foundname.example").unwrap();
        Found {
            names: vec![HeldName {
                name: name.clone(),
                held: mixed(),
            }],
            more: Some(name),
            total: 7,
            counts: HeldCounts {
                failed: 3,
                stale: 2,
            },
            names_hidden: false,
        }
    }

    /// How the fake task answers a flush.
    #[derive(Clone, Copy)]
    pub(super) enum Answering {
        /// With counts of one each, and the snapshot on disk as given.
        Promptly(OnDisk),
        /// The same, and never a search, whose request and permit it holds.
        NoSearch(OnDisk),
        /// Never, holding each request and its permit.
        Never,
    }

    /// A router whose cache routes a fake task answers, for a caller of `role`.
    pub(super) fn served(
        role: Role,
        answering: Answering,
        wait: Duration,
    ) -> (tempfile::TempDir, Router, String) {
        let (dir, mut state, _manager, token) = crate::testing::served_as(role);
        let (control, mut asks) = CacheControl::channel();
        state.cache = Some(control.with_wait(wait));
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(asked) = asks.recv().await {
                match (asked, answering) {
                    (CacheAsk::Survey(survey), _) => {
                        let _ = survey.reply.send(canned(&survey.name));
                    }
                    (CacheAsk::Search(search), Answering::Promptly(_)) => {
                        let _ = search.reply.send(found());
                    }
                    (
                        CacheAsk::Flush(flush),
                        Answering::Promptly(on_disk) | Answering::NoSearch(on_disk),
                    ) => {
                        let flushed = Flushed {
                            answers: 1,
                            tailored: 1,
                            delegations: 1,
                            links: 1,
                            spans: 1,
                        };
                        let _ = flush.reply.send(FlushOutcome { flushed, on_disk });
                    }
                    (asked, _) => held.push(asked),
                }
            }
        });
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            token,
        )
    }

    pub(super) fn prompt(role: Role) -> (tempfile::TempDir, Router, String) {
        served(role, Answering::Promptly(OnDisk::Removed), WRITE_TIMEOUT)
    }

    pub(super) async fn call(
        router: &Router,
        request: Request<Body>,
    ) -> (StatusCode, HeaderMap, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn browse_as(token: &str, query: &str) -> Request<Body> {
        Request::builder()
            .uri(format!("/api/cache{query}"))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap()
    }

    fn flush_as(token: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/cache/flush")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// A browse answers what the task found, a record as its master file line.
    #[tokio::test]
    async fn a_browse_answers_what_the_cache_holds() {
        let (_dir, router, token) = prompt(Role::Viewer);
        let (status, _, body) = call(&router, browse_as(&token, "?name=example.com")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["name"], "example.com.");
        assert_eq!(answered["entries"][0]["kind"], "records");
        assert_eq!(answered["entries"][0]["validation"], "unchecked");
        assert_eq!(
            answered["entries"][0]["records"][0],
            "example.com. 200 IN A 192.0.2.1"
        );
        assert_eq!(answered["tailored"][0]["network"], "198.51.100.0/24");
        assert_eq!(
            answered["below"][0],
            serde_json::json!({
                "label": "hiddenlabel",
                "names": 2,
                "types": [
                    {"type": "A", "state": "live"},
                    {"type": "AAAA", "state": "failed"},
                ],
                "does_not_exist": "stale",
            })
        );
        assert_eq!(answered["below_total"], 41);
        assert_eq!(answered["totals"]["answers"]["failed"], 24);
        assert_eq!(answered["totals"]["answers"]["stale"], 39);
        assert_eq!(answered["stub"], "hiddenstub.example.");
        assert_eq!(answered["denied_by"], "hiddendenier.example.");
        assert_eq!(answered["entries"][0]["stub"], "hiddenstub.example.");
        assert_eq!(
            answered["delegation"]["servers"][0]["name"],
            "hiddenserver.example."
        );
        assert_eq!(answered["names_hidden"], false);
    }

    /// With `store_names` off in what is running, no label below leaves, and with `store_clients`
    /// off no network does, whatever the task answered. The whole body is read, because a name
    /// in a field nobody thought of is still a name.
    #[tokio::test]
    async fn the_switches_that_are_running_hide_what_they_cover() {
        let (_dir, router, token) = prompt(Role::Admin);
        let patch = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"store_names": false, "store_clients": false}"#,
            ))
            .unwrap();
        let (status, _, body) = call(&router, patch).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(&router, browse_as(&token, "?name=example.com")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("hiddenlabel"), "{body}");
        assert!(!body.contains("198.51.100"), "{body}");
        assert!(!body.contains("hiddenstub"), "{body}");
        assert!(!body.contains("hiddenserver"), "{body}");
        assert!(!body.contains("hiddendenier"), "{body}");
        assert!(!body.contains("192.0.2.53"), "{body}");
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["names_hidden"], true);
        assert_eq!(answered["more"], serde_json::Value::Null);
        assert_eq!(answered["below_total"], 0);
        assert_eq!(
            answered["entries"][0]["kind"], "records",
            "the name sent still answers"
        );
    }

    /// Each parameter a browse cannot use is a 400 that names it.
    #[tokio::test]
    async fn a_browse_this_route_cannot_read_is_refused() {
        let (_dir, router, token) = prompt(Role::Viewer);
        for query in [
            "?limit=0",
            "?limit=1001",
            "?limit=many",
            "?after=a.b",
            "?order=size",
            "?order=most-names&after=www",
            "?name=b%C3%BCcher.example",
            "?name=a..b",
        ] {
            let (status, _, body) = call(&router, browse_as(&token, query)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        }
    }

    /// The order reaches the page that the task gets, and the order of the names is the default.
    #[test]
    fn a_browse_reads_its_order() {
        let ordered = |order: Option<&str>| {
            page_of(&Browse {
                name: None,
                limit: None,
                after: None,
                order: order.map(String::from),
            })
            .unwrap()
        };
        let page = |order| Page::new(Page::DEFAULT, None).unwrap().ordered(order);
        assert_eq!(ordered(None), page(Order::Name));
        assert_eq!(ordered(Some("name")), page(Order::Name));
        assert_eq!(ordered(Some("most-names")), page(Order::MostNames));
    }

    /// A flush answers the counts, and each body that asks for nothing or two things is a 422.
    #[tokio::test]
    async fn a_flush_answers_its_counts_and_refuses_what_it_cannot_run() {
        let (_dir, router, token) = prompt(Role::Operator);
        for body in [
            r#"{"name": "example.com"}"#,
            r#"{"name": "example.com", "below": true}"#,
            r#"{"all": true}"#,
        ] {
            let (status, _, answered) = call(&router, flush_as(&token, body)).await;
            assert_eq!(status, StatusCode::OK, "{body}: {answered}");
            assert_eq!(
                answered,
                r#"{"flushed":{"answers":1,"tailored":1,"delegations":1,"links":1,"spans":1}}"#
            );
        }
        for body in [
            r#"{"name": "example.com", "all": true}"#,
            r#"{}"#,
            r#"{"all": false}"#,
            r#"{"below": true, "all": true}"#,
            r#"{"nme": "example.com"}"#,
            r#"{"name": "a..b"}"#,
        ] {
            let (status, _, answered) = call(&router, flush_as(&token, body)).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body}: {answered}"
            );
        }
        let (status, _, _) = call(&router, flush_as(&token, "not json")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let empty = Request::builder()
            .method("POST")
            .uri("/api/cache/flush")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = call(&router, empty).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "no body is a 400: {body}");
    }

    /// A viewer browses and cannot flush.
    #[tokio::test]
    async fn a_viewer_cannot_flush() {
        let (_dir, router, token) = prompt(Role::Viewer);
        let (status, _, _) = call(&router, browse_as(&token, "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = call(&router, flush_as(&token, r#"{"all": true}"#)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    /// The socket's uid calls both routes with no token, and the account behind the test token is a
    /// viewer so a pass that needed the token is the wrong pass.
    #[tokio::test]
    async fn the_sockets_uid_calls_both_routes() {
        let (_dir, router, _token) = prompt(Role::Viewer);
        let local = crate::Local {
            uid: 998,
            pid: None,
        };
        let mut browse = Request::builder()
            .uri("/api/cache")
            .body(Body::empty())
            .unwrap();
        browse.extensions_mut().insert(local);
        let (status, _, body) = call(&router, browse).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut flush = Request::builder()
            .method("POST")
            .uri("/api/cache/flush")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"all": true}"#))
            .unwrap();
        flush.extensions_mut().insert(local);
        let (status, _, body) = call(&router, flush).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// With nothing behind the channel, both routes answer 503.
    #[tokio::test]
    async fn no_task_behind_the_api_is_unavailable() {
        let (_dir, state, _manager, token) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, _, _) = call(&router, browse_as(&token, "")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, _, _) = call(&router, flush_as(&token, r#"{"all": true}"#)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A flush that outlasts the wait answers 503, and its permit stays with the work, so a second
    /// flush meanwhile is a 429 with `Retry-After: 1`.
    #[tokio::test]
    async fn a_permit_outlives_a_timeout() {
        let (_dir, router, token) =
            served(Role::Operator, Answering::Never, Duration::from_millis(100));
        let (status, _, body) = call(&router, flush_as(&token, r#"{"all": true}"#)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let (status, headers, body) = call(&router, flush_as(&token, r#"{"all": true}"#)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "1");
        let (status, _, _) = call(&router, browse_as(&token, "")).await;
        assert_eq!(status, StatusCode::OK, "a flush does not hold off a browse");
    }

    /// A flush whose snapshot nothing confirmed gone is a 500 that says so.
    #[tokio::test]
    async fn a_snapshot_left_on_disk_is_a_500() {
        let (_dir, router, token) = served(
            Role::Operator,
            Answering::Promptly(OnDisk::Unconfirmed),
            WRITE_TIMEOUT,
        );
        let (status, _, body) = call(&router, flush_as(&token, r#"{"all": true}"#)).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(body.contains("snapshot-not-removed"), "{body}");
    }

    /// A name that a stub routes names the apex of the stub, and a name of the shared part names
    /// none, so the field is absent.
    #[test]
    fn a_name_of_a_stub_names_its_apex() {
        let at = Name::from_text("www.corp.example").unwrap();
        let mut survey = canned(&at);
        survey.stub = Some(Name::from_text("corp.example").unwrap());
        let view = serde_json::to_value(view_of(survey, true, true)).unwrap();
        assert_eq!(view["stub"], "corp.example.");
        let mut shared = canned(&at);
        shared.stub = None;
        let view = serde_json::to_value(view_of(shared, true, true)).unwrap();
        assert!(view.get("stub").is_none(), "{view}");
    }

    /// A denial with its SOA shows the SOA as one master file line, and a bare denial has no `soa`
    /// key, rather than a null: a NODATA, the denial of a name for one type, and the denial of the
    /// whole name.
    #[test]
    fn a_denial_with_no_soa_has_no_soa_key() {
        let at = Name::from_text("example.com").unwrap();
        let soa = Record::new(
            at.clone(),
            Class::IN,
            Ttl::new(60).unwrap(),
            RData::Soa(dns_proto::Soa {
                mname: Name::from_text("ns1.example.com").unwrap(),
                rname: Name::from_text("hostmaster.example.com").unwrap(),
                serial: dns_proto::Serial::new(1),
                refresh: 7200,
                retry: 3600,
                expire: 604_800,
                minimum: 60,
            }),
        );
        let line = "example.com. 60 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 \
                    604800 60";
        let view = |soa: Option<Record<'static>>| {
            let entry = |rtype, kind| tadoru_core::cached::Entry {
                rtype,
                kind,
                ttl: Ttl::new(60).unwrap(),
                stale: false,
                validation: tadoru_core::Validation::Unchecked,
                stub: None,
                forward: None,
            };
            let mut survey = canned(&at);
            survey.entries = vec![
                entry(RecordType::MX, Kind::NoRecords { soa: soa.clone() }),
                entry(RecordType::DS, Kind::NoName { soa: soa.clone() }),
            ];
            survey.does_not_exist = Some(tadoru_core::cached::NameDenied {
                soa,
                ttl: Ttl::new(60).unwrap(),
                stale: false,
                validation: tadoru_core::Validation::Unchecked,
            });
            serde_json::to_value(view_of(survey, true, true)).unwrap()
        };

        let with_soa = view(Some(soa));
        assert_eq!(with_soa["entries"][0]["kind"], "no-records");
        assert_eq!(with_soa["entries"][0]["soa"], line);
        assert_eq!(with_soa["entries"][1]["kind"], "no-name");
        assert_eq!(with_soa["entries"][1]["soa"], line);
        assert_eq!(with_soa["does_not_exist"]["soa"], line);

        let bare = view(None);
        assert_eq!(bare["entries"][0]["kind"], "no-records");
        assert!(bare["entries"][0].get("soa").is_none(), "{bare}");
        assert_eq!(bare["entries"][1]["kind"], "no-name");
        assert!(bare["entries"][1].get("soa").is_none(), "{bare}");
        let denied = &bare["does_not_exist"];
        assert_eq!(denied["ttl"], 60);
        assert!(denied.get("soa").is_none(), "{bare}");
    }

    /// The schema says that `NameDenied.soa` may be absent, and that the rest of it is not. When
    /// it is there, it is a string and never null, because the field is left out rather than sent
    /// empty. Break: drop the option, and `soa` is required again; drop `nullable = false`, and
    /// the schema takes a null.
    #[test]
    fn the_schema_of_a_denied_name_does_not_require_its_soa() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(crate::routes::ApiDoc::openapi()).unwrap();
        let schema = &document["components"]["schemas"]["NameDenied"];
        assert_eq!(schema["properties"]["soa"]["type"], "string", "{schema}");
        let required: Vec<&str> = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert_eq!(required, ["ttl", "stale", "validation"], "{schema}");
    }
}
