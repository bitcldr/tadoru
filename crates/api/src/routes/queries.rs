//! The routes of `/api/queries`: the rows of the query log, page by page, and the redaction of
//! what it holds.

use std::sync::Arc;
use std::time::Duration;

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::UnixMillis;
use tadoru_core::rights::Section;

#[cfg(all(test, debug_assertions))]
use super::query_path;
use super::{
    QueryBlockOrigin, QueryColumn, QueryKind, QueryOrder, QueryPath, QueryPolicy, QuerySort,
    QuerySource, now_seconds, query_cursor, query_filter,
};
use crate::problem::Problem;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// What a range query asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Range {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means the
    /// oldest row the log still holds.
    #[param(value_type = Option<i64>, example = 1789134000000_i64)]
    pub from: Option<UnixMillis>,
    /// To this moment, in milliseconds since the Unix epoch. Left out, there is no upper end, so a
    /// row of the current second, or one with an `at` ahead of the clock of this server, comes
    /// too.
    #[param(value_type = Option<i64>, example = 1789137600000_i64)]
    pub to: Option<UnixMillis>,
    /// One client's address. Leave it out for every client.
    #[param(example = "192.0.2.10")]
    pub client: Option<String>,
    /// One name, in any case: the log holds each name in lower case. Letters outside ASCII are
    /// refused: send the `xn--` form of the name. With `store_names` off, a new row holds no
    /// name, and this does not find it.
    pub name: Option<String>,
    /// With `name`: `true` finds the names under it too, on a boundary of labels. `false` by
    /// default. Not without `name`, and not with the root.
    #[param(value_type = Option<bool>)]
    pub subtree: Option<String>,
    /// Part of a name, in any case: the rows whose name holds this text. It is a plain substring
    /// with no wildcard, so `%` and `_` are characters too. It matches the name as the log writes
    /// it: in lower case, with its last dot, and with a byte outside ASCII as its escape, such as
    /// `\195`. 1 to 255 characters from `!` to `~`: a rule of the search, so a name with many
    /// escapes can be longer. It combines with every other filter, and `name` and `subtree` work
    /// as before. With `store_names` off, a new row holds no name, and this does not find it.
    #[param(max_length = 255, min_length = 1)]
    pub name_contains: Option<String>,
    /// Record types by name, such as `AAAA` or `TYPE65`, or by number, separated by commas: any of
    /// them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub qtype: Option<String>,
    /// Response codes by name, such as `SERVFAIL` or `RCODE23`, or by number up to 4095,
    /// separated by commas: any of them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub rcode: Option<String>,
    /// `true` finds the failed answers: a query, not blocked, with a code other than NOERROR and
    /// NXDOMAIN. `false` finds every other row.
    #[param(value_type = Option<bool>)]
    pub failure: Option<String>,
    /// Sources, separated by commas: any of them matches. `cache`, `stale`, `synthesized`,
    /// `forwarded`, `recursed`, `local` or `blocked`. 16 at most.
    #[param(value_type = Option<Vec<QuerySource>>, style = Form, explode = false)]
    pub source: Option<String>,
    /// Policies, separated by commas: any of them matches. `applied`, `bypassed`, `disabled`
    /// or `group-off`. 16 at most.
    #[param(value_type = Option<Vec<QueryPolicy>>, style = Form, explode = false)]
    pub policy: Option<String>,
    /// One group, as `client_group` names it. A row of a build before that column has none, and
    /// neither has a new row written with `store_clients` off, so this does not find them.
    pub group: Option<String>,
    /// One client, as `client_name` names it. A new row written with `store_clients` off has
    /// none, so this does not find it.
    pub client_name: Option<String>,
    /// How many rows at most, in the order of `sort` and `order`, from 1 to 1000. A thousand by
    /// default. 0 reads as 1, and more than 1000 as 1000. The answer says the number it used in
    /// `limit`.
    #[param(example = 100)]
    pub limit: Option<usize>,
    /// What the rows are sorted by: `time`, when the query arrived, or `duration`, how long the
    /// answer took. `time` by default. Rows of equal duration are sorted by time, in the same
    /// direction.
    #[param(value_type = Option<QuerySort>)]
    pub sort: Option<String>,
    /// Which way the rows run: `desc`, the newest or the slowest first, or `asc`, the oldest or
    /// the fastest first. `desc` by default.
    #[param(value_type = Option<QueryOrder>)]
    pub order: Option<String>,
    /// Walk on to the next page, in the order of `sort` and `order`: the `before` of the answer
    /// before, sent back as it came. Newest first, that is the older rows. It holds the place that
    /// the walk reached and the newest row it can give, so a row written since is left to
    /// `after`, and each row comes once. A cursor of another `sort` or `order` is refused
    /// (`bad-cursor`). Not with `after`.
    #[param(example = "v1.1789137500000.120.130")]
    pub before: Option<String>,
    /// Read the rows written since: the `after` of the answer before, sent back as it came. A row
    /// that the server wrote late comes here whatever its `at`. It reads under any `sort` and
    /// `order`, and its rows come in that order. Not with `before`.
    pub after: Option<String>,
}

/// One row of the query log, as the API answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Query {
    /// The identifier of the row. The server gives a larger one to each row it writes, and never
    /// gives one twice.
    pub id: i64,
    /// When the query arrived, in milliseconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixMillis,
    /// Absent for a row written with `store_clients` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// What `clients.toml` calls the client that asked, or `default` when it names none.
    /// Absent for a row written with `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// The group whose policy the client ran under, and `default` where no group claims the
    /// client. Present on every query and update, blocked or not. Absent for a row written with
    /// `store_clients` off, and for a row an older build wrote. A group of one machine is that
    /// machine's name, so `redact` of `client` clears it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_group: Option<String>,
    /// The machine that relayed the query, where a load balancer or a proxy named the client in
    /// `client`. Absent for a query that came from its client, for a row written with
    /// `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The name asked for, or for an update the zone, in lower case: the letters A to Z are
    /// folded, and a byte outside ASCII stays as its escape, such as `\195`. A row of this build
    /// or of an earlier release holds it so. Absent for a row written with `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The record type asked for, as its number: 1 is A, 28 is AAAA, 15 is MX.
    pub qtype: u16,
    /// The response code answered: 0 is NOERROR, 2 is SERVFAIL, 3 is NXDOMAIN.
    pub rcode: u16,
    /// How many records the answer carried.
    pub answers: u32,
    /// How long this server took, in microseconds, from arrival to answer.
    pub elapsed_us: u64,
    /// `cache`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` or `blocked`.
    pub source: QuerySource,
    /// Whether the blocking policy ran for this query. `applied` covers a query it ran for,
    /// whether or not a rule matched. `bypassed` is a client in `bypass`, which the policy
    /// skipped entirely. `disabled` is the switch that turns blocking off for a while.
    /// `group-off` is a group that tests nothing. `block_group`, `block_list` and `block_rule`
    /// can be absent under `applied` too, from a query no rule matched, from an operator's own
    /// entry, or from a privacy setting. `block_origin` is absent only for a query no rule
    /// matched, and for a row a build before this column wrote.
    pub policy: QueryPolicy,
    /// Which upstream answered a forwarded or a recursed query: the address and port of the server
    /// whose reply the client got, such as `9.9.9.9:853`, a failure code included, or its name and
    /// port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5 proxy
    /// reaches by its name. For a recursed
    /// query it is the server whose reply ended the walk, not one that referred the walk on. Absent
    /// where no upstream replied, for an answer this server gave from its cache or its zones, for
    /// a failure that this server wrote, for a walk with more steps than its path keeps, for a row
    /// written with `store_names` off, and for a row an older build wrote.
    /// It follows `store_names`, because the servers of a `[[forward]]` name the suffix that the
    /// name is under, and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Which group's policy applied to a blocked query, and `default` where no group claims
    /// the client. On a row that migration 11 or later wrote, it repeats `client_group`. An older blocked row has this and no `client_group`. Absent where the operator asked not to store which machine asked, because a
    /// group of one machine is that machine's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_group: Option<String>,
    /// Which kind of rule blocked it: `source` for a list, `baseline` for a top-level entry of
    /// `blocking.toml`, `group` for an entry of the client's own group, `regex` for a pattern
    /// rule. Two more name no rule at all: `canary` for the Firefox canary domain and
    /// `private-relay` for a Private Relay start-up name. Both carry no list and no rule, because
    /// this server answers those names itself.
    /// Absent for a query nothing blocked, and for a row a build before this column wrote.
    /// Neither privacy setting clears it. The four rule words name a kind of rule rather than a
    /// machine or a name. `canary` and `private-relay` do name their names, because each built-in
    /// rule has one. They stay anyway, because every Firefox and every Apple device asks those
    /// names on every network it joins. A source id can be any name, so the word is its own column
    /// rather than a value in `block_list`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub block_origin: Option<QueryBlockOrigin>,
    /// The source that holds the rule that blocked it. Absent for an operator's own entry and
    /// for a pattern rule, because neither belongs to a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`, or the pattern where a
    /// pattern rule blocked it. A rule is a name, so it is absent for a row written with
    /// `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_rule: Option<String>,
    /// Which name matched, where that is not the name in the question. A query for one name can
    /// come back as an alias chain that ends at a blocked name, and this says which name that was.
    /// Absent for a query the question's own name blocked, and for a row written with `store_names`
    /// off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_name: Option<String>,
    /// The alias chain the block sits in: the names of it, the question's name first. It is a
    /// list here, because the column holds a list. A block that a name of a chain caused carries
    /// this beside `block_name`. Absent where the question's own name blocked the query, absent
    /// for a row written with `store_names` off, and absent for a chain too long for the column.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<String>>,
    /// The Extended DNS Error codes the client received, as numbers in the order they went out:
    /// 6 is DNSSEC Bogus, 15 is Blocked, 20 is Not Authoritative. Empty for an answer that
    /// carried none, and for a query with no OPT record. Absent for a row a build before this
    /// field wrote, because that build did not record the codes it sent. The text of each code
    /// is not kept. Neither privacy setting clears the numbers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_errors: Option<Vec<u16>>,
    /// What kind of request the row records: `query` for a question, `update` for a dynamic
    /// update. An update names the zone it changes in `name`, with `qtype` 6, and the code of its
    /// answer. `source` is `local` for it, and `policy` means nothing for it. Every row a build
    /// before this field wrote is a `query`. Neither privacy setting clears it.
    pub kind: QueryKind,
    /// The path of the answer: each exchange that forwarding or recursion had with a server for
    /// this query, in the order they started, and how many steps were left out. A query that
    /// coalesced with another holds the path of the one resolution that answered both. A stale
    /// answer that went out because its refresh failed holds the path of that refresh. A stale
    /// answer that went out while its refresh still ran, one whose refresh did not start, and one
    /// held after a failure have none. Absent where no resolution sent anything, such as an
    /// answer from the cache or from a zone of this server, for a row written
    /// with `store_names` off, and for a row an older build wrote. It follows `store_names`,
    /// because its steps name the zones that a walk crossed and the servers of a `[[forward]]`,
    /// and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<QueryPath>,
    /// The transport that the query or the update came over: `udp`, `tcp`, `tls` (DNS over TLS),
    /// `https` (DNS over HTTPS on HTTP/2 or HTTP/1.1, `doh.sock` included), `quic` (DNS over QUIC)
    /// or `h3` (DNS over HTTPS on HTTP/3). A row over HTTP/3 that a build that counted HTTP/3 as
    /// `https` wrote says `https`. Absent for a row written with `store_clients` off, and for a row
    /// that a build that wrote no transport wrote. It follows `store_clients`, because on a network
    /// with one client of DNS over HTTPS it names that machine, and the redaction of `client`
    /// clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<QueryTransport>,
    /// Whether the response that the client got has the AA bit. A zone of this server sets it,
    /// also where an alias in the zone leads to a name outside it that an upstream answered:
    /// such a row is `forwarded` or `recursed` and still has the bit. `false` for an answer from
    /// the cache or from upstream alone, for a failure or a refusal that this server wrote, and
    /// for an update. Absent for a row an older build wrote. Neither privacy setting clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative: Option<bool>,
}

/// The transport that a query came over, as the `transport` of a row of the query log holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum QueryTransport {
    /// DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114).
    #[serde(rename = "h3")]
    Http3,
}

impl From<tadoru_core::Transport> for QueryTransport {
    /// With no catch-all, so a transport that the server adds fails to compile here until the
    /// schema has a word for it.
    fn from(transport: tadoru_core::Transport) -> Self {
        match transport {
            tadoru_core::Transport::Udp => Self::Udp,
            tadoru_core::Transport::Tcp => Self::Tcp,
            tadoru_core::Transport::Tls => Self::Tls,
            tadoru_core::Transport::Https => Self::Https,
            tadoru_core::Transport::Quic => Self::Quic,
            tadoru_core::Transport::Http3 => Self::Http3,
        }
    }
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Queries {
    /// The rows, in the order of `sort` and `order`. One answer reads 65 536 rows of the log at
    /// most, so it can hold fewer rows than `limit`, or none, and still carry `before`.
    pub rows: Vec<Query>,
    /// How many rows were dropped inside the interval asked for.
    ///
    /// Not zero means the answer is incomplete, and by how much. A log with gaps
    /// and no way to know is worse than one that says how many rows it lost.
    pub dropped_in_range: u64,
    /// Send this as `before`, with the same `sort` and `order`, for the next page: the next older
    /// one newest first. Absent where the walk reached its end, and in the answer of an `after`
    /// read, which keeps the `before` it had. Present where the walk stopped at the rows that one
    /// answer reads, with no row or a few.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "v1.1789137428125.99.130")]
    pub before: Option<String>,
    /// Send this as `after` to read the rows written since this answer. On a `before` read, it is
    /// the `after` of the first page of the walk, so a client that polls keeps the `after` of its
    /// own last poll rather than take this one.
    #[schema(example = "v1.130")]
    pub after: String,
    /// Whether the log held no row past `after` at this read, so a poll with `after` has nothing
    /// more to read yet. `false` means more rows wait: ask again with `after` at once. An `after`
    /// read that stopped at the rows that one answer reads answers `false`, though it can hold no
    /// row. On a `before` read, it says so of the `after` of the first page of the walk.
    pub caught_up: bool,
    /// The most rows that this answer holds, from 1 to 1000: the `limit` asked for, as the
    /// server read it.
    pub limit: usize,
    /// What the rows are sorted by, as the server read `sort`.
    #[schema(value_type = QuerySort)]
    pub sort: String,
    /// Which way the rows run, as the server read `order`.
    #[schema(value_type = QueryOrder)]
    pub order: String,
    /// How many rows this answer passed over because this build cannot read them, such as a row
    /// that a newer build wrote. The cursors still move past them. Not zero means the rows are
    /// incomplete, and by how much.
    pub unreadable: u64,
}

/// What was asked, and answered, between two moments, a page at a time.
///
/// A first read sends no cursor and gets the newest rows. Send the `before` of an answer for the
/// next older page, and its `after` to poll for the rows written since. Each row comes once
/// across the pages of one walk. A cursor carries no filter: change a filter, and an old cursor
/// reads the new filter from its place.
///
/// `sort` and `order` give another order, such as the slowest answers first with
/// `sort=duration`. A `before` walks on in the order it was made in, so send it back with the
/// same `sort` and `order`. An `after` reads the rows written since under any order.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `queries`.
#[utoipa::path(
    get,
    path = "/api/queries",
    tag = "query log",
    params(Range),
    responses(
        (status = 200, body = Queries, description = "The rows, in the order of `sort` and `order`", example = json!({"rows": [{"id": 99, "at": 1789137428125_i64, "client": "192.0.2.10", "name": "example.com.", "qtype": 1, "rcode": 0, "answers": 2, "elapsed_us": 14213, "source": "forwarded", "policy": "applied", "extended_errors": [], "kind": "query"}], "dropped_in_range": 0, "after": "v1.130", "caught_up": true, "limit": 100, "sort": "time", "order": "desc", "unreadable": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range, a filter, a `sort` or an `order` this cannot read, with what it takes, `subtree` without `name` or with the root, a `name_contains` that is empty, longer than 255 characters, or holds a space, a control character or a letter outside ASCII, a cursor that is not one of this server or is of another `sort` or `order` (`bad-cursor`), or both `before` and `after`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still starting (`query-log-starting`), or a redaction runs (`still-clearing`, with `Retry-After: 1`). A redaction waits for each read that holds a page, so a stalled client can make it last up to its 30 seconds"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The disk of the query log has no room for this read (`no-room`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second (`busy`), with `Retry-After: 1`. Two reads at once hold a place: a read with no cursor that has any filter, or `sort=duration`; every read with `before`; and a read with `after` that has any filter, a `from` above 0, or a `to` below 9223372036854775807. A read with `after`, no filter, no `from` above 0 and no lower `to` takes no place in either `sort`"),
    ),
)]
pub(super) async fn queries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    watch: Option<axum::Extension<crate::logs::Watch>>,
    asked: Result<axum::extract::Query<Range>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    // A viewer reads the log too. That is what `viewer` is for.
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
    // A query that does not read at all, such as `before` sent twice or a `limit` that is not a
    // number, is a problem document too, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "each parameter of the query log comes once, and from, to and limit are numbers",
        )
        .into_response();
    };

    let Some(store) = state.queries.clone() else {
        return Problem::unavailable(NOTHING_TO_READ).into_response();
    };

    // No upper end where `to` is left out. A default of now, from the clock of this server, drops a
    // row of the current second, and a row whose `at` is ahead of that clock, from the first read
    // and then from every poll, which moves past its `id`. Found by review.
    let to = asked.to.map_or(i64::MAX, UnixMillis::value);
    let from = asked.from.map_or(0, UnixMillis::value);
    if from > to {
        return Problem::bad_request(format!("{from} is after {to}, so that range holds nothing"))
            .into_response();
    }
    let filter = match query_filter::filter_of(&asked) {
        Ok(filter) => filter,
        Err(problem) => return problem.into_response(),
    };
    let order = match query_cursor::order_of(asked.sort.as_deref(), asked.order.as_deref()) {
        Ok(order) => order,
        Err(problem) => return problem.into_response(),
    };
    let cursor =
        match query_cursor::cursor_of(asked.before.as_deref(), asked.after.as_deref(), order) {
            Ok(cursor) => cursor,
            Err(problem) => return problem.into_response(),
        };
    // The reader reads 0 as 1 and caps the rest at its most.
    let limit = asked.limit.unwrap_or(query_log::MAX_PAGE);
    // A read that `Filter::scans` names can read up to the bound of a page in rows that it does
    // not give. [`crate::SCANNING_AT_ONCE`] run at once. One that finds no place free waits in
    // turn for [`crate::SCANNING_WAIT`], then answers 429, before the state of the log. The
    // permit goes into the job of the read and ends with it, also where this route stops waiting
    // for it.
    let scanning = match filter.scans(from, to, order, cursor) {
        true => match scanning_place(&state).await {
            Some(permit) => Some(permit),
            None => return scanning_busy(),
        },
        false => None,
    };
    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_READ),
    };

    // On a blocking thread: the read waits for a thread of the reads for twice its time at most.
    let read = tokio::task::spawn_blocking(move || {
        let ask = query_log::Ask {
            from,
            to,
            order,
            cursor,
            limit,
            filter: &filter,
        };
        flow.page_holding(&ask, scanning)
    })
    .await;

    match read {
        Ok(Ok(mut body)) => super::log_answers::leased(watch, move || body.next_chunk()),
        Ok(Err(error)) => super::log_answers::read_error(&error),
        Err(error) => Problem::storage(
            "The query log could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// A place among the reads of the query log that its indexes do not answer alone: at once, or
/// within [`crate::SCANNING_WAIT`] in turn. None where none came.
pub(super) async fn scanning_place(state: &ApiState) -> Option<tokio::sync::OwnedSemaphorePermit> {
    if let Ok(permit) = std::sync::Arc::clone(&state.scanning).try_acquire_owned() {
        return Some(permit);
    }
    tracing::debug!(target: "api::routes", "a read of the query log waits for a place");
    let taking = std::sync::Arc::clone(&state.scanning).acquire_owned();
    match tokio::time::timeout(crate::SCANNING_WAIT, taking).await {
        Ok(Ok(permit)) => Some(permit),
        _ => None,
    }
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(all(test, debug_assertions))]
/// The answer of `GET /api/queries` for `page`, read in `order`.
pub(super) fn queries_of(page: query_log::Page, order: query_log::Order) -> Queries {
    Queries {
        rows: page
            .rows
            .into_iter()
            .map(|query_log::Logged { id, row }| Query {
                id,
                at: UnixMillis::new(row.at),
                client: row.client.map(|address| address.to_string()),
                client_name: row.client_name,
                client_group: row.client_group,
                via: row.via.map(|address| address.to_string()),
                name: row.name,
                qtype: row.qtype,
                rcode: row.rcode,
                answers: row.answers,
                elapsed_us: row.elapsed_us,
                source: QuerySource::from(row.source),
                policy: QueryPolicy::from(row.policy),
                upstream: row.upstream,
                block_group: row.block_group,
                block_origin: row.block_origin.map(QueryBlockOrigin::from),
                block_list: row.block_list,
                block_rule: row.block_rule,
                block_name: row.block_name,
                // The column holds the list as JSON text, and this answer holds it as a
                // list: a client that had to parse a string out of a parsed answer would be
                // parsing JSON twice. Text that does not read as a list of names answers
                // `None` rather than a row nobody can read, which nothing this server writes
                // produces. Found by review.
                chain: row
                    .chain
                    .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok()),
                extended_errors: row.extended_errors,
                kind: QueryKind::from(row.kind),
                // An object here, for the reason `chain` gives, and absent where the text does
                // not read.
                path: row.path.as_deref().and_then(query_path::path_of),
                transport: row.transport.map(QueryTransport::from),
                authoritative: row.authoritative,
            })
            .collect(),
        dropped_in_range: page.dropped_in_range,
        before: page.before.map(query_cursor::before_text),
        after: query_cursor::after_text(page.after),
        caught_up: page.caught_up,
        limit: page.limit,
        sort: query_cursor::sort_word(order.sort).to_string(),
        order: query_cursor::direction_word(order.direction).to_string(),
        unreadable: page.unreadable,
    }
}

/// What a redaction asks for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Redact {
    /// Which column to clear: `name` or `client`.
    pub column: String,
    /// Also drop the aggregates built from that column. Off by default.
    ///
    /// A cleared row and a kept top list leave the value readable in the list. Somebody
    /// asking for a value to be gone means the list too.
    ///
    /// A redaction of `client`, with or without `purge`, keeps the `devices` and `transports`
    /// counts of `GET /api/stats/hourly`. A count names no address, so the counts of an hour stay
    /// right. But on a network with one client of DNS over HTTPS, the `https` count of an hour
    /// still says when that machine asked, and how much.
    #[serde(default)]
    pub purge: bool,
}

/// What a redaction did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Redacted {
    /// Which column was cleared: `name` or `client`.
    pub column: QueryColumn,
    /// How many rows changed.
    pub rows: usize,
    /// What is left that carries the value, which is zero unless something was
    /// written while this ran.
    pub still_carried: u64,
    /// Where true, what is known is a lower bound: a file of the log was not counted in full, the
    /// count after the job did not read, or the record of the job in the query log could not be
    /// written, so no row of the log says that it ran. Absent where false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub at_least: bool,
}

/// Clear a column in the rows already written.
///
/// Turning a privacy setting off stops new rows carrying a value.
/// This clears the rows that are already there. It is written
/// down in the query log's own record, because clearing a column is a thing somebody
/// did.
///
/// First it checks that the log has room for the job, and refuses with 507 `no-room` where it
/// has not: nothing is cleared.
///
/// The request, its job and its answer share one bound of 20 seconds. A job that does not end
/// within it, or a request that the writer still writes into its job at the bound, answers 503
/// `still-clearing` with the job in its detail: the outcome is not known, and a read of
/// `/api/queries` says whether the column is clear. Where the record of the job in the query log
/// could not be written, the 200 says `at_least`, as no row of the log says that the job ran.
///
/// A redaction of `client` keeps the counts of each hour first, by the privacy settings. Before
/// the query log has read them it answers 503 `privacy-not-read`, and clears and records nothing.
/// A running server reads them before it serves the API, so it does not send this answer: it is
/// a guard.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    post,
    path = "/api/queries/redact",
    tag = "query log",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = Redact, example = json!({"column": "client", "purge": false})),
    responses(
        (status = 200, body = Redacted, description = "The column is clear", example = json!({"column": "client", "rows": 2, "still_carried": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A column this build does not know"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change anything, or a session cookie without its forgery token"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "The query log has no room for the job of a redaction (`no-room`). Nothing was cleared"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running, or its writes stopped before it took the request (`unavailable`): nothing was cleared. Or it is still starting (`query-log-starting`), it has not read the privacy settings yet, which a redaction of `client` needs (`privacy-not-read`), or the request has an answer that is not known yet (`still-clearing`). `privacy-not-read` cleared nothing and recorded nothing. A running server reads the settings before it serves the API, so it does not send this answer: it is a guard. `still-clearing` comes where 64 requests already wait, with `Retry-After: 1`, and where the job of the request did not end within 20 seconds, or the writer was still writing the request into its job, or the writes stopped while it did: the detail names the job, and a read of `/api/queries` says whether the column is clear"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "The writer of the query log did not take the request within 20 seconds, as a backup holds the log (`busy`), with `Retry-After: 1`. Nothing was cleared. Or too many failed attempts with this credential: a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn redact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A change to what is stored, so it needs a role that changes things. Not the administrator
    // role: removing data is what an operator does with the log they are responsible for.
    let caller = match auth::writer(
        &state,
        &headers,
        client,
        Needs::delete(Section::Queries),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: Redact = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let Some(column) = query_log::Column::from_label(&asked.column) else {
        return Problem::bad_request(format!(
            "{:?} is not a column this server can clear. It is name or client",
            asked.column
        ))
        .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return Problem::unavailable(NOTHING_TO_CLEAR).into_response();
    };
    let flow = match store.flow() {
        Ok(flow) => flow,
        Err(unready) => return super::log_answers::unready(unready, NOTHING_TO_CLEAR),
    };

    let what = What::Redact {
        column,
        purge: asked.purge,
    };
    let begun = match acts::begin(&state, &caller.acting, what).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    let who = caller.name.clone();
    let purge = asked.purge;
    let at = now_seconds().saturating_mul(1000);
    // One absolute deadline for the whole request: its turn of the writer, the write of its job
    // file, and its job. A request that the writer took within it gets an answer that says so,
    // never the bare 503 of the outer layer.
    let deadline = std::time::Instant::now() + WRITE_TIMEOUT;
    let (tell, told) = tokio::sync::oneshot::channel();
    // In a task of its own, which ends the row also where the request gave up.
    tokio::spawn(async move {
        let asked = Arc::clone(&flow);
        let clearing = tokio::task::spawn_blocking(move || {
            let left = || deadline.saturating_duration_since(std::time::Instant::now());
            let ticket = asked.redact(column, purge, &who, at, left())?;
            let done = asked.wait_redaction_done(ticket, left());
            let carried = done.is_ok().then(|| asked.carrying(column));
            Ok::<_, query_log::flow::RedactError>((ticket, done, carried))
        })
        .await;
        let ticket = match &clearing {
            Ok(Ok((_, Ok(_), _))) => {
                let _ = tell.send(clearing);
                begun.end(Ended::Done).await;
                return;
            }
            Ok(Ok((ticket, Err(_), _)) | Err(query_log::flow::RedactError::Unsettled(ticket))) => {
                *ticket
            }
            Ok(Err(error)) => {
                // A write of the job file can fail after the file is in place, and a start then goes
                // on with the job.
                let ended = match error {
                    query_log::flow::RedactError::Failed(_) => Ended::Unknown,
                    _ => Ended::Failed("not-taken"),
                };
                let _ = tell.send(clearing);
                begun.end(ended).await;
                return;
            }
            Err(_) => {
                let _ = tell.send(clearing);
                return;
            }
        };
        let _ = tell.send(clearing);
        begun.end(cleared_later(&flow, ticket).await).await;
    });
    let Ok(clearing) = told.await else {
        return Problem::storage(
            "The column could not be cleared",
            "the task of the redaction ended with no answer",
        )
        .into_response();
    };

    match clearing {
        Ok(Ok((_, Ok((cleared, rows)), Some(carried)))) => {
            tracing::warn!(
                target: "api::routes",
                by = %caller.name,
                column = column.label(),
                rows,
                purge,
                "cleared a column in the query log"
            );
            Json(redacted(column, cleared, rows, carried)).into_response()
        }
        Ok(Ok((ticket, Err(query_log::flow::Outcome::Unknown), _))) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "still-clearing",
            "The column may still be being cleared",
            format!(
                "the query log no longer knows the job {} of this request. Ask again: a new \
                 request waits for its own job",
                ticket.job()
            ),
        )
        .into_response(),
        Ok(Ok((ticket, _, _))) => timed_out(ticket),
        Ok(Err(error)) => redact_refused(&error),
        Err(error) => Problem::storage(
            "The column could not be cleared",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// How long the audit follows a redaction whose request gave up.
const FOLLOWED: Duration = Duration::from_secs(24 * 3600);

/// The longest pause between two looks at such a redaction.
const LOOK: Duration = Duration::from_secs(60);

/// How the job of `ticket` ended, for the audit, once its request gave up. It asks
/// after two seconds, then less often, up to once in [`LOOK`], and holds no thread between.
async fn cleared_later(
    flow: &Arc<query_log::flow::Flow>,
    ticket: query_log::flow::Ticket,
) -> Ended {
    let until = tokio::time::Instant::now() + FOLLOWED;
    let mut pause = Duration::from_secs(2);
    while tokio::time::Instant::now() < until {
        let asked = Arc::clone(flow);
        // A look can read the records of the part, so it runs on the blocking pool.
        let look = move || asked.wait_redaction_done(ticket, Duration::ZERO);
        match tokio::task::spawn_blocking(look).await {
            Ok(Ok(_)) => return Ended::Done,
            Ok(Err(query_log::flow::Outcome::Unknown)) | Err(_) => return Ended::Unknown,
            Ok(Err(_)) => tokio::time::sleep(pause).await,
        }
        pause = (pause * 2).min(LOOK);
    }
    Ended::Unknown
}

/// The body of the 200 of a redaction whose job ended, with `rows` that the job cleared in the
/// column, as its result or its record holds them, and `carried`, the count of the log after it.
/// `at_least` says that `still_carried` is a lower bound: a count that is one, a count that did
/// not read, or a record of the job that is lost, as then no row of the part says that it ran.
pub(super) fn redacted(
    column: query_log::Column,
    cleared: query_log::flow::Cleared,
    rows: u64,
    carried: Result<query_log::Carried, query_log::ReadError>,
) -> Redacted {
    if cleared.record_lost {
        tracing::warn!(
            target: "api::routes",
            column = column.label(),
            rows,
            "a redaction cleared the column, and its record in the query log could not be written"
        );
    }
    let (still_carried, at_least) = match carried {
        Ok(query_log::Carried::Exact(rows)) => (rows, false),
        Ok(query_log::Carried::AtLeast { rows, .. }) => (rows, true),
        // The job ended, so the count comes again with the next read of the log.
        Err(_) => (0, true),
    };
    Redacted {
        column: QueryColumn::from(column),
        rows: usize::try_from(rows).unwrap_or(usize::MAX),
        still_carried,
        at_least: at_least || cleared.record_lost,
    }
}

/// The answer of a redaction that the log refused, with nothing cleared.
pub(super) fn redact_refused(error: &query_log::flow::RedactError) -> axum::response::Response {
    match error {
        query_log::flow::RedactError::PrivacyNotRead => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "privacy-not-read",
            "The privacy settings are not read yet",
            "the query log has not read the privacy settings yet, and a redaction of client keeps \
             the counts of each hour by them first. Nothing was cleared. The server reads them \
             before it serves the API, so the configuration was not loaded: report this with the \
             server log",
        )
        .into_response(),
        query_log::flow::RedactError::NoRoom => Problem::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "no-room",
            "There is not room to clear the column",
            "the query log has no room for the job of a redaction. Nothing was cleared. Free some \
             space on the disk of the query log, or raise its room, and ask again",
        )
        .into_response(),
        query_log::flow::RedactError::BadWho => {
            // The name of the caller stays out of the log line.
            tracing::error!(target: "api::routes", "a redaction was refused for the name of its caller");
            Problem::storage("The column could not be cleared", "the request was refused")
                .into_response()
        }
        query_log::flow::RedactError::TooMany => super::log_answers::still_clearing(),
        query_log::flow::RedactError::Busy => super::log_answers::busy(
            "the writer of the query log did not take the request within the bound of a write, \
             as a backup holds the log or the writer is busy. Nothing was cleared",
        ),
        query_log::flow::RedactError::Unsettled(ticket) => unsettled(*ticket),
        query_log::flow::RedactError::Stopped => Problem::unavailable(
            "the query log writes nothing more until a restart, so nothing was cleared",
        )
        .into_response(),
        error @ query_log::flow::RedactError::Failed(_) => {
            Problem::storage("The column could not be cleared", error).into_response()
        }
    }
}

/// The 503 of a request whose job did not end within the bound of a write, with the text of
/// before and its ticket for a later read of the log. Giving up on the wait does not cancel the
/// job, so this says the outcome is unknown rather than that it failed.
fn timed_out(ticket: query_log::flow::Ticket) -> axum::response::Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-clearing",
        "The column may still be being cleared",
        format!(
            "the query log's writer has held this for {} seconds, in the job {} of a redaction. \
             Do not ask again: read /api/queries to see whether the column is clear",
            WRITE_TIMEOUT.as_secs(),
            ticket.job()
        ),
    )
    .into_response()
}

/// The 503 of a request that the writer took, and whose job file was still being written at the
/// end of the bound of a write: the job can hold it or not.
fn unsettled(ticket: query_log::flow::Ticket) -> axum::response::Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-clearing",
        "The column may still be being cleared",
        format!(
            "the query log's writer took this request, and was still writing it into the job {} \
             of a redaction after {} seconds. Whether that job holds it is not known. Do not ask \
             again at once: read /api/queries to see whether the column is clear",
            ticket.job(),
            WRITE_TIMEOUT.as_secs(),
        ),
    )
    .into_response()
}

/// The 429 of a read that `Filter::scans` names and that got no place within
/// [`crate::SCANNING_WAIT`]. It promises nothing of the next try: others can wait before it.
pub(super) fn scanning_busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        format!(
            "{} reads of the query log that its indexes do not answer alone run at once, and \
             this read got no place within 1 second. Try again in a second",
            crate::SCANNING_AT_ONCE
        ),
    )
    .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

/// What the query log routes say when the log is not running: there is no log in this build, or its
/// start refused or did not run.
const NOTHING_TO_READ: &str = "the query log is not running, so there is nothing to read. The log \
                               of the query log could not open, and the server log says why";
const NOTHING_TO_CLEAR: &str = "the query log is not running, so there is nothing to clear";
pub(super) const NOTHING_TO_AGGREGATE: &str = "the query log is not running, so there is \
                                               nothing to aggregate. The log of the query log \
                                               could not open, and the server log says why";

#[cfg(test)]
#[path = "queries_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "redact_tests.rs"]
mod redact_tests;

#[cfg(all(test, debug_assertions))]
#[path = "admission_tests.rs"]
mod admission_tests;
