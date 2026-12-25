//! The route `POST /api/dns-client`: the proof of the caller, the read and the checks of the body,
//! the ask through [`DnsClientControl`], the conversion of the reply, and the answer of each
//! refusal.

use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use tadoru_core::rights::Section;

use super::{Answered, DnsClientActor, DnsClientControl, DnsClientQuery, NotAsked, RefusedAddress};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// The path of the route, which the guard of a body reads to count its 10 seconds from the head.
pub const PATH: &str = "/api/dns-client";

/// The type of every 503 of the route that is its own.
const UNAVAILABLE: &str = "dns-client-unavailable";

/// The title of each 503 of the route that is its own.
const UNAVAILABLE_TITLE: &str = "The DNS client did not answer";

/// Ask one DNS server one question, as an operator.
///
/// The role is `operator` or `admin`, and a session sends its forgery token. The word of the kernel
/// on the socket proves nobody here, so the socket needs a token too. The body is the
/// question and the server alone, 16 KiB at most. A server can be an address, an entry in the form
/// of `forwarders`, or a host name, which this server looks up and pins to one address.
///
/// One query runs at a time for the whole server, and 60 run in any minute. Where `server` names
/// addresses and the rule refuses each of them, such as a loopback or link-local address other than
/// a DNS listener of this server, the answer is `422 target-refused`, and the query counts nothing.
/// A host name is looked up after the server took the query, so a host name whose every address the
/// rule refuses answers `200` with the outcome `refused`, and counts in the 60. The limits do not
/// stop a slow scan of a private network, and they cannot see where a network translates an
/// address: the manual page `docs/server/dns-client.md` says what they do not do.
///
/// The answer is `200` whatever the server answered. `outcome` says how the query ended, and each
/// attempt says how it ended. The words of `outcome` and of an attempt are the set of this version:
/// a later version can add one, so a client shows a word it does not know as another outcome. Each
/// record of the message that a zone can hold has a `zone_line` for `POST /api/zones/{id}/records`.
///
/// A refusal of a field is `422 unusable-query`, and its `setting` names the field. No refusal, no
/// `Debug` and no line of the log holds the text of `server`. The `200` answer does show parts of it
/// as the caller wrote them: the host name, the name of the certificate and the path of a DoH
/// server. A path can hold a token, so a client that keeps or logs the answer treats `server` of
/// the answer as it treats what it sent.
#[utoipa::path(
    post,
    path = "/api/dns-client",
    tag = "DNS client",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated request and ignored for a bearer token"),
    ),
    request_body(
        content = DnsClientQuery,
        description = "The question and the server, 16 KiB at most",
        example = json!({"server": "tls://dns.example (192.0.2.53)", "name": "www.example.com", "type": "AAAA"}),
    ),
    responses(
        (status = 200, body = super::DnsClientReply, description = "The query was asked, whatever the server answered. `outcome` says how it ended"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body does not read as JSON (`unreadable-body`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json` (`wrong-content-type`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is not an object of the fields of a query, or names a field that a query does not take (`unreadable-body`). A field that the checks refuse (`unusable-query`), whose `setting` names the field. The rule of the target refuses every address that `server` names (`target-refused`, with `setting` `server`): nothing was sent, and nothing counts in the limit. A host name whose every address the rule refuses is not this answer: it answers 200 with the outcome `refused`, and counts"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another query of the DNS client is running (`dns-client-busy`, with `Retry-After: 1`). The DNS client took 60 queries in the last minute (`dns-client-rate`, with `Retry-After` in seconds)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers the DNS client, the task of the query failed or did not take it within 1 second, the query did not answer by its deadline, or the conversion of its reply failed (`dns-client-unavailable`)"),
    ),
)]
pub(crate) async fn ask_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    // Read after the credential is checked, so a stranger learns about their rights first.
    body: axum::body::Bytes,
) -> Response {
    // The guard proved the caller before it read the body. The proof is made again here, after the
    // body: an account that lost its role, or a credential revoked, while the body arrived asks
    // nothing. `writer` never takes the word of the kernel.
    let caller = match auth::writer(
        &state,
        &headers,
        client,
        Needs::modify(Section::DnsClient),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let query = match DnsClientQuery::read(&headers, &body) {
        Ok(query) => query,
        Err(problem) => return problem.into_response(),
    };
    drop(body);
    let request = match query.check() {
        Ok(request) => request,
        Err(refusal) => return Problem::from(refusal).into_response(),
    };
    let Some(control) = state.dns_client.as_ref() else {
        return unavailable("nothing answers the DNS client on this server").into_response();
    };
    let actor = actor_of(&caller, &headers);
    match control.ask(request, actor).await {
        Ok(Answered::Refused(addresses)) => target_refused(&addresses).into_response(),
        Ok(Answered::Asked {
            reply,
            permit,
            deadline,
        }) => match reply.convert(deadline, permit).await {
            Ok(reply) => Json(reply).into_response(),
            Err(_) => {
                // No field of the request, of the reply or of the panic: any of them can hold a
                // name, and the message of a panic goes to standard error.
                tracing::error!("the conversion of a reply of the DNS client failed");
                unavailable(
                    "the conversion of the reply failed. The server log has the line \"the \
                     conversion of a reply of the DNS client failed\"",
                )
                .into_response()
            }
        },
        Err(unasked) => {
            if unasked == NotAsked::Gone {
                tracing::error!("the task that answers the DNS client has stopped");
            }
            refusal(unasked)
        }
    }
}

/// Who asked, for the line of the task: the account of a session, and `token:<id>` for a bearer
/// token, read through the parser that proved it, so a token sent with a session cookie names the
/// token, as the proof did.
fn actor_of(caller: &auth::Caller, headers: &HeaderMap) -> DnsClientActor {
    match caller.how {
        auth::How::Token => match auth::bearer_id(headers) {
            Some(id) => DnsClientActor::token(&id),
            None => DnsClientActor::account(&caller.name),
        },
        auth::How::Session | auth::How::Local => DnsClientActor::account(&caller.name),
    }
}

/// The 422 of a target whose every address the rule refuses: each address and its rule, never
/// the text of `server`.
fn target_refused(addresses: &[RefusedAddress]) -> Problem {
    let rules = addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Problem {
        setting: Some(String::from("server")),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "target-refused",
            "The DNS client does not ask that server",
            format!(
                "the rule of the target refuses every address of the server: {rules}. Nothing \
                 was sent, and the query does not count in the limit of {} a minute",
                DnsClientControl::PLACES
            ),
        )
    }
}

/// The answer of a request that the control or the task did not ask, with its `Retry-After`
/// where a wait mends it. Each variant has its arm, so a new one does not compile without its
/// answer.
pub(super) fn refusal(unasked: NotAsked) -> Response {
    let problem = match unasked {
        NotAsked::Busy => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "dns-client-busy",
            "Another query of the DNS client is running",
            "one query of the DNS client runs at a time for the whole server. Ask again in a \
             second",
        ),
        NotAsked::Rate { .. } => Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "dns-client-rate",
            "The DNS client took its queries of this minute",
            format!(
                "the DNS client takes {} queries in any {} seconds for the whole server. Ask \
                 again in {} seconds",
                DnsClientControl::PLACES,
                DnsClientControl::SPAN.as_secs(),
                unasked.retry_after().unwrap_or(1)
            ),
        ),
        NotAsked::Gone => unavailable(
            "the task that answers the DNS client has stopped. The server log says why. A \
             restart starts it again",
        ),
        NotAsked::Failed => unavailable(
            "the query failed in its task. The server log says why. The next query runs once the \
             sockets of this one close",
        ),
        NotAsked::NotAccepted => unavailable(format!(
            "the task of the DNS client did not take the query within {} second. Nothing was \
             counted",
            DnsClientControl::ACCEPT_WAIT.as_secs()
        )),
        NotAsked::Late => unavailable(format!(
            "the query did not answer by its deadline of {} seconds and {} second more",
            DnsClientControl::QUERY_TIME.as_secs(),
            DnsClientControl::WAIT_PAST.as_secs()
        )),
    };
    let mut response = problem.into_response();
    if let Some(seconds) = unasked.retry_after()
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// A 503 of the route itself.
fn unavailable(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        UNAVAILABLE,
        UNAVAILABLE_TITLE,
        detail,
    )
}

/// A pause of the proof of the caller of the one request that carries a marker, for the test of the
/// deadline of a body. A marker of a header, not the path, so another test that sends a request to
/// this path cannot take the pause.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::{Arc, Mutex};

    use crate::list_upload::route::hooks::Pause;

    /// The header whose value names the pause.
    pub(crate) const MARKER: &str = "x-test-pause";

    static PAUSES: Mutex<Vec<(String, Arc<Pause>)>> = Mutex::new(Vec::new());

    /// Pause the proof of the next request whose [`MARKER`] is `marker`.
    pub(crate) fn pause_proof(marker: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = PAUSES.lock() {
            pauses.push((String::from(marker), Arc::clone(&pause)));
        }
        pause
    }

    /// Wait where a test paused the proof of a request with the marker of `headers`.
    pub(crate) async fn proving(headers: &axum::http::HeaderMap) {
        let Some(marker) = headers.get(MARKER).and_then(|value| value.to_str().ok()) else {
            return;
        };
        let taken = PAUSES.lock().ok().and_then(|mut pauses| {
            let at = pauses.iter().position(|(held, _)| held == marker)?;
            Some(pauses.remove(at).1)
        });
        if let Some(pause) = taken {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
