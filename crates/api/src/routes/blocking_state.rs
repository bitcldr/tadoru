//! The route of `/api/blocking/state`: the switch that turns blocking off for a while, or until
//! an enable.

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::rights::Section;

use super::{BlockingSwitch, now_seconds};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// The switch, the setting `enabled` of `blocking.toml`, and whether blocking is in force.
///
/// Not tagged with a revision: the switch is runtime state a restart forgets, not a generation, so it has no entity tag to send back in `If-Match`. The setting is part of the running revision, and `GET /api/blocking` carries its tag.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BlockingState {
    /// The switch in memory of `tadoru blocking disable`: `on` or `off`.
    pub state: BlockingSwitch,
    /// Seconds left on a timed disable of the switch. Absent for `on` and for an untimed one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<u64>,
    /// The setting `enabled` of `blocking.toml` in the running revision. `false` turns blocking
    /// off for every client, whatever the switch says.
    pub enabled: bool,
    /// Whether blocking is in force: `on` where the switch is on and `enabled` is `true`, and
    /// `off` otherwise.
    pub in_force: BlockingSwitch,
}

/// The switch, as of one reading of the clock.
///
/// `now` is the caller's, rather than one this function takes, so a caller that has already
/// tested `is_off` describes the same instant it tested. `/health` read the clock twice, and a
/// switch that expired between the two reads put `state: "on"` inside a field that promises to
/// be absent while blocking is on. Found by review.
///
/// A timed disable past its deadline reads as `on` here. Nothing owns a timer, so this read
/// finds what the query path's own read finds, and writing the pointer back is not this
/// route's work.
///
/// `enabled` is the setting of the running revision. `in_force` is the two together, as the
/// query path reads them.
fn blocking_state_of(
    switch: tadoru_core::Switch,
    enabled: bool,
    now: std::time::Instant,
) -> BlockingState {
    let (state, remaining_seconds) = match switch.is_off(now) {
        false => (BlockingSwitch::On, None),
        true => (
            BlockingSwitch::Off,
            switch.remaining(now).map(|left| left.as_secs()),
        ),
    };
    let in_force = match (state, enabled) {
        (BlockingSwitch::On, true) => BlockingSwitch::On,
        _ => BlockingSwitch::Off,
    };
    BlockingState {
        state,
        remaining_seconds,
        enabled,
        in_force,
    }
}

/// The field `blocking_disabled` of `/api/health`: the state while blocking is not in force, and
/// `None` while it is.
///
/// One reading of the clock for the test and for the body. Two readings let a disable expire
/// between them, which put an answer of blocking in force inside a field that is absent while
/// blocking is in force. Found by review.
pub(super) fn blocking_disabled_of(
    switch: tadoru_core::Switch,
    enabled: bool,
    now: std::time::Instant,
) -> Option<BlockingState> {
    let reported = blocking_state_of(switch, enabled, now);
    (reported.in_force == BlockingSwitch::Off).then_some(reported)
}

/// The switch and until when it is off, the setting `enabled` of `blocking.toml`, and whether
/// blocking is in force.
///
/// A reader's credentials, the same as the blocklist reads beside it. The switch is not a
/// secret: `/api/health` carries it too, and that route is open. What this rule buys is one
/// answer to "who reads this API", rather than a route with its own.
#[utoipa::path(
    get,
    path = "/api/blocking/state",
    tag = "blocking",
    responses(
        (status = 200, body = BlockingState, description = "The switch, the setting and blocking in force, right now", example = json!({"state": "off", "remaining_seconds": 542, "enabled": true, "in_force": "off"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
    ),
)]
pub(super) async fn blocking_state(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::Blocking),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let enabled = state.live.snapshot().blocking.enabled();
    Json(blocking_state_of(
        **state.switch.load(),
        enabled,
        std::time::Instant::now(),
    ))
    .into_response()
}

/// What `PUT /api/blocking/state` asks for.
///
/// Unknown fields are refused, which no other body on this API does. The reason is what a
/// typo costs here: `{"disabled": true, "seonds": 600}` read leniently leaves `seconds` unset,
/// and unset means off until an `enable`. A misspelling that turns a ten-minute disable into an
/// unbounded one is worse than a refusal naming the field.
//
// This doc comment reaches `docs/server/api.md`, so it says why rather than where the rule came
// from. Review found the typo case, and the manual is not the place for that.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetBlockingState {
    /// `true` to turn blocking off, `false` to turn it back on.
    pub disabled: bool,
    /// How long to stay off, from 1 to 86400 seconds. Absent means until an `enable`. Refused
    /// together with `disabled: false`, because there is no length to turn blocking on for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
}

/// The most a timed disable can ask for.
const MAX_DISABLE_SECONDS: u64 = 86400;

/// Turn the switch off for a while, or on again.
///
/// This changes the switch alone. The setting `enabled` of `blocking.toml` is a revision, and
/// while it is `false`, blocking stays off after an enable: the answer says `in_force: off`.
///
/// Runtime state rather than configuration: it lives in memory, and a restart brings the switch
/// back on whatever this asked for. What makes an untimed disable safe is that it is loud, and this
/// route is one of the four places that say so.
/// The audit trail for a disable is the log line with the caller's id and the length asked for.
/// The switch is not a revision, so it has no audit row of its own.
#[utoipa::path(
    put,
    path = "/api/blocking/state",
    tag = "blocking",
    request_body(content = SetBlockingState, description = "Turn it off, for a while or until an enable, or turn it on", example = json!({"disabled": true, "seconds": 600})),
    responses(
        (status = 200, body = BlockingState, description = "The switch after this request, the setting and blocking in force. An enable while `enabled` is `false` turns the switch on and answers `in_force: off`", example = json!({"state": "off", "remaining_seconds": 600, "enabled": true, "in_force": "off"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No body, or a body that is not JSON"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to do this"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A field missing, a field this body does not take, `seconds` outside 1 to 86400, or `seconds` together with `disabled: false`"),
    ),
)]
pub(super) async fn set_blocking_state(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    // Read after the credential is checked below, so a stranger learns about their rights
    // rather than about their JSON (the same order `set_password` and `create_account` use).
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Blocking),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let asked: SetBlockingState = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let what = match (asked.disabled, asked.seconds) {
        (true, None) => What::BlockingOff { seconds: None },
        (true, Some(seconds)) if (1..=MAX_DISABLE_SECONDS).contains(&seconds) => {
            What::BlockingOff {
                seconds: Some(seconds),
            }
        }
        (true, Some(seconds)) => {
            return unusable_switch(format!(
                "seconds: {seconds} is outside 1 to {MAX_DISABLE_SECONDS}"
            ))
            .into_response();
        }
        (false, None) => What::BlockingOn,
        // Refused rather than ignored. A caller who sent both asked for two different things,
        // and answering "blocking is on" to a body that also names a length is an answer they
        // did not ask about. Found by review.
        (false, Some(_)) => {
            return unusable_switch(
                "seconds: turning blocking on takes no length. Send `disabled: true` with \
                 `seconds`, or `disabled: false` on its own",
            )
            .into_response();
        }
    };
    // The switch alone runs where the audit takes no row, so a full disk stops nobody who repairs
    // the DNS of the house. The problem is for the other acts.
    let begun = match acts::begin(&state, &caller.acting, what).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    // One reading of the clock for the deadline this sets and for the answer that describes it,
    // so a caller asking for 600 seconds is told 600 rather than 599. Read after the row, so a slow
    // disk takes nothing from the time.
    let now = std::time::Instant::now();
    let new = match (asked.disabled, asked.seconds) {
        (true, None) => tadoru_core::Switch::OffUntilRestart,
        (true, Some(seconds)) => {
            tadoru_core::Switch::OffUntil(now + std::time::Duration::from_secs(seconds))
        }
        (false, _) => tadoru_core::Switch::On,
    };
    state.switch.store(std::sync::Arc::new(new));
    begun.end(Ended::Done).await;

    // Both ends at the same level, because half a trail is not one: an operator reading `warn`
    // has to see the enable that ended the disable above it. The length is on the line as well,
    // so the record says what was asked for rather than only that something was. Found by
    // review.
    match asked.seconds {
        Some(seconds) if asked.disabled => {
            tracing::warn!(target: "api::routes", caller = %caller.id, seconds, "the switch turned blocking off for a while");
        }
        _ if asked.disabled => {
            tracing::warn!(target: "api::routes", caller = %caller.id, "the switch turned blocking off until an enable");
        }
        _ => tracing::warn!(target: "api::routes", caller = %caller.id, "the switch is on again"),
    }

    let enabled = state.live.snapshot().blocking.enabled();
    Json(blocking_state_of(new, enabled, now)).into_response()
}

/// A body this route read but cannot use.
///
/// 422 rather than 400, the same as an account this server cannot carry: the JSON parsed, and
/// what is wrong is the value in it.
fn unusable_switch(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "unusable-switch",
        "That is not a switch this server can set",
        detail,
    )
}

#[cfg(test)]
#[path = "blocking_state_tests.rs"]
mod tests;
