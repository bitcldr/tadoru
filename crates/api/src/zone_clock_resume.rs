//! The resume of the zone clock through the API: `POST /api/zone-clock/resume`.
//!
//! The resume trusts the wall clock as it is and ends a hold of the clock, and an open outage of a
//! stopped server. The gate `Wrong` refuses it. It sits outside `/api/zones/{id}`, because `clock`
//! is a valid zone id. The caller needs the role `operator` or `admin`, and the kernel's word on
//! the socket proves an operator for it, as for the other writes of the zones, and a credential
//! that arrives wins over it.
//!
//! A resume changes the state of the clock of this node and no configuration, so it makes no
//! command in the ledger. It has no durable audit and no replay by a key: a second resume trusts
//! the wall again, and says that no hold ended. Its record is one line of the log at `info`, with
//! the caller.

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::time::UNIX_EPOCH;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::UnixSeconds;
use zone_store::zone_clock::ResumeRefused;

use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::unsigned::unsigned_seconds;
use crate::{ApiState, auth};

/// The path of the route.
pub const PATH: &str = "/api/zone-clock/resume";

/// What a resume answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneClockResumed {
    /// The wall time that the clock took, in seconds since 1970.
    #[schema(value_type = u64)]
    pub resumed_at: UnixSeconds,
    /// Whether a hold of the clock ended. False can still mean that the resume ended an open
    /// outage of a stopped server.
    pub held_before: bool,
}

/// Resume the zone clock: trust the wall clock as it is, and end a hold of the clock and an open
/// outage of a stopped server. The clock then holds back no record past its expiry time.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zone-clock/resume",
    tag = "zones",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = ZoneClockResumed, description = "Resumed. The clock takes the wall time, and runs", example = json!({"resumed_at": 1794409200, "held_before": true})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The wall clock reads earlier than this build (`clock-wrong`), so the resume would trust a wrong time. Nothing changes"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The write of aging.clock failed (`clock-unwritten`), so the clock still holds until a resume. The detail says where it failed, such as a sync of the directory of the state root that the mount refuses. Or a panic broke the clock (`clock-broken`), which holds until a restart. Or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The clocks of the host gave no coherent reading (`clock-unsampled`), with `Retry-After: 1`, or the zone clock does not run (`clock-off`), such as while the server stops"),
    ),
)]
pub async fn resume(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Zones),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(clock) = state.zone_clock.clone() else {
        return off().into_response();
    };
    let begun = match acts::begin(&state, &caller.acting, What::ResumeClock).await {
        Ok(begun) => begun,
        Err(problem) => return problem.into_response(),
    };
    // The lock, the sample and the verdict of the gate are taken on the blocking pool, in that
    // order, because a write syncs the disk.
    // A panic inside the call is a broken clock, as a poisoned lock is.
    let resumed = begun.run(
        async move {
            tokio::task::spawn_blocking(move || clock.resume())
                .await
                .unwrap_or(Err(ResumeRefused::Poisoned))
        },
        |answer| match answer {
            Ok(_) => Ended::Done,
            Err(ResumeRefused::Wrong | ResumeRefused::Unsampled | ResumeRefused::Stopped) => {
                Ended::Failed("not-resumed")
            }
            // The file can hold the resume already, and a panic can come after it.
            Err(
                ResumeRefused::Unwritten(_)
                | ResumeRefused::Unfinished(_)
                | ResumeRefused::Poisoned,
            ) => Ended::Unknown,
        },
    );
    let answer = resumed.await.unwrap_or(Err(ResumeRefused::Poisoned));
    match answer {
        Ok(resumed) => {
            tracing::info!(
                caller = %caller.name,
                held_before = resumed.held_before,
                "resumed the zone clock"
            );
            let resumed_at = resumed
                .at
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            Json(ZoneClockResumed {
                resumed_at: unsigned_seconds(resumed_at),
                held_before: resumed.held_before,
            })
            .into_response()
        }
        Err(refused) => refusal(&refused),
    }
}

/// The answer of a resume that the clock refused.
fn refusal(refused: &ResumeRefused) -> axum::response::Response {
    match refused {
        ResumeRefused::Wrong => Problem::new(
            StatusCode::CONFLICT,
            "clock-wrong",
            "The wall clock reads earlier than this build",
            "the wall clock reads earlier than this build, so the resume would trust a wrong time. \
             Set the clock of the host, then resume",
        )
        .into_response(),
        ResumeRefused::Unsampled => {
            let mut response = Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "clock-unsampled",
                "The clocks of the host gave no coherent reading",
                "the clocks of the host gave no coherent reading, so the zone clock stays held. \
                 Try again in a second",
            )
            .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            response
        }
        ResumeRefused::Unwritten(error) | ResumeRefused::Unfinished(error) => {
            tracing::warn!(
                detail = error.detail(),
                file = %error.error().logged(),
                "a resume of the zone clock could not write aging.clock"
            );
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock-unwritten",
                "The write of the zone clock failed",
                error.still_held(),
            )
            .into_response()
        }
        ResumeRefused::Stopped => off().into_response(),
        ResumeRefused::Poisoned => {
            tracing::error!("a resume of the zone clock found its lock poisoned by a panic");
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "clock-broken",
                "The zone clock broke",
                "the zone clock of this server broke after a panic, so it holds until a restart, \
                 and the log says why",
            )
            .into_response()
        }
    }
}

/// The clock does not run: a state built by hand, or a server that stops.
fn off() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "clock-off",
        "The zone clock does not run",
        "the zone clock of this server does not run, such as while the server stops",
    )
}

#[cfg(test)]
pub(crate) mod tests;
