//! `POST /api/zones/{id}/catalog/release`: the release of the plan of a secondary catalog zone that
//! waits for the operator, for one digest. The route hands the release to the refresh task, which
//! submits the sync at its next round and answers once, and the route waits for that answer.

use crate::guard::Needs;
use std::time::Duration;
use tadoru_core::rights::Level;

use axum::Json;
use axum::extract::{Path, State, rejection::PathRejection};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use config::{CatalogRelease, CatalogReleased};
use serde::Serialize;
use zone::catalog::PlanDigest;

use super::{HeldRow, LastSyncRow, PACED_UNKNOWN};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// The body of a release: the digest of the plan that waits.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseBody {
    /// The `digest` of `catalog.held` of `GET /api/zones/{id}`: 64 hex characters, in either case.
    #[schema(example = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12")]
    pub digest: String,
}

/// What a release did: the sync that applied the plan.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Released {
    /// The sync of the plan that waited, as `catalog.last_sync` of the read gives it.
    pub last_sync: LastSyncRow,
}

/// The `409 catalog-moved` of a release: the problem, with the plan that waits now, which has
/// another digest, or `null` where none waits.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CatalogMoved {
    #[serde(flatten)]
    pub problem: Problem,
    /// The plan that waits now. `null` where no plan waits.
    #[schema(required = true)]
    pub held: Option<HeldRow>,
}

/// The `409` of a release is a `CatalogMoved` for `catalog-moved` and a plain `Problem` for every
/// other `type`, which the derive cannot say. `anyOf`, not `oneOf`: a `CatalogMoved` is a problem
/// too, so it matches both, and `oneOf` would refuse it. A client tells them by `type`.
pub struct ReleaseConflictsAreEither;

impl utoipa::Modify for ReleaseConflictsAreEither {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{AnyOfBuilder, Schema};
        use utoipa::openapi::{Ref, RefOr};
        let Some(operation) = openapi
            .paths
            .paths
            .get_mut(PATH)
            .and_then(|item| item.post.as_mut())
        else {
            return;
        };
        let Some(RefOr::T(answer)) = operation.responses.responses.get_mut("409") else {
            return;
        };
        if let Some(RefOr::T(content)) = answer.content.get_mut("application/problem+json") {
            content.schema = Some(RefOr::T(Schema::AnyOf(
                AnyOfBuilder::new()
                    .item(Ref::from_schema_name("CatalogMoved"))
                    .item(Ref::from_schema_name("Problem"))
                    .build(),
            )));
        }
    }
}

/// The path of the route.
const PATH: &str = "/api/zones/{id}/catalog/release";

/// Release the plan of a secondary catalog zone that waits for the operator, for the digest that
/// the read of the zone gives in `catalog.held.digest`, and answer what the sync did.
///
/// The refresh task submits the sync at its next round, past the gap between two syncs and the
/// wait after a sync that failed, because the operator asked. The bound of the syncs of a day still
/// holds. A release passes the plan of that digest alone: where the copy of the catalog moved and
/// the plan changed, the release is refused, and the operator reads the new plan first. The report
/// of the zone shows the outcome before the answer comes.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/catalog/release",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the secondary catalog zone, the name of its directory under `zones/`"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = ReleaseBody, description = "The digest of the plan that waits", example = json!({"digest": "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12"})),
    responses(
        (status = 200, body = Released, description = "The plan applied as a revision", example = json!({"last_sync": {"at": 1796032800, "outcome": "applied", "revision": 412, "added": 0, "removed": 12, "changed": 1}})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or the body is not JSON"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = CatalogMoved, content_type = "application/problem+json", description = "A `CatalogMoved` for `catalog-moved`, and a `Problem` for every other `type`. The zone is no secondary catalog zone (`zone-kind`, with `setting` `kind`). No plan of the catalog waits (`catalog-not-held`). The plan that waits has another digest now (`catalog-moved`, with `setting` `digest` and `held`, the plan of now or `null`): read the zone, and release the new plan. A bound of the syncs of a day holds the catalog, or the server does not trust its clock yet (`catalog-paced`, with `Retry-After` where the moment is known). The refresh task does not follow the catalog zone yet, as for a moment after a revision (`zone-pending`): send it again"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "A body without the JSON content type"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body holds a key other than `digest`, or `digest` is not 64 hex characters (`unreadable-body`, with `setting` `digest`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet. No refresh task runs (`refresh-not-running`), or too many releases wait (`refresh-busy`, with `Retry-After`): nothing ran, so send it again. The release waited 20 seconds for its turn (`out-of-time`): nothing changed, so send it again. The release did not run (`catalog-release-failed`), with why: nothing changed. Or its outcome is not known (`catalog-release-unknown`): the revision can run or not, or the release still waits in the queue of the task, so read the zone before you send it again"),
    ),
)]
pub async fn release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> Response {
    match released(&state, &headers, local, client, path, &body).await {
        Ok(last) => (StatusCode::OK, Json(Released { last_sync: last })).into_response(),
        Err(answer) => answer,
    }
}

/// The judgment of [`release`], in its order: the caller, the id, the body, the zone in the view,
/// then the send and the wait.
async fn released(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: &[u8],
) -> Result<LastSyncRow, Response> {
    let caller = auth::writer_or_socket(
        state,
        headers,
        local,
        client,
        Needs::OfZone(Level::Modify),
        now_seconds,
    )
    .await
    .map_err(Problem::into_response)?;
    let id = crate::zones::zone_for(state, &caller, path, Needs::OfZone(Level::Modify))
        .map_err(Problem::into_response)?;
    let digest = digest_of(headers, body).map_err(Problem::into_response)?;
    let Some(view) = state.config.zones().zone_view() else {
        return Err(crate::zone_changes::unpublished());
    };
    // A zone of an operator, a stub zone or the local root is a zone of another kind. Every other
    // id is no zone of this route.
    if !super::is_secondary_catalog(&view.snapshot, &id) {
        return Err(match crate::zone_changes::held_id(&view.snapshot, &id) {
            true => not_a_catalog(&id),
            false => crate::zones::no_zone(&view.snapshot, &id),
        }
        .into_response());
    }
    drop(view);
    let Some(releases) = state
        .secondary_refresh
        .as_ref()
        .and_then(crate::CopyRefresh::catalogs)
        .map(super::CatalogEnds::releases)
    else {
        return Err(not_running().into_response());
    };
    tracing::info!(
        actor = caller.id.as_str(),
        zone = %id,
        digest = %digest,
        "an operator released the plan of a catalog zone that waits"
    );
    let (answer, answered) = tokio::sync::oneshot::channel();
    let ask = CatalogRelease {
        catalog: id.clone(),
        digest,
        authority: caller.authority(),
        acting: caller.acting.clone(),
        reply: Box::new(move |released| {
            // The route can be gone, and nothing waits for the answer then.
            let _ = answer.send(released);
        }),
    };
    match releases.try_send(ask) {
        Ok(()) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => return Err(busy()),
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            return Err(not_running().into_response());
        }
    }
    let released = match tokio::time::timeout(crate::WRITE_TIMEOUT, answered).await {
        Ok(Ok(released)) => released,
        // The task dropped the release with no answer: it never ran it.
        Ok(Err(_)) => return Err(not_running().into_response()),
        Err(_) => return Err(late(&id).into_response()),
    };
    if let CatalogReleased::NotAllowed(missing) = &released {
        caller.lacked(state, missing);
    }
    answer_of(&id, released)
}

/// The digest of `body`, or the refusal of a body that holds anything else.
fn digest_of(headers: &HeaderMap, body: &[u8]) -> Result<PlanDigest, Problem> {
    let unreadable = |detail: String, setting: Option<&str>| Problem {
        setting: setting.map(str::to_owned),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unreadable-body",
            "The body is not one this route can use",
            detail,
        )
    };
    let keys: serde_json::Map<String, serde_json::Value> = crate::problem::json_of(headers, body)?;
    if let Some(key) = keys.keys().find(|key| *key != "digest") {
        return Err(unreadable(
            format!("the body takes the key \"digest\" alone, and it holds {key:?}"),
            None,
        ));
    }
    let text = keys
        .get("digest")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    parse_digest(text).ok_or_else(|| {
        unreadable(
            String::from(
                "digest is not 64 hex characters: send the digest of catalog.held of the read of \
                 the zone",
            ),
            Some("digest"),
        )
    })
}

/// The digest that 64 hex characters in either case spell, or `None`. Each character is a hex
/// digit: a sign, which `u8::from_str_radix` takes before a digit, is refused.
fn parse_digest(text: &str) -> Option<PlanDigest> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut octets = [0u8; 32];
    for (at, octet) in octets.iter_mut().enumerate() {
        *octet = u8::from_str_radix(text.get(at * 2..at * 2 + 2)?, 16).ok()?;
    }
    Some(PlanDigest::from_bytes(octets))
}

/// The `409 zone-kind` of a zone that is no secondary catalog zone.
fn not_a_catalog(id: &zone::ZoneId) -> Problem {
    Problem {
        setting: Some(String::from("kind")),
        ..Problem::new(
            StatusCode::CONFLICT,
            "zone-kind",
            crate::zone_kind::TITLE,
            format!(
                "zone {id} is no secondary catalog zone, so it has no plan of members to release"
            ),
        )
    }
}

fn not_running() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "refresh-not-running",
        "No refresh task runs",
        "no refresh task of the secondary zones runs, so no release runs. Nothing changed",
    )
}

fn busy() -> Response {
    let mut answer = Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "refresh-busy",
        "Too many releases wait",
        "too many releases of catalog zones wait already. Nothing ran, so send it again",
    )
    .into_response();
    answer
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    answer
}

/// The answer where the task did not answer within the wait: the release can still run.
fn late(id: &zone::ZoneId) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "catalog-release-unknown",
        "The outcome of the release is not known",
        format!(
            "the refresh task did not answer the release of catalog zone {id} in time. The \
             release can have applied, or it can still apply for this digest. Read the zone: \
             catalog.last_sync says what happened. Send it again only where a plan still waits"
        ),
    )
}

/// The answer of `released`, what the task did with the release of the catalog zone `id`.
fn answer_of(id: &zone::ZoneId, released: CatalogReleased) -> Result<LastSyncRow, Response> {
    let conflict = |kind: &str, title: &str, detail: String| {
        Problem::new(StatusCode::CONFLICT, kind, title, detail)
    };
    let problem = match released {
        CatalogReleased::Synced(last) => return Ok(LastSyncRow::of(&last)),
        CatalogReleased::NotAllowed(missing) => {
            Problem::withheld(&config::CommandError::NotAllowed { missing })
        }
        CatalogReleased::TooLate => Problem::withheld(&config::CommandError::TooLate),
        CatalogReleased::NotHeld => conflict(
            "catalog-not-held",
            "No plan of the catalog zone waits",
            format!("no plan of catalog zone {id} waits for a release. Nothing changed"),
        ),
        CatalogReleased::Moved(held) => {
            let problem = Problem {
                setting: Some(String::from("digest")),
                ..conflict(
                    "catalog-moved",
                    "The plan that waits has another digest",
                    format!(
                        "the plan of catalog zone {id} that waits now is not the plan of this \
                         digest, because the copy of the catalog moved. Read the zone, and \
                         release the new plan where you want it"
                    ),
                )
            };
            let body = CatalogMoved {
                problem,
                held: held.as_ref().map(HeldRow::of),
            };
            let text = serde_json::to_string(&body).unwrap_or_default();
            return Err((
                StatusCode::CONFLICT,
                [(header::CONTENT_TYPE, "application/problem+json")],
                text,
            )
                .into_response());
        }
        CatalogReleased::NotCatalog => conflict(
            "zone-pending",
            "The refresh task does not follow this zone yet",
            format!(
                "the refresh task does not follow catalog zone {id} yet, as for a moment after a \
                 revision. Nothing ran. Send the release again"
            ),
        ),
        CatalogReleased::Paced { frees_at } => {
            let detail = match frees_at {
                Some(at) => format!(
                    "the catalog zone waits for a daily bound of its syncs, which frees at {} \
                     seconds since 1970. Send the release again then",
                    tadoru_core::UnixSeconds::of(at).value()
                ),
                None => format!("{PACED_UNKNOWN}. Send the release again later"),
            };
            let mut answer = conflict(
                "catalog-paced",
                "The catalog zone waits for its bound",
                detail,
            )
            .into_response();
            if let Some(wait) = frees_at
                .and_then(|at| at.duration_since(std::time::SystemTime::now()).ok())
                .map(|wait| wait.max(Duration::from_secs(1)).as_secs())
                .and_then(|seconds| HeaderValue::from_str(&seconds.to_string()).ok())
            {
                answer.headers_mut().insert(header::RETRY_AFTER, wait);
            }
            return Err(answer);
        }
        CatalogReleased::Busy => return Err(busy()),
        CatalogReleased::Failed(words) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog-release-failed",
            "The release did not run",
            format!(
                "the release of catalog zone {id} did not run: {words}. Nothing changed. Read the \
                 zone, mend what it says, then release again"
            ),
        ),
        CatalogReleased::Unknown => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "catalog-release-unknown",
            "The outcome of the release is not known",
            format!(
                "the sync of the release of catalog zone {id} ran, and its outcome is not known: \
                 its revision can run or not. Read the zone: catalog.last_sync says what happened"
            ),
        ),
    };
    Err(problem.into_response())
}
