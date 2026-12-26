//! The change of the kind of a zone, or of the source of a stub: `POST /api/zones/{id}/convert`,
//! and its check, `POST /api/zones/{id}/convert/check`, which judges the same payload through the
//! dry run of the applier and records nothing.
//!
//! A convert keeps the apex of the zone and the row of its serial witness, in one revision. It is
//! the deletion of the old zone and the making of the new one at the same apex, so it takes the
//! keys of `POST /api/zones` for the new kind, and an optional new `id`. Nothing of the old zone
//! comes from the body: the applier writes the new `zone.toml` from the old one of the running
//! revision, under its lock, and keeps the keys that went over and that were dropped in the record
//! of the command.
//!
//! A secondary converts to a primary, a static stub or a learned stub, and each of them to a
//! secondary. A primary made of a secondary takes the records of the copy that the applier holds,
//! which the applier reads under its lock, so the body names no `name_server` and no `addresses`.
//!
//! The route checks what it can against the view of the zones and the old `zone.toml` of the
//! record, in this order: no zone, a kind that takes no convert, the keys of the body, the same
//! kind, a secondary with no copy made a primary, a new id that a zone holds, and the files of the
//! defaults. The applier decides last, under its lock, and refuses a frozen primary and the trace
//! of a journal under either id, which the view does not hold. A request with a key is first
//! looked up in the ledger, and a refusal with a key is recorded under its command, as for every
//! change of a zone.
//!
//! The caller needs the role `operator` or `admin`. The kernel's word on the socket proves an
//! operator here too, for the server's own uid and root, and a credential that arrives wins over
//! it.

use crate::guard::Needs;
use std::path::{Path as FilePath, PathBuf};
use std::sync::Arc;
use tadoru_core::UnixSeconds;
use tadoru_core::rights::Level;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::Revision;

use crate::guard::Charge;
use crate::problem::Problem;
use crate::routes::{Step, now_seconds};
use crate::zone_changes::{
    ATTEMPTS, KindKeys, Made, NewStubServer, NewZoneKind, SerialScheme, bound_of, name_of,
    new_zone_refused, static_records, unpublished, zone_exists,
};
use crate::{ApiState, auth};

/// A change of the kind of a zone, or of the source of a stub. The keys are those of
/// `POST /api/zones` for the new kind, other than `name`: a convert keeps the apex.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConvertZone {
    /// The kind of the zone after the change: `primary`, `stub` or `secondary`. A static and a
    /// learned stub are one kind with two sources, so a stub that changes its source names `stub`
    /// again.
    pub kind: NewZoneKind,
    /// The name server of the NS set of a primary, as `POST /api/zones` takes it.
    #[serde(default)]
    #[schema(example = "ns.home.arpa")]
    pub name_server: Option<String>,
    /// The addresses of the name server of a primary, as `POST /api/zones` takes them.
    #[serde(default)]
    #[schema(value_type = Option<Vec<String>>, example = json!(["192.168.1.2"]))]
    pub addresses: Option<Vec<std::net::IpAddr>>,
    /// The primaries of a stub that learns its servers from them, or of a secondary that copies its
    /// records from them, as `POST /api/zones` takes them.
    #[serde(default)]
    #[schema(example = json!(["10.0.0.53"]))]
    pub primaries: Option<Vec<String>>,
    /// The servers of a static stub, as `POST /api/zones` takes them.
    #[serde(default)]
    pub servers: Option<Vec<NewStubServer>>,
    /// How the server moves the serial of a primary, as `POST /api/zones` takes it.
    #[serde(default)]
    pub serial: Option<SerialScheme>,
    /// A new id for the zone, in the form of the `id` of `POST /api/zones`. Left out, or equal to
    /// the id of the path, the zone keeps its id.
    #[serde(default)]
    #[schema(example = "corp-example-2")]
    pub id: Option<String>,
}

/// What a convert answers.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Converted {
    /// The revision that the convert became.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The identifier that the convert was recorded under.
    pub command: String,
    /// The id of the zone after the change, so a client opens the right page.
    pub zone: String,
    /// The keys of the old `zone.toml` that went over to the new one, other than `name` and
    /// `kind`, in the order of the old file. A table such as `[transfer]` counts as one key.
    pub carried: Vec<String>,
    /// The keys of the old `zone.toml` that the new kind does not take and that were dropped, in
    /// the order of the old file.
    pub dropped: Vec<String>,
}

/// How long the read of the lists of a convert from its record may take, after the change
/// settled. It is a budget of its own, so a change that settles near its deadline still answers
/// with its lists, and the request still answers inside `REQUEST_TIMEOUT`.
const LISTS_READ: std::time::Duration = std::time::Duration::from_secs(3);

/// The most bytes of an answer of the write path that a convert reads back.
const ANSWER_BYTES: usize = 64 * 1024;

/// Change the kind of a zone between a primary, a stub and a secondary, or the source of a stub
/// between its servers and its primaries, in one revision. A secondary made a primary takes the
/// records of its copy. The zone keeps its apex and the row of its serial
/// witness. With `id`, the zone moves to that id in the same revision, and what a journal left
/// under the old id stays there.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/convert",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = ConvertZone,
        description = "The kind after the change and its keys, as `POST /api/zones` takes them, with an optional new `id`. `name`, `dnssec`, `rebind_protection`, `zonemd` and any other key this route does not know are refused. A stub made of a primary takes the defaults of `dnssec` and `rebind_protection`, which a `PATCH` sets after. A secondary takes `primaries`, and the value of `zonemd` of `[zones]`. A primary made of a secondary takes no `name_server` and no `addresses`: its records come from the copy",
        example = json!({"kind": "stub", "primaries": ["10.0.0.53"], "id": "corp-example-2"}),
    ),
    responses(
        (status = 200, body = Converted, description = "Converted, with the revision it became, the id of the zone after the change, and the keys of the old `zone.toml` that went over and that were dropped. A repeat of a request with its key gets this answer of its first try, its lists from the record of the command", example = json!({"revision": 412, "command": "api:9f31c0a7de54b18e2b7ac641", "zone": "corp-example-2", "carried": ["enabled"], "dropped": ["update", "notify", "transfer"]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no secondary and no stub zone with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone is a frozen primary (`zone-frozen`): thaw it, then convert it. The kind of the zone takes no convert (`zone-kind`, with `setting` `kind`): a catalog zone, a secondary catalog zone, the local root, a member of a secondary catalog, a kind that this build does not know, or a convert into a stub of a secondary zone that a catalog zone of this server lists by `catalog`, `catalog_groups`, `catalog_leaving` or `catalog_epoch`. Between a primary and a secondary those four keys go over, so the zone stays in its catalog with its label. A record of the revision that does not read never hides the refusal of a catalog zone. A secondary that holds no copy yet, converted to a primary (`zone-unloaded`). A secondary that holds a copy which its primary signs, converted to a primary (`zone-signed`): the new primary would have no signature. Or a zone holds the new `id` (`zone-exists`, with `setting` `id`). Or a revision that moved or an If-Match that does not match, or a change already refused. A request with a key keeps its first refusal, so it goes again with a new key, or with none"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A value of the body does not read (`unreadable-body`), with its place in `setting`, such as `addresses[1]`, as `POST /api/zones` gives it. The body names no zone this server can make (`invalid-zone`, with the key in `setting`): a key of another kind, an empty list, both lists of a stub or neither, `kind` `catalog` (with `setting` `kind`: make a catalog zone with `POST /api/zones`), a list past its bound, a name that does not read, an `id` that is not an id, or `name_server` or `addresses` in the convert of a secondary to a primary. The zone is of that kind and source already (`same-kind`, with `setting` `kind`), with a new `id` too: a secondary changes its primaries with `PATCH`. A trace of a journal is in the way (`zone-journal`, with `setting` `id`): under the id with no new `id`, under the new `id`, or a look for one that failed. The defaults write no `records.zone` for a primary (`new-zone`). Or `invalid-configuration`: the record of the running revision or the old `zone.toml` does not read, the freeze state of a primary is in doubt, or the configuration with the new zone would not be valid"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, reading the credential failed, the files of the zone could not be listed, in which case nothing was submitted, or the convert landed and its lists could not be read from its record, in which case the words name its revision and its command"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, other changes landed each time this one was checked (`configuration-moving`), the change did not settle inside the write timeout, the server is stopping, or too many changes wait (`too-many-changes`). Or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again, or the ledger did not answer for its key in time (`ledger-unread`), so send it again with the same key"),
    ),
)]
pub async fn convert(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The payload is made of the body, so each task that holds it keeps its charge until it ends,
    // also past the answer.
    let charge = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::OfZone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::OfZone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let asked: ConvertZone = match crate::problem::placed_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let identity = convert_identity(&id, &asked);
    let zone = arrives_at(&id, &asked);
    let keyed = headers.contains_key("idempotency-key");
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    for _ in 0..ATTEMPTS {
        if let Some(answer) = crate::zone_changes::repeated(
            &state,
            &headers,
            &identity,
            &caller,
            deadline,
            crate::routes::Warned::Unlisted,
        )
        .await
        {
            return converted(&state, &caller, &zone, keyed, answer).await;
        }
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        let refusal = |problem: Problem, reason: Option<String>| crate::routes::Refused {
            reason,
            identity: &identity,
            summary: Some(summary(&id, &asked)),
            caller: &caller,
            problem,
            base: base.value(),
            deadline,
            keep: charge.clone(),
            warned: crate::routes::Warned::Unlisted,
        };
        let step = match built_on(&state, &caller, &asked, &id, &view.snapshot, deadline).await {
            Built::Payload(payload) => {
                let change = crate::routes::Change {
                    payload,
                    identity: Some(&identity),
                    caller: &caller,
                    turned_off: Vec::new(),
                    refine: convert_refined,
                    base: Some(base.value()),
                    deadline: Some(deadline),
                    keep: charge.clone(),
                    warned: crate::routes::Warned::Unlisted,
                };
                crate::routes::change_on(&state, &headers, change).await
            }
            Built::Refused(problem) => {
                crate::routes::refuse_keyed_as(&state, &headers, refusal(problem, None)).await
            }
            Built::Withheld(problem, reason) => {
                let refusal = refusal(problem, Some(reason));
                crate::routes::refuse_keyed_as(&state, &headers, refusal).await
            }
            Built::Answer(answer) => return answer,
        };
        if let Step::Answer(answer) = step {
            return converted(&state, &caller, &zone, keyed, answer).await;
        }
    }
    crate::routes::moving().into_response()
}

/// What a check of a convert answers: what the convert of the same request would do.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConvertChecked {
    /// The revision that ran where the convert was checked. Where `command` is present, the
    /// revision that command became.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub revision: Option<Revision>,
    /// Whether the convert would make no new revision: a key that names a convert already applied,
    /// or without a key the same body against the same revision as a convert that landed.
    pub unchanged: bool,
    /// The command that the request names, where the ledger holds it as applied. The convert
    /// answers with that command and its revision again. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The id of the zone after the change.
    pub zone: String,
    /// The keys of the old `zone.toml` that would go over, other than `name` and `kind`, in the
    /// order of the file. Where `command` is present, those of its record.
    pub carried: Vec<String>,
    /// The keys of the old `zone.toml` that would be dropped, in the order of the file. Where
    /// `command` is present, those of its record.
    pub dropped: Vec<String>,
    /// Whether a zone owes a result of a change of records that the convert tries to settle first,
    /// as in the answer of the other checks. The answer is provisional while it is true.
    pub results_owed: bool,
}

/// Check a convert of a zone as its save would check it, and change nothing.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/convert/check",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the convert takes it. A check against a tag that does not run is refused with 409, as its convert is"),
        ("idempotency-key" = Option<String>, Header, description = "The key of the convert that this check speaks for. A key that names a convert that landed answers `unchanged` with its command and its lists, before any check of the zones, so also where it moved the zone. Any other key runs every check. The check records nothing, so the key stays free for the convert"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated check and ignored for a bearer token"),
    ),
    request_body(
        content = ConvertZone,
        description = "The convert, as `POST /api/zones/{id}/convert` takes it",
        example = json!({"kind": "stub", "primaries": ["10.0.0.53"], "id": "corp-example-2"}),
    ),
    responses(
        (status = 200, body = ConvertChecked, description = "The convert passed every check of its save that binds nothing, with the id after it and the keys that would go over and that would be dropped. Or its save would make no new revision (`unchanged`), with the command that landed and the lists of its record", example = json!({"revision": 412, "unchanged": false, "zone": "corp-example-2", "carried": ["enabled"], "dropped": ["update", "notify", "transfer"], "results_owed": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator, no secondary and no stub zone with this id, as the convert answers. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The refusals of the convert: `zone-frozen`, `zone-kind`, `zone-unloaded`, `zone-signed`, `zone-exists`, a revision that moved or an If-Match that does not match, or a change already refused by its key"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The refusals of the convert: `unreadable-body`, `invalid-zone`, `same-kind`, `zone-journal`, `new-zone` and `invalid-configuration`, each as the convert gives it. Where a zone owes a result of a change of records that the save tries first, a refusal of the checks carries `\"results_owed\": true`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the ledger failed, reading the credential failed, the files of the zone could not be listed, or the lists of a convert that landed could not be read from its record"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The check did not finish inside the write timeout (`still-checking`), and it wrote nothing. Or too many changes or checks wait (`too-many-changes`), other changes landed each time it was checked (`configuration-moving`), the zones are not published yet, or the server is stopping"),
    ),
)]
pub async fn check(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let charge = charge.map(|axum::Extension(charge)| charge);
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::OfZone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let id = match crate::zones::zone_for(&state, &caller, path, Needs::OfZone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    let asked: ConvertZone = match crate::problem::placed_json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let identity = convert_identity(&id, &asked);
    let zone = arrives_at(&id, &asked);
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    // A place of the checks, and one among the changes that wait, held until the check ends.
    let place = match crate::dry_run::admit(&state) {
        Ok(place) => Arc::new(place),
        Err(problem) => return problem.into_response(),
    };
    // With a key, the ledger first, as the save reads it: a convert that landed answers before any
    // check of the view, so also where it moved the zone and the old id holds no zone.
    let keyed = headers.contains_key("idempotency-key");
    if keyed
        && let Some(answer) = crate::zone_changes::repeated(
            &state,
            &headers,
            &identity,
            &caller,
            deadline,
            crate::routes::Warned::Unlisted,
        )
        .await
    {
        return repeat_checked(&state, &caller, &zone, keyed, answer).await;
    }
    for _ in 0..ATTEMPTS {
        let Some(view) = state.config.zones().zone_view() else {
            return unpublished();
        };
        let base = view.snapshot.revision;
        let payload = match built_on(&state, &caller, &asked, &id, &view.snapshot, deadline).await {
            Built::Payload(payload) => payload,
            Built::Refused(problem) | Built::Withheld(problem, _) => {
                let judging = crate::dry_run::Judging {
                    against: against.clone(),
                    base: base.value(),
                    deadline,
                    held: Arc::clone(&place),
                    keep: charge.clone(),
                };
                match crate::dry_run::judged_in_view(&state, &caller, judging, problem).await {
                    Step::Answer(answer) => return answer,
                    Step::Again => continue,
                }
            }
            Built::Answer(answer) => return answer,
        };
        // The identifier of the save of this request, as `routes::change_on` derives it.
        let named = match crate::routes::keyed_id(&headers, &identity, &caller) {
            Ok(Some(named)) => named,
            Ok(None) => match &against {
                Some(against) => config::command_id_against("api", &identity, against),
                None => config::command_id("api", &identity, base),
            },
            Err(problem) => return problem.into_response(),
        };
        let command = caller.command(named, against.clone(), payload);
        let config = Arc::clone(&state.config);
        let now = now_seconds();
        let held = Arc::clone(&place);
        // The command copies the body, so the check keeps its charge until it ends.
        let keep = charge.clone();
        let checking = tokio::task::spawn_blocking(move || {
            let _held = held;
            let _keep = keep;
            let dry = match keyed {
                true => config.check(&command, false, UnixSeconds::new(now)),
                false => config.check_without_key(&command, UnixSeconds::new(now)),
            };
            // The revision that the dry run judged against, read after it. A change that lands
            // between the two moves it too, and the check then checks again, which is safe.
            let judged = config
                .generations()
                .current()
                .map_err(|error| error.to_string());
            (dry, judged)
        });
        let Ok(checked) = tokio::time::timeout_at(deadline, checking).await else {
            return crate::dry_run::still_checking().into_response();
        };
        let (dry, judged) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                return Problem::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    "The convert could not be checked",
                    crate::problem::ended(&error).to_string(),
                )
                .into_response();
            }
        };
        let judged = Judged {
            base: base.value(),
            judged,
        };
        match checked_of(&state, &caller, &zone, keyed, judged, dry).await {
            Step::Answer(answer) => return answer,
            Step::Again => continue,
        }
    }
    crate::routes::moving().into_response()
}

/// The answer of a check whose ledger read found the command of its key: a convert that landed is
/// `unchanged`, with its command and the lists of its record. Every other answer goes out as it is.
async fn repeat_checked(
    state: &ApiState,
    caller: &auth::Caller,
    zone: &str,
    keyed: bool,
    answer: axum::response::Response,
) -> axum::response::Response {
    if answer.status() != StatusCode::OK {
        return answer;
    }
    let landed = match landed_of(answer).await {
        Ok(landed) => landed,
        Err(problem) => return problem.into_response(),
    };
    unchanged(state, caller, zone, keyed, landed).await
}

/// The answer of a convert that landed as `landed`, as a check gives it.
async fn unchanged(
    state: &ApiState,
    caller: &auth::Caller,
    zone: &str,
    keyed: bool,
    landed: Landed,
) -> axum::response::Response {
    match lists_of(state, caller, &landed, zone, keyed).await {
        Ok(lists) => (
            StatusCode::OK,
            Json(ConvertChecked {
                revision: Some(Revision::new(landed.revision)),
                unchanged: true,
                command: Some(landed.command),
                zone: zone.to_owned(),
                carried: lists.carried,
                dropped: lists.dropped,
                results_owed: false,
            }),
        )
            .into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The revision of the view that a check built its payload from, `base`, and the revision that ran
/// after its dry run, as the generations read it.
pub(crate) struct Judged {
    pub(crate) base: u64,
    pub(crate) judged: Result<Option<tadoru_core::Revision>, String>,
}

impl Judged {
    /// Whether a revision other than `base` ran: the dry run then judged another revision than
    /// the one that the payload was built from. A read that failed says nothing of it, so the
    /// answer goes out as it is.
    fn moved(&self) -> bool {
        matches!(self.judged, Ok(Some(judged)) if judged != self.base)
    }
}

/// The answer of the dry run `dry` of a convert checked as `judged` says. The payload was built
/// from the revision of the view, so a pass or a refusal of another revision is a check again, as
/// the save checks again where its base moved. The repeat of a command that the ledger holds is
/// the exception: it depends on no revision.
pub(crate) async fn checked_of(
    state: &ApiState,
    caller: &auth::Caller,
    zone: &str,
    keyed: bool,
    judged: Judged,
    dry: config::DryRun,
) -> Step {
    let config::DryRun {
        outcome,
        results_owed,
    } = dry;
    let answer = match outcome {
        Ok(config::CheckedChange::Passed { revision, .. })
            if revision != Some(Revision::new(judged.base)) =>
        {
            return Step::Again;
        }
        Err(ref error)
            if judged.moved() && !matches!(error, config::CommandError::AlreadyApplied(_)) =>
        {
            return Step::Again;
        }
        // A change that gives what an admin alone gives is refused as its save refuses it.
        Ok(config::CheckedChange::Passed { grants, .. })
            if !grants.is_empty()
                && crate::routes::Sees::of(caller) == crate::routes::Sees::Coarse =>
        {
            crate::routes::needs_admin(state, caller, &grants).into_response()
        }
        Ok(config::CheckedChange::Passed {
            revision,
            convert: Some(lists),
            ..
        }) => (
            StatusCode::OK,
            Json(ConvertChecked {
                revision,
                unchanged: false,
                command: None,
                zone: zone.to_owned(),
                carried: lists.carried,
                dropped: lists.dropped,
                results_owed,
            }),
        )
            .into_response(),
        // A convert always writes another kind or another source, so its dry run gives its lists
        // and never writes what runs.
        Ok(
            config::CheckedChange::Passed { convert: None, .. }
            | config::CheckedChange::Unchanged { .. },
        ) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The convert could not be checked",
            "the check of the convert gave no keys that go over, or found that it writes what \
                 runs, and a convert does neither",
        )
        .into_response(),
        // The answer of the repeat of a command that the ledger holds, as the save gives it again.
        Err(config::CommandError::AlreadyApplied(applied)) => {
            let landed = Landed {
                revision: applied.revision.value(),
                command: applied.id.to_string(),
            };
            unchanged(state, caller, zone, keyed, landed).await
        }
        Err(
            error @ (config::CommandError::Invalid(_)
            | config::CommandError::Frozen(_)
            | config::CommandError::ZoneState(_)
            | config::CommandError::Exists(_)
            | config::CommandError::Missing(_)),
        ) if results_owed => crate::dry_run::owing(caller.told_in(state, &error, convert_refined)),
        Err(error) => caller
            .told_in(state, &error, convert_refined)
            .into_response(),
    };
    Step::Answer(answer)
}

/// The id of the zone after the convert that `asked` names, as the request writes it.
pub(crate) fn arrives_at(id: &zone::ZoneId, asked: &ConvertZone) -> String {
    asked.id.clone().unwrap_or_else(|| id.as_str().to_owned())
}

/// What a convert of a zone makes, checked against the view: the kind and source after it, the new
/// id where it moves, and the text of its new `records.zone`.
struct Planned {
    target: config::Target,
    to: Option<zone::ZoneId>,
    records: Option<String>,
}

/// The kind and source of a zone before a convert, as the old `zone.toml` of the record says.
type Before = config::ConvertSource;

/// The payload of the convert that `asked` makes of zone `id`, against `snapshot`, the view of the
/// revision that it is applied on, or why there is none. It refuses in this order: a zone that the
/// view does not hold, unless the old `zone.toml` of the record names a kind that takes no convert,
/// such as the local root, which the set keeps outside its zones; a catalog zone of the view; a
/// record of the revision that does not read; a kind that takes no convert by the old `zone.toml`
/// of the record ([`config::convert_source`]), as the applier judges it, so a secondary catalog or
/// a member of one is never answered as a secondary; then the checks of [`planned`]. So a record
/// that does not read never hides the `409 zone-kind` of a catalog zone. That is the order of the
/// applier wherever the view and its record agree. The applier reads the record first, so for a
/// zone that the view does not hold and a record that does not read it answers 422 where this
/// answers 404.
pub(crate) async fn built_on(
    state: &ApiState,
    caller: &auth::Caller,
    asked: &ConvertZone,
    id: &zone::ZoneId,
    snapshot: &settings::Snapshot,
    deadline: tokio::time::Instant,
) -> Built {
    let to_stub = asked.kind == NewZoneKind::Stub;
    let Some(apex) = apex_of(snapshot, id) else {
        // The local root of the view takes no convert, whatever the read of its record gives.
        if crate::zone_local_root::is_local_root(snapshot, id) {
            let mut meta = toml::Table::new();
            meta.insert(
                String::from("kind"),
                toml::Value::String(String::from(settings::zones::LOCAL_ROOT)),
            );
            if let Err(config::NoPair(words)) = config::convert_source(id, &meta, to_stub) {
                return Built::Refused(kind_refused(words));
            }
        }
        // A kind outside the zones of the view, such as the local root, is still the kind of a
        // zone: its refusal comes before the answer that no zone is there. Any read that fails
        // leaves that answer.
        if let Ok(Some(meta)) =
            old_meta(state, caller, id, snapshot.revision.value(), deadline).await
            && let Err(config::NoPair(words)) = config::convert_source(id, &meta, to_stub)
        {
            return Built::Refused(kind_refused(words));
        }
        return Built::Refused(Problem::not_found(format!("no zone {id}")));
    };
    // A catalog zone has no pair of a convert: the server builds its records. Before the record is
    // read, so a record that does not read never hides it.
    if crate::zone_catalog::is_catalog(snapshot, id) {
        return Built::Refused(kind_refused(crate::zone_catalog::kind_words(id)));
    }
    let files = match files_of(state, caller, id, snapshot.revision.value(), deadline).await {
        Ok(files) => files,
        Err(built) => return built,
    };
    let meta = match old_meta(state, caller, id, snapshot.revision.value(), deadline).await {
        Ok(Some(meta)) => meta,
        // The record holds no such zone, as the applier answers.
        Ok(None) => return Built::Refused(Problem::not_found(format!("no zone {id}"))),
        Err(built) => return built,
    };
    let before = match config::convert_source(id, &meta, to_stub) {
        Ok(before) => before,
        Err(config::NoPair(words)) => return Built::Refused(kind_refused(words)),
    };
    // A secondary that the view serves with no SOA holds no copy yet.
    let unloaded = snapshot
        .zones
        .iter()
        .find(|zone| zone.id() == id)
        .is_some_and(|zone| zone.held_soa().is_none());
    let now = std::time::SystemTime::now();
    let view = View {
        before,
        apex: &apex,
        unloaded,
    };
    let hide = !caller.covers(Needs::view(tadoru_core::rights::Section::Resolver));
    match planned(asked, id, &view, snapshot, (now, hide)) {
        Ok(Planned {
            target,
            to,
            records,
        }) => Built::Payload(config::Payload::ConvertZone(config::ConvertZone {
            zone: id.clone(),
            to,
            target,
            records,
            files,
        })),
        Err(problem) => {
            let full = planned(asked, id, &view, snapshot, (now, false)).err();
            match full.filter(|full| hide && full.detail != problem.detail) {
                Some(full) => Built::Withheld(problem, full.detail),
                None => Built::Refused(problem),
            }
        }
    }
}

/// The `409 zone-kind` of a convert into the local root, with the setting `kind`.
fn to_local_root() -> Problem {
    kind_refused(String::from(
        "a convert makes a primary, a stub or a secondary, and no zone turns into the local root, \
         a copy of the root zone for the walk of this server. Make the local root with POST \
         /api/zones",
    ))
}

/// The `409 zone-kind` of a convert, with `words` and the setting `kind`.
fn kind_refused(words: String) -> Problem {
    Problem {
        setting: Some(String::from("kind")),
        ..Problem::new(
            StatusCode::CONFLICT,
            "zone-kind",
            crate::zone_kind::TITLE,
            words,
        )
    }
}

/// What the view and the record say of the zone of a convert: its kind and source before it, by
/// the old `zone.toml` of the record; its apex; and whether it serves a secondary with no copy.
struct View<'a> {
    before: Before,
    apex: &'a dns_proto::Name<'static>,
    unloaded: bool,
}

/// The convert that `asked` makes of zone `id`, which `view` says is `before` at its apex, or the
/// refusal, in this order: the keys of the body, their bounds, their names and the new id; the
/// keys of a primary on a secondary made a primary, whose records come from its copy; the same
/// kind and source; a secondary with no copy made a primary; a new id that a zone holds; and a
/// refusal of the defaults. The first serial of a new primary is the step of its scheme from 0 at
/// `now`.
fn planned(
    asked: &ConvertZone,
    id: &zone::ZoneId,
    view: &View<'_>,
    snapshot: &settings::Snapshot,
    (now, hide): (std::time::SystemTime, bool),
) -> Result<Planned, Problem> {
    let (before, apex) = (view.before, view.apex);
    let unusable = |key: &str, detail: String| Problem {
        setting: Some(key.to_owned()),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-zone",
            "That is not a zone this server can make",
            detail,
        )
    };
    let keys = KindKeys {
        kind: asked.kind,
        name_server: asked.name_server.as_deref(),
        addresses: asked.addresses.as_deref(),
        primaries: asked.primaries.as_deref(),
        servers: asked.servers.as_deref(),
        serial: asked.serial,
        member_names: crate::zone_changes::Sent::Absent,
        max_members: crate::zone_changes::Sent::Absent,
    };
    // The server builds the records of a catalog zone, so no zone turns into one. Checked before
    // the keys, so a convert to a catalog with a key of another kind hears the same.
    let to_catalog = || {
        unusable(
            "kind",
            String::from(
                "a convert makes a primary, a stub or a secondary, and no zone turns into a \
                 catalog zone, whose records the server builds. Make a catalog zone with POST \
                 /api/zones",
            ),
        )
    };
    if asked.kind == NewZoneKind::Catalog {
        return Err(to_catalog());
    }
    // A local root is a kind with no pair of a convert: it holds a copy of the root zone that no
    // zone of an operator holds. Checked before the keys too.
    if asked.kind == NewZoneKind::LocalRoot {
        return Err(to_local_root());
    }
    // A secondary catalog zone is made whole with its scope, so no zone turns into one either.
    let to_secondary_catalog = || {
        unusable(
            "kind",
            String::from(
                "a convert makes a primary, a stub or a secondary, and no zone turns into a \
                 secondary catalog zone, which makes its members under its member_names. Make a \
                 secondary catalog zone with POST /api/zones",
            ),
        )
    };
    if asked.kind == NewZoneKind::SecondaryCatalog {
        return Err(to_secondary_catalog());
    }
    let made = keys
        .made()
        .map_err(|refusal| unusable(refusal.key, refusal.words))?;
    if let Some(bound) = bound_of(made) {
        return Err(unusable(bound.key(), bound.words()));
    }
    let name_server = match asked.name_server.as_deref() {
        None => None,
        Some(text) => {
            Some(name_of("the name server ", text).map_err(|why| unusable("name_server", why))?)
        }
    };
    if let Made::Static(servers) = made {
        for server in servers {
            name_of("the server ", &server.name).map_err(|why| unusable("servers", why))?;
        }
    }
    let to =
        match asked.id.as_deref() {
            None => None,
            Some(text) => Some(zone::ZoneId::new(text).map_err(|why| {
                unusable("id", format!("{text:?} is not the id of a zone: {why}"))
            })?),
        };
    let (target, kind) = match made {
        Made::Catalog => return Err(to_catalog()),
        Made::LocalRoot(_) => return Err(to_local_root()),
        Made::SecondaryCatalog { .. } => return Err(to_secondary_catalog()),
        Made::Secondary(primaries) => (
            config::Target::Secondary {
                primaries: primaries.to_vec(),
            },
            Before::Secondary,
        ),
        Made::Primary { .. } => (
            config::Target::Primary {
                serial: asked.serial.map(Into::into),
            },
            Before::Primary,
        ),
        Made::Static(_) => (config::Target::StaticStub, Before::StaticStub),
        Made::Learned(primaries) => (
            config::Target::LearnedStub {
                primaries: primaries.to_vec(),
            },
            Before::LearnedStub,
        ),
    };
    // A secondary made a primary takes its records from its copy, so the keys that make the
    // records of a new primary have nothing to make.
    let promoted = before == Before::Secondary && kind == Before::Primary;
    if promoted {
        let key = [
            ("name_server", asked.name_server.is_some()),
            ("addresses", asked.addresses.is_some()),
        ]
        .into_iter()
        .find_map(|(key, there)| there.then_some(key));
        if let Some(key) = key {
            return Err(unusable(
                key,
                format!(
                    "a primary made of a secondary takes its records from the copy, so {key} has \
                     nothing to make. Leave it out"
                ),
            ));
        }
    }
    if kind == before {
        let detail = match before {
            Before::Secondary => format!(
                "zone {id} is a secondary zone already. Change its primaries with PATCH \
                 /api/zones/{id}, and a move to a new id alone is no convert"
            ),
            _ => {
                let words = match before {
                    Before::Primary => "a primary",
                    Before::StaticStub => "a static stub",
                    _ => "a learned stub",
                };
                format!(
                    "zone {id} is {words} already. A convert changes the kind of a zone or the \
                     source of a stub, and a move to a new id alone is no convert"
                )
            }
        };
        return Err(Problem {
            setting: Some(String::from("kind")),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "same-kind",
                "The zone is of that kind already",
                detail,
            )
        });
    }
    // Without a copy no other way out helps, so this comes before the new id.
    if promoted && view.unloaded {
        return Err(Problem::new(
            StatusCode::CONFLICT,
            "zone-unloaded",
            crate::problem::UNLOADED_TITLE,
            format!(
                "zone {id} is a secondary zone that holds no copy yet, so there are no records to \
                 make a primary of. Wait for its first transfer, or delete it and make a primary"
            ),
        ));
    }
    // An id equal to the id of the path names no move. A race with another writer is decided
    // under the lock.
    if let Some(to) = to.as_ref().filter(|to| *to != id)
        && crate::zone_changes::held_id(snapshot, to)
    {
        return Err(Problem {
            setting: Some(String::from("id")),
            ..zone_exists(to.as_str())
        });
    }
    let records = match made {
        Made::Primary { .. } if promoted => None,
        Made::Primary { addresses } => Some(
            snapshot
                .server
                .zone_defaults()
                .new_zone_text(
                    apex,
                    name_server.as_ref(),
                    addresses,
                    asked.serial.map(Into::into),
                    now,
                )
                .map_err(
                    |error| match hide && error.reads_defaults(name_server.is_some()) {
                        true => crate::zone_changes::defaults_withheld(),
                        false => new_zone_refused(&error),
                    },
                )?,
        ),
        Made::Static(servers) => {
            Some(static_records(snapshot, apex, servers).map_err(|why| unusable("servers", why))?)
        }
        Made::Learned(_)
        | Made::Catalog
        | Made::Secondary(_)
        | Made::LocalRoot(_)
        | Made::SecondaryCatalog { .. } => None,
    };
    Ok(Planned {
        target,
        to,
        records,
    })
}

/// The apex of zone `id` in `snapshot`, or `None` where it holds no zone of an operator, a
/// secondary among them, and no stub of that id.
fn apex_of(snapshot: &settings::Snapshot, id: &zone::ZoneId) -> Option<dns_proto::Name<'static>> {
    if let Some(zone) = snapshot
        .zones
        .iter()
        .find(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id)
    {
        return Some(zone.apex().clone());
    }
    let stub = snapshot.stubs.iter().find(|stub| stub.id() == id)?;
    Some(stub.apex().clone())
}

/// The payload of a convert, or why there is none: a refusal that a key records, or an answer that
/// records nothing.
pub(crate) enum Built {
    Payload(config::Payload),
    Refused(Problem),
    /// A refusal of the defaults that the caller cannot view, and the words that the ledger keeps.
    Withheld(Problem, String),
    Answer(axum::response::Response),
}

/// Each file of the directory of zone `id` that the record of revision `base` holds. A record of
/// `base` that is not there, or that does not decode, is the refusal of a configuration that does
/// not read, which a key records. A store that fails is the 500 `storage`, and one that does not
/// answer by `deadline` is the 503 `out-of-time`. Neither records anything.
async fn files_of(
    state: &ApiState,
    caller: &auth::Caller,
    id: &zone::ZoneId,
    base: u64,
    deadline: tokio::time::Instant,
) -> Result<Vec<PathBuf>, Built> {
    let directory = FilePath::new(zone_store::zones::DIR).join(id.as_str());
    match crate::zone_changes::recorded_files(state, base, deadline).await {
        Ok(Ok(Some(paths))) => Ok(paths
            .into_iter()
            .filter(|path| path.starts_with(&directory))
            .collect()),
        Ok(Ok(None)) => Err(Built::Refused(unread_record(state, id, "has none"))),
        Ok(Err(error @ config::CommandError::Storage(_))) => Err(Built::Answer(
            crate::zone_changes::unlisted(&caller.reason(&error)),
        )),
        Ok(Err(error)) => Err(Built::Refused(unread_record(
            state,
            id,
            &format!("does not read ({error})"),
        ))),
        Err(answer) => Err(Built::Answer(answer)),
    }
}

/// The old `zone.toml` of zone `id` in the record of revision `base`, read on a blocking thread by
/// `deadline`, as the applier reads it: `None` where the record names none. A text that does not
/// read, or whose `kind` is not a text, is the refusal of a record that does not read. A read of
/// the store that fails, that runs out of time, or whose task ends without an answer is its own
/// answer.
async fn old_meta(
    state: &ApiState,
    caller: &auth::Caller,
    id: &zone::ZoneId,
    base: u64,
    deadline: tokio::time::Instant,
) -> Result<Option<toml::Table>, Built> {
    let read = |bytes: Vec<u8>| -> Result<toml::Table, Built> {
        let refused = |why: String| {
            Built::Refused(unread_record(
                state,
                id,
                &format!("holds a zone.toml that does not read ({why})"),
            ))
        };
        let text = String::from_utf8(bytes).map_err(|error| refused(error.to_string()))?;
        let table: toml::Table = text
            .parse()
            .map_err(|error: toml::de::Error| refused(error.message().to_owned()))?;
        match table.get("kind") {
            None | Some(toml::Value::String(_)) => Ok(table),
            Some(_) => Err(refused(String::from("its kind is not a text"))),
        }
    };
    #[cfg(all(test, debug_assertions))]
    if let Some(text) = secondary_tests::planted(id) {
        return read(text.into_bytes()).map(Some);
    }
    let config = Arc::clone(&state.config);
    let path = FilePath::new(zone_store::zones::DIR)
        .join(id.as_str())
        .join(settings::zones::META);
    let reading = tokio::task::spawn_blocking(move || config.file_of(Revision::new(base), &path));
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(Ok(Some(bytes)))) => read(bytes).map(Some),
        Ok(Ok(Ok(None))) => Ok(None),
        Ok(Ok(Err(error @ config::CommandError::Storage(_)))) => Err(Built::Answer(
            crate::zone_changes::unlisted(&caller.reason(&error)),
        )),
        Ok(Ok(Err(error))) => Err(Built::Refused(unread_record(
            state,
            id,
            &format!("does not read ({error})"),
        ))),
        Ok(Err(error)) => Err(Built::Answer(crate::zone_changes::unlisted(
            &crate::problem::ended(&error).to_string(),
        ))),
        Err(_) => Err(Built::Answer(crate::routes::out_of_time().into_response())),
    }
}

/// The refusal of a convert of zone `id` where the record of the running revision `why`: a
/// configuration that does not read, as the applier refuses it, with its file, its setting and its
/// words. It names no thaw.
fn unread_record(state: &ApiState, id: &zone::ZoneId, why: &str) -> Problem {
    let file = state
        .config
        .roots()
        .config
        .path
        .join(zone_store::zones::DIR)
        .join(id.as_str());
    Problem {
        file: Some(file.display().to_string()),
        setting: Some(String::from("zones")),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-configuration",
            "The configuration would not be valid",
            format!(
                "the record of the running revision {why}, so nothing says what the zone is. Roll \
                 back to a revision that verifies, or restore from a backup"
            ),
        )
    }
}

/// The answers of the applier that a convert gives in its own words: no zone of the id, and a new
/// id that a zone holds. The file of each is the directory of the zone, so its last part is the id.
pub(crate) fn convert_refined(error: &config::CommandError) -> Option<Problem> {
    let id = |file: &FilePath| {
        file.file_name()
            .and_then(|name| name.to_str())
            .map_or_else(|| file.display().to_string(), str::to_owned)
    };
    match error {
        config::CommandError::Missing(inner) => {
            Some(Problem::not_found(format!("no zone {}", id(&inner.file))))
        }
        config::CommandError::Exists(inner) => Some(Problem {
            setting: Some(String::from("id")),
            ..zone_exists(&id(&inner.file))
        }),
        _ => None,
    }
}

/// The words of the audit row of a refused convert, as the applier writes them for one that runs.
pub(crate) fn summary(id: &zone::ZoneId, asked: &ConvertZone) -> String {
    let kind = match (asked.kind, &asked.primaries, &asked.servers) {
        (NewZoneKind::Primary, ..) => "a primary",
        (NewZoneKind::Stub, Some(_), None) => "a learned stub",
        (NewZoneKind::Stub, None, Some(_)) => "a static stub",
        (NewZoneKind::Stub, ..) => "a stub",
        (NewZoneKind::Catalog, ..) => "a catalog zone",
        (NewZoneKind::Secondary, ..) => "a secondary zone",
        (NewZoneKind::LocalRoot, ..) => "the local root",
        (NewZoneKind::SecondaryCatalog, ..) => "a secondary catalog zone",
    };
    match asked.id.as_deref().filter(|to| *to != id.as_str()) {
        Some(to) => format!("convert zone {id} into {kind} at the id {to}"),
        None => format!("convert zone {id} into {kind}"),
    }
}

/// What names the command of a convert: the request in a canonical text with a form number, each
/// field on its own line with its length first, as for a new zone. It holds the id of the path, the
/// kind, and each key that is there, an empty list and the new id included, so a valid and an
/// invalid body under one key are never one command. The text of the defaults is not in it,
/// because its serial can come from the clock. Each address is in its standard form.
pub(crate) fn convert_identity(id: &zone::ZoneId, asked: &ConvertZone) -> config::Payload {
    fn field(text: &mut String, key: &str, value: &str) {
        text.push_str(&format!("{key} {} {value}\n", value.len()));
    }
    fn count(text: &mut String, key: &str, list: Option<usize>) {
        match list {
            Some(length) => text.push_str(&format!("{key} {length}\n")),
            None => text.push_str(&format!("no {key}\n")),
        }
    }
    let mut text = String::from("tadoru convert zone, form 1\n");
    field(&mut text, "zone", id.as_str());
    text.push_str(match asked.kind {
        NewZoneKind::Primary => "kind primary\n",
        NewZoneKind::Stub => "kind stub\n",
        NewZoneKind::Catalog => "kind catalog\n",
        NewZoneKind::Secondary => "kind secondary\n",
        NewZoneKind::LocalRoot => "kind local_root\n",
        NewZoneKind::SecondaryCatalog => "kind secondary_catalog\n",
    });
    match asked.name_server.as_deref() {
        Some(server) => field(&mut text, "name_server", server),
        None => text.push_str("no name_server\n"),
    }
    count(
        &mut text,
        "addresses",
        asked.addresses.as_ref().map(Vec::len),
    );
    for address in asked.addresses.iter().flatten() {
        field(&mut text, "address", &address.to_string());
    }
    count(
        &mut text,
        "primaries",
        asked.primaries.as_ref().map(Vec::len),
    );
    for primary in asked.primaries.iter().flatten() {
        field(&mut text, "primary", primary);
    }
    count(&mut text, "servers", asked.servers.as_ref().map(Vec::len));
    for server in asked.servers.iter().flatten() {
        field(&mut text, "server", &server.name);
        count(&mut text, "server_addresses", Some(server.addresses.len()));
        for address in &server.addresses {
            field(&mut text, "server_address", &address.to_string());
        }
    }
    match asked.serial {
        Some(scheme) => field(
            &mut text,
            "serial",
            settings::zone_defaults::serial_word(scheme.into()),
        ),
        None => text.push_str("no serial\n"),
    }
    match asked.id.as_deref() {
        Some(to) => field(&mut text, "id", to),
        None => text.push_str("no id\n"),
    }
    config::Payload::CreateFile {
        path: PathBuf::from(zone_store::zones::DIR),
        content: text,
    }
}

/// What the write path answers for a change that landed: its revision and its command.
#[derive(serde::Deserialize)]
pub(crate) struct Landed {
    revision: u64,
    command: String,
}

/// `answer` as a convert gives it. The write path answers a change that landed, and the repeat of
/// one, with its revision and its command. The convert adds the id of the zone after it, `zone`,
/// and the lists from the record of the command, so its first answer and each repeat give the same
/// lists. Every other answer goes out as it is.
async fn converted(
    state: &ApiState,
    caller: &auth::Caller,
    zone: &str,
    keyed: bool,
    answer: axum::response::Response,
) -> axum::response::Response {
    if answer.status() != StatusCode::OK {
        return answer;
    }
    let landed = match landed_of(answer).await {
        Ok(landed) => landed,
        Err(problem) => return problem.into_response(),
    };
    match lists_of(state, caller, &landed, zone, keyed).await {
        Ok(lists) => (
            StatusCode::OK,
            Json(Converted {
                revision: Revision::new(landed.revision),
                command: landed.command,
                zone: zone.to_owned(),
                carried: lists.carried,
                dropped: lists.dropped,
            }),
        )
            .into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The revision and the command of `answer`, the answer of the write path to a change that landed.
pub(crate) async fn landed_of(answer: axum::response::Response) -> Result<Landed, Problem> {
    let unread = |why: String| {
        Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The answer of the convert could not be read",
            format!(
                "the convert landed, and its answer does not say its revision and its command \
                 ({why}). Read the zones and the revisions to see where it stands"
            ),
        )
    };
    let bytes = axum::body::to_bytes(answer.into_body(), ANSWER_BYTES)
        .await
        .map_err(|error| unread(error.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|error| unread(error.to_string()))
}

/// The lists of the convert `landed`, from the record of its command, read on a blocking thread in
/// a budget of their own ([`LISTS_READ`]). A read that fails, or a record that keeps no lists, is a
/// 500 that names the revision and the command, which landed. Where the request had a key,
/// `keyed`, the same key again reads them. Without one, the words point at the zone and the
/// revisions.
pub(crate) async fn lists_of(
    state: &ApiState,
    caller: &auth::Caller,
    landed: &Landed,
    zone: &str,
    keyed: bool,
) -> Result<config::ConvertLists, Problem> {
    let unrecorded = |why: &str| {
        let way_out = match keyed {
            true => String::from("Send it again with the same Idempotency-Key to read them"),
            false => format!(
                "Read GET /api/zones/{zone} for the zone, and /api/revisions for command {}",
                landed.command
            ),
        };
        Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The lists of the convert could not be read",
            format!(
                "the convert of zone {zone} landed as revision {} under command {}, and the keys \
                 that it carried and dropped could not be read from its record ({why}). {way_out}",
                landed.revision, landed.command
            ),
        )
    };
    let Some(id) = config::CommandId::new(landed.command.clone()) else {
        return Err(unrecorded("its command is no identifier"));
    };
    let config = Arc::clone(&state.config);
    #[cfg(test)]
    let gated = zone == tests::GATED;
    let reading = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        let _gate = gated.then(tests::lists_gate);
        config.command_of(&id)
    });
    match tokio::time::timeout(LISTS_READ, reading).await {
        Ok(Ok(Ok(Some(row)))) => {
            config::convert_lists(&row).ok_or_else(|| unrecorded("the record keeps no lists"))
        }
        Ok(Ok(Ok(None))) => Err(unrecorded("the ledger holds no row of it")),
        Ok(Ok(Err(error))) => Err(unrecorded(&caller.reason(&error))),
        Ok(Err(error)) => Err(unrecorded(&crate::problem::ended(&error).to_string())),
        Err(_) => Err(unrecorded(&format!(
            "the ledger did not answer within {} seconds",
            LISTS_READ.as_secs()
        ))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_convert/tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_convert/check_tests.rs"]
mod check_tests;

#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "zone_convert/secondary_tests.rs"]
pub(crate) mod secondary_tests;
