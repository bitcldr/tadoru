//! What a person does about the change of a key of a zone: the start, the choice of the key that stays, and
//! what no look can prove, below `POST /api/zones/{id}/signing/rollover`.
//!
//! The config manager judges what stands, under its lock, and asks for the right again there. A key that the
//! parent names needs an admin, or the word of the kernel on the socket. Each request sends the mark of what
//! the person saw, so one that comes late changes nothing.
//!
//! This crate alone has the report of the last look. So the route says for which server a person can speak, and
//! whether the look is one of now. It says neither in its answer: a statement gets the same words whether it
//! counts or not, because another answer would tell which servers are there.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use config::{
    CommandError, CommandId, KeyRole, OverrideError, Rests, RestsNow, RolloverStarted,
    RolloverWord, SayRefused, SayRollover, SigningShown, SourcesSeen, StartRefused, StartRollover,
    StartedDs,
};
use dns_proto::Name;
use serde::{Deserialize, Serialize};
use tadoru_core::rights::Level;
use tadoru_core::{SigningLooks, UnixSeconds};
use zone::ZoneId;

use super::DsStateCode;
use super::change::{operator_zone, refusal as key_refusal, without_key_files};
use super::rollover_shown::looked_at;
use crate::guard::{Client, Needs};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::zone_freeze::SentAgain;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The right that each of these routes asks for first. The config manager asks for it again, and for the admin.
const NEED: Needs = Needs::OfZone(Level::Modify);

/// The role of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AskedRole {
    /// The key that signs the keys, in a zone with two keys. The parent zone names it.
    Ksk,
    /// The one key of a zone. The parent zone names it.
    Csk,
    /// The key that signs the records, in a zone with two keys.
    Zsk,
}

impl From<AskedRole> for KeyRole {
    fn from(asked: AskedRole) -> Self {
        match asked {
            AskedRole::Ksk => Self::Ksk,
            AskedRole::Csk => Self::Csk,
            AskedRole::Zsk => Self::Zsk,
        }
    }
}

/// Which key changes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RolloverStartAsked {
    pub role: AskedRole,
    /// The mark `key_file` of `GET` on the signing of the zone. If the zone has another key file by now, nothing
    /// starts.
    pub key_file: String,
}

/// The choice of the key that stays.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RolloverChoiceAsked {
    /// The mark `rollover.seen` of the step that the person saw.
    pub seen: String,
    /// Where this is the choice already, start each wait of the step again and take away what was stated about
    /// it. Without it, such a request changes nothing.
    #[serde(default)]
    pub again: bool,
}

/// What a person states about the step of a key change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RolloverConfirmAsked {
    /// The mark `rollover.seen` of the step that the person saw.
    pub seen: String,
    pub fact: AskedFact,
    /// The address and the port of the server, as in `rollover.facts`. For `server_is_current` alone.
    #[serde(default)]
    #[schema(value_type = Option<String>, nullable = false, example = "192.0.2.53:53")]
    pub server: Option<SocketAddr>,
    /// The person also looked at the name servers that the parent names, as `rollover.facts` asked. For
    /// `parent_names_staying_key` alone, and needed there.
    #[serde(default)]
    #[schema(nullable = false)]
    pub names_servers: Option<bool>,
    /// The apex of the zone, as the person typed it.
    pub confirm: String,
}

/// What a person can state, with the words of `rollover.facts` in the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskedFact {
    /// The silent server `server` has the zone with both keys.
    ServerIsCurrent,
    /// The parent zone names the key that stays, and not the other one.
    ParentNamesStayingKey,
}

/// What a start did. A repeat with the same `Idempotency-Key` gets the same, but for `ds` and `words`
/// once the zone has another key file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverStartedRow {
    /// The key tag of the new key.
    pub tag: u16,
    /// The algorithm of the new key, as in `keys` of the read.
    #[schema(example = "ecdsap256sha256")]
    pub algorithm: String,
    /// The serial of the first version with the new key. Absent where that version was lost. The keys are in
    /// their place then, and the next renewal makes a version with both.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub serial: Option<u32>,
    /// The DS record of the new key. Absent for a ZSK, which has none, and where the zone has another key file
    /// now.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub ds: Option<StartedDsRow>,
    /// What comes next, for a person.
    pub words: String,
    /// Why there is no version yet, for a person.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub problem: Option<String>,
}

/// The DS record of a new key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct StartedDsRow {
    /// The data of the record, as `ds` of the read has it.
    pub record: String,
    /// Always `wait` right after a start: the parent zone must not have the record yet.
    pub state: DsStateCode,
}

/// What the audit keeps of the word of a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct RolloverSaidRow {
    /// The sentence, for a person. Where the choice was made already, it says so, and the audit has no row.
    pub said: String,
}

impl RolloverStartedRow {
    /// The answer for `started`, where `told` gives a reason in the words that the caller can read.
    fn of(started: RolloverStarted, told: impl Fn(String) -> String) -> Self {
        let words = match &started.ds {
            Ok(StartedDs::Later(ds)) => format!(
                "{ds}. If a resolver has the old key as a trust anchor, give it the new key before the last \
                 step"
            ),
            Ok(other) => other.to_string(),
            Err(fault) => told(format!(
                "the key file does not read now, so this answer has no DS record: {fault}"
            )),
        };
        let ds = match started.ds {
            Ok(StartedDs::Later(later)) => Some(StartedDsRow {
                record: later.ds.to_string(),
                state: DsStateCode::Wait,
            }),
            _ => None,
        };
        Self {
            tag: started.tag,
            algorithm: started.algorithm.to_string().to_ascii_lowercase(),
            serial: started.serial,
            ds,
            words,
            problem: started.problem.map(told),
        }
    }
}

/// Start the change of a key: the server makes a new key beside the old one, and no key goes.
///
/// For a KSK and a CSK, both keys sign from the first new version on. The zone goes on to the new key, and a
/// person changes the DS records at the parent zone once `GET` on the signing of the zone says that it is time.
/// The new record is in the answer, and it must not go to the parent zone yet. For a ZSK the server does the
/// rest on its own.
///
/// Send an `Idempotency-Key`: a repeat gets the answer of the first request. A repeat with no key makes no
/// second key either, because the change runs then (`rollover-runs`), or `key_file` is the mark of an earlier key
/// file (`signing-changed`). This route takes no `If-Match`.
///
/// This version cannot sign zones yet, so it refuses each request with `signing-refused`.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
/// A KSK and a CSK need an `admin`, or the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/signing/rollover",
    operation_id = "start_rollover",
    tag = "zones",
    request_body(
        content = RolloverStartAsked,
        example = json!({"role": "csk", "key_file": "0123456789abcdef0123456789abcdef"}),
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers what the first one did"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = RolloverStartedRow,
            description = "The new key is in its place. A key that does not apply is absent, never null",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"tag": 4711, "algorithm": "ecdsap256sha256", "serial": 2026122502, "ds": {"record": "4711 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A", "state": "wait"}, "words": "do not give this DS record to the parent yet. The server waits until each server of the zone showed the new key for 73 hours. It says when it is time. If a resolver has the old key as a trust anchor, give it the new key before the last step"}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, the request sends `If-Match`, or an `Idempotency-Key` that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs, or it is no admin and the key is a KSK or a CSK (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A key of the zone changes already (`rollover-runs`). Or `key_file` is not the mark of the key file of now (`signing-changed`), so read the zone again. Or the zone cannot start (`signing-refused`), and the detail says why: this version cannot sign it, the zone is held, stopped, frozen or not served signed, the first DS wait of its key is not over, it has no key of this role, it has RSA keys, or it has too many records for two keys. Or an earlier change is not at its end, or this one is recorded and goes on (`not-settled`, and the detail says which). Or this change failed (`already-refused`), or nothing says how it ended because the key file does not read (`signing-unknown`): read `GET` on the signing of the zone before you send another one. Or other changes sign zones now (`signing-busy`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed, or reading the credential failed. After a failed store it is not known if the change came, so read `GET` on the signing of the zone"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the change did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn start(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    let request = Request {
        headers,
        local,
        client,
        path,
        body,
    };
    let judge = |_: &auth::Caller, id: &ZoneId, asked: RolloverStartAsked| {
        Ok(StartRollover {
            zone: id.clone(),
            role: asked.role.into(),
            key_file: asked.key_file,
        })
    };
    let Asked {
        caller,
        id,
        body: start,
        command,
        again,
    } = match request.read(&state, Verb::Start, judge).await {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let (own, by) = (command.clone(), caller.by());
    let named = Some((&command, again));
    let done = crate::zone_freeze::run_as(&state, deadline, named, move |config| {
        let signing = config.zones().signing();
        signing.start_rollover(&own, &by, &start)
    });
    match done.await {
        Ok(Ok(started)) => {
            ended(&caller, &id, &command, Verb::Start);
            no_store(RolloverStartedRow::of(started, |why| {
                without_key_files(&id, caller.reason(&why))
            }))
        }
        Ok(Err(error)) => {
            let problem = start_refusal(&state, &caller, (&id, (&command, again)), error);
            refused_in_the_log(&caller, &id, Verb::Start, &problem);
            problem.into_response()
        }
        Err(answer) => answer,
    }
}

/// Choose that the new key stays, and that the change goes on to its end.
///
/// After a cancel each wait starts again, and what was stated about the step before goes. Where this is the
/// choice already, nothing changes and the audit gets no row, unless `again` asks for new waits.
///
/// `seen` is the mark of the step that the person saw. A request with the mark of an earlier step is refused with
/// `signing-changed`, so a second click never starts the waits again.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
/// The change of a KSK or a CSK needs an `admin`, or the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/signing/rollover/finish",
    operation_id = "finish_rollover",
    tag = "zones",
    request_body(
        content = RolloverChoiceAsked,
        example = json!({"seen": "0123456789abcdef0123456789abcdef"}),
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this choice, so sending it again answers what the first one did. Where that goal was chosen already, the server keeps no answer, so a repeat is a new request"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = RolloverSaidRow,
            description = "The choice is kept, or it was made already, and `said` says which",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"said": "This goal is chosen already, so nothing changed."}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, the request sends `If-Match`, or an `Idempotency-Key` that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs, or it is no admin and the key is a KSK or a CSK (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "No key of the zone changes (`no-rollover`). Or `seen` is not the mark of the step of now (`signing-changed`), so read the zone again. Or the choice cannot be made (`signing-refused`), and the detail says why: this version cannot sign zones, the new ZSK signs already, the zone is held or not served signed, or the account made 200 choices and statements for this zone in 24 hours, and the detail says when the next one is possible. Or a change of the name is not at its end (`not-settled`). Or a restore ended this choice, and nothing says if it was kept (`signing-unknown`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed before the server kept anything (`storage`), or reading the credential failed. Or the store failed and the server cannot say if it kept the choice (`outcome-unread`), so read the zone again"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the choice did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn finish(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> Response {
    let request = Request {
        headers,
        local,
        client,
        path,
        body,
    };
    choose(&state, request, Verb::Finish).await
}

/// Choose that the old key stays, and that the new one goes again.
///
/// The server takes the new key away once no resolver needs it. If the parent zone has a DS record of the new key,
/// `GET` on the signing of the zone says what to change there, and when. A person can choose again until the last
/// step, and for a ZSK only until the new key signs. Each other word is as for the choice of the new key.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
/// The change of a KSK or a CSK needs an `admin`, or the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/signing/rollover/cancel",
    operation_id = "cancel_rollover",
    tag = "zones",
    request_body(
        content = RolloverChoiceAsked,
        example = json!({"seen": "0123456789abcdef0123456789abcdef"}),
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this choice, so sending it again answers what the first one did. Where that goal was chosen already, the server keeps no answer, so a repeat is a new request"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = RolloverSaidRow,
            description = "The choice is kept, or it was made already, and `said` says which",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"said": "This goal is chosen already, so nothing changed."}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, the request sends `If-Match`, or an `Idempotency-Key` that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs, or it is no admin and the key is a KSK or a CSK (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "As for the choice of the new key: `no-rollover`, `signing-changed`, `signing-refused`, `not-settled` or `signing-unknown`, and the detail says why. The limit of 200 choices stops only a `cancel` that is chosen already"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed before the server kept anything (`storage`), or reading the credential failed. Or the store failed and the server cannot say if it kept the choice (`outcome-unread`), so read the zone again"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the choice did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn cancel(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> Response {
    let request = Request {
        headers,
        local,
        client,
        path,
        body,
    };
    choose(&state, request, Verb::Cancel).await
}

/// State what the last look could not see: a silent server has the zone with both keys, or the parent zone names
/// the key that stays and no other one.
///
/// Show the person the words of `rollover.facts` first, and let the person type the apex. The statement holds for
/// the step `seen` alone. It ends no wait that a server speaks against.
///
/// A statement about a server counts only for one that was silent in a look of this step, that the server still
/// asks, and that the account can view. The answer is the same for each address, so it does not say whether the
/// statement counts. The next look shows what is still missing. A statement needs a look of now. If the servers of
/// the zone are other ones by now, if the server started again, or if the parent statement has another
/// `names_servers` than `rollover.facts` asks for now, the answer is `signing-changed`.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
/// The change of a KSK or a CSK, and each statement about the parent zone, need an `admin`, or the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/signing/rollover/confirm",
    operation_id = "confirm_rollover",
    tag = "zones",
    request_body(
        content = RolloverConfirmAsked,
        example = json!({"seen": "0123456789abcdef0123456789abcdef", "fact": "server_is_current", "server": "192.0.2.53:53", "confirm": "example.org."}),
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this statement, so sending it again answers what the first one did"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = RolloverSaidRow,
            description = "The statement is in the audit. It does not say that the statement counts",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"said": "a person stated that the server 192.0.2.53:53 serves the version of the step. It counts only for a server that was silent in a look of this step. The next look shows what is still missing"}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, `confirm` is not the apex, `server` or `names_servers` is missing or is there with the other fact, the port is 0, the address is of one link alone, the request sends `If-Match`, or an `Idempotency-Key` that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs, or it is no admin and the statement needs one (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "No key of the zone changes (`no-rollover`). Or this is not what stands now (`signing-changed`): `seen` is of an earlier step, the servers can be other ones, or there is no look of now. Read the zone again, and look at its servers again. Or nothing can be stated (`signing-refused`), and the detail says why: this version cannot sign zones, no goal is chosen yet, no version has the new keys, the change is one of a ZSK and the statement is about the parent zone, the zone is held or not served signed, or the account made 200 choices and statements for this zone in 24 hours, and the detail says when the next one is possible. Or a change of the name is not at its end (`not-settled`). Or a restore ended this statement, and nothing says if it was kept (`signing-unknown`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed before the server kept anything (`storage`), the signing of the zone was not read (`signing-unread`), or reading the credential failed. Or the store failed and the server cannot say if it kept the statement (`outcome-unread`), so read the zone again"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, a change holds the zones (`signing-busy`), the statement did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn confirm(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    let request = Request {
        headers,
        local,
        client,
        path,
        body,
    };
    let judge = |caller: &auth::Caller, id: &ZoneId, asked: RolloverConfirmAsked| {
        Ok((stated(&state, caller, id, &asked)?, asked.seen))
    };
    let asked = match request.read(&state, Verb::Confirm, judge).await {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let (caller, id, (stated, seen)) = (&asked.caller, &asked.id, &asked.body);
    let say = SayRollover {
        zone: id.clone(),
        seen: seen.clone(),
        word: stated.word(),
    };
    // Where no zone is signed, the config manager says so and nothing of a look is read.
    if !settings::zones::signing_is_open() {
        return said(&state, deadline, Verb::Confirm, &asked, say, None).await;
    }
    // A repeat waits for no place to read, because its answer is there already.
    if asked.again == SentAgain::ByKey
        && let Some(answer) = answered_before(&state, deadline, &asked, &say).await
    {
        return answer;
    }
    let read = |config: &config::ConfigManager, id: &ZoneId, gate, until| {
        config.zones().signing().shown(id, gate, Some(until))
    };
    let shown = match super::shown_to(&state, caller, id, read).await {
        Ok(shown) => shown,
        Err(refused) => {
            // The read of the signing says why in its answer. Here is its status alone.
            refused_as(caller, id, Verb::Confirm, refused.status().as_str());
            return refused;
        }
    };
    let judge: Judge = {
        let (state, caller, id) = (state.clone(), caller.clone(), id.clone());
        let (seen, stated) = (seen.clone(), *stated);
        Box::new(move |looks| {
            let now = UnixSeconds::new(now_seconds());
            rests_on(&state, &caller, (&id, &shown), (&seen, stated), looks, now)
        })
    };
    said(&state, deadline, Verb::Confirm, &asked, say, Some(judge)).await
}

/// What a statement rests on, by the report that the config manager holds still.
type Judge = Box<dyn Fn(&SigningLooks) -> Option<Rests> + Send>;

/// The answer of the request that `asked` repeats, or `None` where the audit has none yet.
async fn answered_before<T>(
    state: &ApiState,
    deadline: tokio::time::Instant,
    asked: &Asked<T>,
    say: &SayRollover,
) -> Option<Response> {
    let (caller, id) = (&asked.caller, &asked.id);
    let (own, actor, by) = (asked.command.clone(), caller.id.clone(), caller.by());
    let say = say.clone();
    let done = in_ledger(state, deadline, move |config| {
        let signing = config.zones().signing();
        signing.answer_about_rollover(&own, (&actor, &by), &say)
    });
    match done.await {
        Ok(Ok(None)) => None,
        Ok(Ok(Some(answer))) => Some(told(state, asked, Verb::Confirm, Ok(answer))),
        Ok(Err(error)) => Some(told(state, asked, Verb::Confirm, Err(error))),
        Err(answer) => {
            refused_as(caller, id, Verb::Confirm, answer.status().as_str());
            Some(answer)
        }
    }
}

/// Run `read`, which changes nothing, with a place among the changes that wait. One with no time left is a read
/// that did not end, so no answer says that a change can still land.
async fn in_ledger<T: Send + 'static>(
    state: &ApiState,
    deadline: tokio::time::Instant,
    read: impl FnOnce(&config::ConfigManager) -> T + Send + 'static,
) -> Result<T, Response> {
    let Ok(place) = Arc::clone(&state.writing).try_acquire_owned() else {
        return Err(crate::routes::too_many_changes().into_response());
    };
    let config = Arc::clone(&state.config);
    let reading = tokio::task::spawn_blocking(move || {
        let _place = place;
        read(&config)
    });
    match tokio::time::timeout_at(deadline, reading).await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(error)) => Err(Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The signing was not read",
            crate::problem::ended(&error).to_string(),
        )
        .into_response()),
        Err(_) => Err(super::busy()),
    }
}

/// What a request asks for, in the log and in the name of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Start,
    Finish,
    Cancel,
    Confirm,
}

impl Verb {
    const fn word(self) -> &'static str {
        match self {
            Self::Start => "rollover-start",
            Self::Finish => "rollover-finish",
            Self::Cancel => "rollover-cancel",
            Self::Confirm => "rollover-confirm",
        }
    }
}

/// One request, as it came.
struct Request {
    headers: HeaderMap,
    local: auth::FromSocket,
    client: Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
}

/// A request that holds together, from a caller with the right.
struct Asked<T> {
    caller: auth::Caller,
    id: ZoneId,
    body: T,
    command: CommandId,
    again: SentAgain,
}

impl Request {
    /// What the request asks for. The right comes first, then the zone, and then the body with `judge`.
    async fn read<T: serde::de::DeserializeOwned + std::fmt::Debug, U>(
        self,
        state: &ApiState,
        verb: Verb,
        judge: impl FnOnce(&auth::Caller, &ZoneId, T) -> Result<U, Problem>,
    ) -> Result<Asked<U>, Problem> {
        let (headers, local) = (&self.headers, self.local);
        let caller = auth::writer_or_socket(state, headers, local, self.client, NEED, now_seconds);
        let caller = caller.await?;
        let id = crate::zones::zone_for(state, &caller, self.path, NEED)?;
        let read = || {
            operator_zone(state, &caller, &id)?;
            if headers.contains_key(header::IF_MATCH) {
                return Err(Problem::bad_request(
                    "this route takes no If-Match, because the mark in the body says what you saw. Send \
                     the request without it",
                ));
            }
            let asked: T = crate::problem::placed_json_of(headers, &self.body)?;
            let (command, again) = command_of(headers, &caller, &id, (verb, &asked))?;
            Ok((judge(&caller, &id, asked)?, command, again))
        };
        match read() {
            Ok((body, command, again)) => Ok(Asked {
                caller,
                id,
                body,
                command,
                again,
            }),
            Err(problem) => {
                refused_in_the_log(&caller, &id, verb, &problem);
                Err(problem)
            }
        }
    }
}

/// The command of a request: the one that its key names with the caller, the zone and the whole body, else one
/// of its own.
fn command_of(
    headers: &HeaderMap,
    caller: &auth::Caller,
    id: &ZoneId,
    (verb, asked): (Verb, &impl std::fmt::Debug),
) -> Result<(CommandId, SentAgain), Problem> {
    let identity = config::Payload::CreateFile {
        path: std::path::Path::new(zone_store::zones::DIR).join(id.as_str()),
        content: format!("tadoru zone signing {}, form 1\n{asked:?}\n", verb.word()),
    };
    Ok(match crate::routes::keyed_id(headers, &identity, caller)? {
        Some(command) => (command, SentAgain::ByKey),
        None => (
            crate::zone_freeze::own_command(verb.word(), id)?,
            SentAgain::IsNew,
        ),
    })
}

/// [`finish`] and [`cancel`].
async fn choose(state: &ApiState, request: Request, verb: Verb) -> Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    let judge = |_: &auth::Caller, id: &ZoneId, asked: RolloverChoiceAsked| {
        let again = asked.again;
        Ok(SayRollover {
            zone: id.clone(),
            seen: asked.seen,
            word: match verb {
                Verb::Cancel => RolloverWord::Cancel { again },
                _ => RolloverWord::Finish { again },
            },
        })
    };
    match request.read(state, verb, judge).await {
        Ok(asked) => said(state, deadline, verb, &asked, asked.body.clone(), None).await,
        Err(problem) => problem.into_response(),
    }
}

/// Give `say` to the config manager as the command of `asked`, and answer with what it kept. A statement rests on
/// what `judge` says.
async fn said<T>(
    state: &ApiState,
    deadline: tokio::time::Instant,
    verb: Verb,
    asked: &Asked<T>,
    say: SayRollover,
    judge: Option<Judge>,
) -> Response {
    let (caller, command, looks) = (&asked.caller, &asked.command, state.signing_looks.clone());
    let (own, actor, by) = (command.clone(), caller.id.clone(), caller.by());
    let named = Some((command, asked.again));
    let done = crate::zone_freeze::run_as(state, deadline, named, move |config| {
        let signing = config.zones().signing();
        let rests = judge.as_ref().zip(looks.as_ref());
        let rests = rests.map(|(judge, report)| RestsNow { report, judge });
        signing.say_of_rollover(&own, (&actor, &by), &say, rests)
    });
    match done.await {
        Ok(done) => told(state, asked, verb, done),
        Err(answer) => answer,
    }
}

/// The answer of `done`, with its line in the log.
fn told<T>(
    state: &ApiState,
    asked: &Asked<T>,
    verb: Verb,
    done: Result<String, SayRefused>,
) -> Response {
    let (caller, id) = (&asked.caller, &asked.id);
    match done {
        Ok(said) => {
            ended(caller, id, &asked.command, verb);
            no_store(RolloverSaidRow { said })
        }
        Err(error) => {
            let problem = said_refusal(state, caller, id, error);
            refused_in_the_log(caller, id, verb, &problem);
            problem.into_response()
        }
    }
}

fn no_store(answer: impl Serialize) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
}

fn ended(caller: &auth::Caller, id: &ZoneId, command: &CommandId, verb: Verb) {
    tracing::info!(
        actor = caller.id.as_str(),
        zone = id.as_str(),
        command = command.as_str(),
        request = verb.word(),
        "a request about the change of a key of a zone ended"
    );
}

/// The line of a refusal. It has nothing of the body.
fn refused_in_the_log(caller: &auth::Caller, id: &ZoneId, verb: Verb, problem: &Problem) {
    refused_as(caller, id, verb, &problem.kind);
}

fn refused_as(caller: &auth::Caller, id: &ZoneId, verb: Verb, kind: &str) {
    tracing::info!(
        actor = caller.id.as_str(),
        zone = id.as_str(),
        request = verb.word(),
        problem = kind,
        "a request about the change of a key of a zone was refused"
    );
}

/// What a person states, once the request holds together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stated {
    Server(SocketAddr),
    Parent { names_servers: bool },
}

impl Stated {
    /// The word for the config manager.
    const fn word(self) -> RolloverWord {
        match self {
            Self::Server(at) => RolloverWord::ServerIsCurrent { at },
            Self::Parent { names_servers } => {
                RolloverWord::ParentNamesStayingKeyAlone { names_servers }
            }
        }
    }
}

/// What `asked` states, where its fields fit each other and the person typed the apex of the zone `id`.
fn stated(
    state: &ApiState,
    caller: &auth::Caller,
    id: &ZoneId,
    asked: &RolloverConfirmAsked,
) -> Result<Stated, Problem> {
    let view = crate::zones::seen_by(state, caller, id)?;
    let apex = config::apex_in(&view.snapshot, id).ok_or_else(|| crate::zones::absent(id))?;
    if Name::from_text(&asked.confirm).is_none_or(|typed| typed != apex) {
        return Err(Problem::bad_request(format!(
            "`confirm` has to be the apex, {apex}"
        )));
    }
    match (asked.fact, asked.server, asked.names_servers) {
        (AskedFact::ServerIsCurrent, Some(server), None) => Ok(Stated::Server(server)),
        (AskedFact::ParentNamesStayingKey, None, Some(names_servers)) => {
            Ok(Stated::Parent { names_servers })
        }
        (AskedFact::ServerIsCurrent, ..) => Err(Problem::bad_request(
            "`server_is_current` needs `server`, and it takes no `names_servers`",
        )),
        (AskedFact::ParentNamesStayingKey, ..) => Err(Problem::bad_request(
            "`parent_names_staying_key` needs `names_servers`, and it takes no `server`",
        )),
    }
}

/// What `stated` rests on in the report `looks`. `None` without a look of now at the step `seen`, and for a statement
/// about the parent also where the read does not ask for that one. The config manager asks it under its lock and
/// refuses the statement then.
fn rests_on(
    state: &ApiState,
    caller: &auth::Caller,
    zone: (&ZoneId, &SigningShown),
    (seen, stated): (&str, Stated),
    looks: &SigningLooks,
    now: UnixSeconds,
) -> Option<Rests> {
    let look = looked_at(state, caller, zone, looks, now)?;
    let is_asked = match stated {
        Stated::Server(_) => true,
        Stated::Parent { names_servers } => look.asks_for_parent() == Some(names_servers),
    };
    (look.is_of_now && look.step.seen == seen && is_asked).then(|| Rests {
        counts: matches!(stated, Stated::Server(at) if look.can_state(at)),
        sources: SourcesSeen {
            mark: look.sources.mark,
            named: look.sources.named,
        },
    })
}

fn problem(kind: &str, title: &str, detail: impl Into<String>) -> Problem {
    Problem::new(StatusCode::CONFLICT, kind, title, detail)
}

fn refused(detail: impl Into<String>) -> Problem {
    problem(
        "signing-refused",
        "The change of the key was refused",
        detail,
    )
}

fn changed(detail: impl Into<String>) -> Problem {
    problem("signing-changed", "This is not what stands now", detail)
}

fn not_known(detail: impl Into<String>) -> Problem {
    problem(
        "signing-unknown",
        "It is not known how this change ended",
        detail,
    )
}

const NOT_OPEN: &str = "this version cannot sign zones yet, so nothing changed";

/// The answer of `error` for `caller` to the start `own`.
fn start_refusal(
    state: &ApiState,
    caller: &auth::Caller,
    (id, (own, again)): (&ZoneId, (&CommandId, SentAgain)),
    error: StartRefused,
) -> Problem {
    let words = error.to_string();
    match error {
        StartRefused::NotOpen => refused(NOT_OPEN),
        StartRefused::OtherKeyFile(_) => changed(words),
        StartRefused::Runs { .. } => {
            problem("rollover-runs", "A key of the zone changes already", words)
        }
        StartRefused::KeysChange {
            command: Some(_), ..
        } => Problem::not_settled(words),
        StartRefused::KeysChange { command: None, .. }
        | StartRefused::NotFree(_)
        | StartRefused::OtherRole { .. }
        | StartRefused::Rsa(_)
        | StartRefused::DsNotReady(_)
        // The server makes the new key here, so no start of this route brings one.
        | StartRefused::NotOnTheHost
        | StartRefused::NoKey { .. }
        | StartRefused::SameKey(_)
        | StartRefused::Moved(_) => refused(words),
        StartRefused::NotKnown { .. } => not_known(format!(
            "{}. Read GET /api/zones/{id}/signing before you send another request",
            without_key_files(id, caller.reason(&words))
        )),
        // The version of two keys has too many records, or the change found another reason in the zone.
        StartRefused::Command(error @ CommandError::Invalid(_)) => {
            let told = caller.told(state, &error);
            refused(without_key_files(id, told.detail))
        }
        StartRefused::Command(error) => {
            key_refusal(state, caller, (id, (own, again)), error.into())
        }
    }
}

/// The answer of `error` for `caller` to a word about the zone `id`.
fn said_refusal(
    state: &ApiState,
    caller: &auth::Caller,
    id: &ZoneId,
    error: SayRefused,
) -> Problem {
    let words = error.to_string();
    match error {
        SayRefused::NotOpen => refused(NOT_OPEN),
        SayRefused::NoRollover(_) => problem("no-rollover", "No key of the zone changes", words),
        SayRefused::LookAgain(_) | SayRefused::OtherServers(_) => changed(words),
        SayRefused::OfOneLink(_) | SayRefused::NoPort => Problem::bad_request(words),
        SayRefused::TooLate(_)
        | SayRefused::NotOfTheParent(_)
        | SayRefused::NoVersion(_)
        | SayRefused::NoGoal(_)
        | SayRefused::NotFree(_)
        | SayRefused::TooMany { .. } => refused(words),
        SayRefused::NotRead { .. } => refused(without_key_files(id, caller.reason(&words))),
        SayRefused::Override(error) => override_refusal(caller, id, &error),
        SayRefused::Command(error @ CommandError::NotAllowed { .. }) => {
            caller.refusal(state, id, &error)
        }
        SayRefused::Command(error) => {
            let told = caller.told(state, &error);
            Problem {
                detail: without_key_files(id, told.detail),
                ..told
            }
        }
    }
}

/// The answer of the audit row of a word. A reason of the store can be of any part of the server.
fn override_refusal(caller: &auth::Caller, id: &ZoneId, error: &OverrideError) -> Problem {
    let told = || without_key_files(id, caller.reason(error));
    match error {
        OverrideError::Stopping => Problem::unavailable(error.to_string()),
        OverrideError::NotSettled(_) => Problem::not_settled(
            "a change of the signing of this zone is not at its end, or this one is recorded and goes on. \
             Send the same request again in a moment, with the same Idempotency-Key where it had one",
        ),
        OverrideError::Changed => changed(error.to_string()),
        OverrideError::NotKnown(_) => not_known(format!(
            "a restore ended this change, and nothing says if it was kept. Read GET \
             /api/zones/{id}/signing, which says what stands now"
        )),
        OverrideError::OtherCommand(_) => refused(error.to_string()),
        OverrideError::OutcomeUnread(_) => Problem::outcome_unread(
            told(),
            format_args!("GET /api/zones/{id}/signing"),
            "A repeat with the same Idempotency-Key",
        ),
        OverrideError::NotRecorded(_) => {
            Problem::storage("The change of the key was not recorded", told())
        }
        OverrideError::NothingToEnd { .. }
        | OverrideError::Lost
        | OverrideError::NoKeyFiles
        | OverrideError::Unknown(_)
        | OverrideError::Refused(_)
        | OverrideError::TooMany { .. }
        | OverrideError::Failed { .. } => refused(told()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
