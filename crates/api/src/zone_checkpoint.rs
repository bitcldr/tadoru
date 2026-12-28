//! The checkpoint of a zone by hand through the API:
//! `POST /api/zones/{id}/checkpoint`.
//!
//! It writes the updates of the journal of a zone into its `records.zone` as a revision of its own,
//! and binds a zone that the configuration lists as unmarked to its files again
//! ([`config::ZonesHandle::checkpoint_named`]). The checkpoint runs at once under the lock of the
//! applier. It does not give way to the updates that wait, as the tick does.
//!
//! The caller needs the role `operator` or `admin`. On the socket, the kernel's word proves an
//! operator for the server's own uid and root, and a credential that arrives wins over it.
//! A TCP door never carries the kernel's word, so there an account alone is a
//! caller. The audit records the caller as the origin of the checkpoint.
//!
//! A request with an `Idempotency-Key` is one command under that key: a repeat gets what the
//! ledger holds for it, the revision of the checkpoint or its refusal, though updates landed since.
//! A request without a key is a command of its own. A retry of it finds the zone at its files and
//! answers `already`, or makes one more checkpoint where an update came between. The answer of a
//! request that ran out of time names its command. The route takes no `If-Match`, as the freeze
//! does: a checkpoint keeps every answer of the zone, so a revision says nothing that a retry
//! needs. It takes no body.

use crate::guard::Needs;
use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::Revision;
use tadoru_core::rights::Level;

use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// What a checkpoint answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Checkpointed {
    /// The id of the zone.
    pub zone: String,
    /// `made`, where the command of this request wrote a revision, or `already`, where the running
    /// revision has the zone at its files and nothing was written.
    pub result: CheckpointResult,
    /// The revision that holds the zone at its files: the one the command made, or the one that
    /// runs.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command of the checkpoint, where it made one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// `kept`, where the new `records.zone` kept the comments and the layout of the file, or
    /// `export`, where it is the export of the zone, which keeps the comment of each record and
    /// drops the other comments and the layout. Absent where nothing
    /// was made, or where a repeat of a key answers from the ledger, which does not keep it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub text: Option<CheckpointText>,
}

/// Whether a checkpoint wrote a revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointResult {
    Made,
    Already,
}

/// What the new `records.zone` of a checkpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointText {
    Kept,
    Export,
}

/// Checkpoint a zone: write the updates of its journal into `records.zone`, as a revision of its
/// own. A zone that the configuration lists as unmarked is bound to its files again, where its
/// journal is whole.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones` or on this zone, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/checkpoint",
    tag = "zones",
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this checkpoint, so sending it again answers with what the ledger holds for it, a refusal included, rather than checkpointing again"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = Checkpointed, description = "The zone is at its files: this request made the revision, or the running revision had it there already. A repeat with the key of the first try gets the revision of that try", example = json!({"zone": "home-arpa", "result": "made", "revision": 14, "command": "api:checkpoint:home-arpa:1789137404.000000001.0", "text": "kept"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, the request has a body, it sends `If-Match`, which this route does not take, or a key that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), or a session cookie came without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The state of the zone is in the way, and a later change or the next start settles it: it is frozen and its files wait for its thaw (`zone-frozen`), it is stopped or its last update did not settle (`zone-state`), or a command waits for the next start (`unfinished`). Or the zone is a catalog zone, whose records the server builds, or a secondary zone, whose records come from its primaries, or the local root, a copy of the root zone (`zone-kind`, with `setting` `kind`). Or a key whose first try was refused (`already-refused`) or has not settled (`unfinished`). Or an earlier change of signed zones, or an earlier command of this signed zone, has not settled (`not-settled`), and the problem names it where the account can view it: nothing was recorded, so send the checkpoint again with the same key, and if it stays, restart the server"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The zone takes no checkpoint, and the problem says why and what to do: it has no journal, its journal ends in a torn append, is damaged or belongs to another zone, or it serves its files and is not listed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the checkpoint failed, reading the credential failed, or an earlier write of a signed or held zone is not at its end (`storage`). No key keeps the refusal for an earlier write. The server tries the end of that write again each minute, or a restart ends it where the zone is stopped, or a start ends it after the hold of the zone. The problem gives the reason. An account that has rights on some zones alone gets a general text, and the log of the server has the reason"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the server is stopping, or the request ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again. Or the checkpoint did not settle inside the write timeout (`still-writing`): the answer names its command, and a repeat with the same key answers what it did"),
    ),
)]
pub async fn checkpoint(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Body,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::Zone(Level::Modify),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    checkpointed(&state, &headers, &caller, path, body).await
}

/// The checkpoint for `caller`, whom the handler proved.
async fn checkpointed(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Body,
) -> axum::response::Response {
    let id = match crate::zones::zone_for(state, caller, path, Needs::Zone(Level::Modify)) {
        Ok(id) => id,
        Err(problem) => return problem.into_response(),
    };
    // The guard bounds the body by the limit of the route, so this reads a small body at most.
    let empty = axum::body::to_bytes(body, crate::guard::SMALL_BODY)
        .await
        .is_ok_and(|body| body.is_empty());
    if !empty {
        return Problem::bad_request(
            "the checkpoint takes no body: it checkpoints the zone of its path. Send the request \
             with an empty body",
        )
        .into_response();
    }
    if headers.contains_key(axum::http::header::IF_MATCH) {
        return Problem::bad_request(
            "the checkpoint takes no If-Match: it keeps every answer of the zone, so a revision \
             says nothing about it. A retry with the same Idempotency-Key answers what the first \
             try did. Send the request without it",
        )
        .into_response();
    }
    let identity = config::Payload::CreateFile {
        path: std::path::Path::new(zone_store::zones::DIR).join(id.as_str()),
        content: String::from("tadoru zone checkpoint, form 1\n"),
    };
    let keyed = match crate::routes::keyed_id(headers, &identity, caller) {
        Ok(keyed) => keyed,
        Err(problem) => return problem.into_response(),
    };
    // A zone that the view does not hold is a 404, before the write path, as for the freeze. A
    // repeat of a key that the ledger holds goes on, so it gets what the ledger holds for its first
    // try. A first try of a key is checked as a request with no key is.
    let held_key = match &keyed {
        Some(command) => {
            let config = std::sync::Arc::clone(&state.config);
            let asked = command.clone();
            let (zone, by) = (id.clone(), caller.by());
            let read = move || config.zones().command_of(&asked, &zone, &by);
            match tokio::task::spawn_blocking(read).await {
                Ok(Ok(row)) => row.is_some(),
                Ok(Err(error)) => {
                    return caller.refusal(state, &id, &error).into_response();
                }
                Err(error) => {
                    return Problem::storage(
                        "The ledger could not be read",
                        crate::problem::ended(&error).to_string(),
                    )
                    .into_response();
                }
            }
        }
        None => false,
    };
    if !held_key {
        let Some(view) = state.config.zones().zone_view() else {
            return Problem::unavailable("the state of the zones is not published yet")
                .into_response();
        };
        if let Err(refused) = caller.may_change(state, &view.snapshot, &id) {
            return caller.refusal(state, &id, &refused).into_response();
        }
        // The kind first: the local root holds no zone of the set, and takes no checkpoint.
        if let Some(problem) = crate::zone_kind::refused(&view.snapshot, &id) {
            return problem.into_response();
        }
        let held = view
            .snapshot
            .zones
            .iter()
            .any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == &id);
        if !held {
            return crate::zones::no_zone(&view.snapshot, &id).into_response();
        }
    }
    let command = match &keyed {
        Some(command) => command.clone(),
        None => match command_id(&id) {
            Ok(command) => command,
            Err(problem) => return problem.into_response(),
        },
    };
    let by = caller.by();
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    let zone = id.clone();
    let named = command.clone();
    let is_keyed = keyed.is_some();
    let again = match is_keyed {
        true => crate::zone_freeze::SentAgain::ByKey,
        false => crate::zone_freeze::SentAgain::IsNew,
    };
    let done =
        crate::zone_freeze::run_as(state, deadline, Some((&command, again)), move |config| {
            if is_keyed {
                config.zones().checkpoint_keyed(
                    &zone,
                    named,
                    by,
                    tadoru_core::UnixSeconds::new(now_seconds()),
                )
            } else {
                config.zones().checkpoint_named(
                    &zone,
                    named,
                    by,
                    tadoru_core::UnixSeconds::new(now_seconds()),
                )
            }
        })
        .await;
    match done {
        Ok(Ok(done)) => Json(answer(&id, &done)).into_response(),
        Ok(Err(error)) => caller.refusal(state, &id, &error).into_response(),
        Err(answer) => answer,
    }
}

/// The answer of a checkpoint of zone `id` that did `done`.
fn answer(id: &zone::ZoneId, done: &config::HandCheckpoint) -> Checkpointed {
    let text = done.layout_kept.map(|kept| match kept {
        true => CheckpointText::Kept,
        false => CheckpointText::Export,
    });
    match &done.checkpointed {
        config::Checkpointed::Made(applied) => Checkpointed {
            zone: id.to_string(),
            result: CheckpointResult::Made,
            revision: applied.revision,
            command: Some(applied.id.to_string()),
            text,
        },
        config::Checkpointed::Already { revision } => Checkpointed {
            zone: id.to_string(),
            result: CheckpointResult::Already,
            revision: *revision,
            command: None,
            text: None,
        },
    }
}

/// The id of one checkpoint of zone `id` sent without a key, so each request is a command of its
/// own, with a number that each id of this process takes once.
fn command_id(id: &zone::ZoneId) -> Result<config::CommandId, Problem> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    config::CommandId::new(format!(
        "api:checkpoint:{id}:{}.{:09}.{number}",
        since.as_secs(),
        since.subsec_nanos()
    ))
    .ok_or_else(|| {
        Problem::bad_request(format!("zone {id} has an id too long to name a checkpoint"))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Revision;
    use tadoru_core::Role;
    use tadoru_core::UnixSeconds;

    use crate::zones::tests::{call, four_zones_state};

    /// The checkpoint asks its caller for the zone before it says that the zone is there or what it is:
    /// with a right on another zone, each zone answers as one that is not there, and nothing is kept. The
    /// twin with the right gets the checkpoint. Break: read the view first.
    #[tokio::test]
    async fn a_checkpoint_asks_for_the_zone_first() {
        use tadoru_core::rights::{Level, Rights};
        let (_dir, state, manager) = four_zones_state(Role::Operator);
        let on = |zone: &str| crate::auth::Caller {
            rights: Rights::on_zone(dns_proto::Name::from_text(zone).unwrap(), Level::Modify),
            how: crate::auth::How::Token,
            acting: tadoru_core::Acting::server(),
            role: Role::Limited,
            ..crate::auth::Caller::local(crate::Local {
                uid: 998,
                pid: None,
            })
        };
        let send = async |zone: &str, key: Option<&str>, caller: &crate::auth::Caller| {
            let mut headers = axum::http::HeaderMap::new();
            if let Some(key) = key {
                headers.insert("idempotency-key", key.parse().unwrap());
            }
            let path = Ok(axum::extract::Path(zone.to_owned()));
            let answer = super::checkpointed(&state, &headers, caller, path, Body::empty()).await;
            let status = answer.status();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
            (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
        };
        let rows = || manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let before = rows();
        for key in [None, Some("k1")] {
            let absent = send("no-zone", key, &on("dynamic.test")).await;
            assert_eq!(absent.0, StatusCode::NOT_FOUND, "{}", absent.1);
            for zone in ["static-zone", "frozen-zone", "off-zone"] {
                let (status, body) = send(zone, key, &on("dynamic.test")).await;
                assert_eq!((status, body.replace(zone, "no-zone")), absent, "{zone}");
            }
        }
        assert_eq!(rows(), before);
        let (status, body) = send("frozen-zone", None, &on("frozen.test")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = send("dynamic-zone", None, &on("dynamic.test")).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{body}");
    }

    /// The words of a checkpoint, as the route wrote them when they were `&str`, by hand.
    #[test]
    fn a_checkpoint_writes_its_words() {
        let word = |value: serde_json::Value| value.as_str().unwrap().to_owned();
        let results = [
            (super::CheckpointResult::Made, "made"),
            (super::CheckpointResult::Already, "already"),
        ];
        for (result, literal) in results {
            assert_eq!(word(serde_json::to_value(result).unwrap()), literal);
        }
        let texts = [
            (super::CheckpointText::Kept, "kept"),
            (super::CheckpointText::Export, "export"),
        ];
        for (text, literal) in texts {
            assert_eq!(word(serde_json::to_value(text).unwrap()), literal);
        }
    }

    /// A POST of a checkpoint of `zone`, with `token` as its bearer where there is one.
    fn post(zone: &str, token: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/api/zones/{zone}/checkpoint"));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        request.body(Body::empty()).unwrap()
    }

    /// [`post`] with `headers` and `body`.
    fn post_with(zone: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("/api/zones/{zone}/checkpoint"))
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }

    /// The account of the test token.
    fn tester() -> tadoru_core::ChangeOrigin {
        tadoru_core::ChangeOrigin::Api {
            user: "tester".into(),
        }
    }

    /// An update of the apex of `dynamic.test`, which the policy of the zone lets 192.0.2.1 send,
    /// with the address `192.0.2.<last>`.
    fn update(manager: &config::ConfigManager, name: &str, last: u8) {
        let mut wire = Vec::new();
        for label in ["dynamic", "test"] {
            wire.push(u8::try_from(label.len()).unwrap());
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
        bytes.extend_from_slice(&wire);
        bytes.extend_from_slice(&[0, 6, 0, 1]);
        bytes.extend_from_slice(&wire);
        bytes.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, last]);
        let update = dns_proto::Update::parse(&bytes).unwrap().into_owned();
        manager
            .zones()
            .submit_update(
                config::Command {
                    id: config::CommandId::new(name.to_string()).unwrap(),
                    origin: tadoru_core::ChangeOrigin::DynamicUpdate {
                        zone: "dynamic-zone".into(),
                    },
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ZoneUpdate {
                        zone: zone::ZoneId::new("dynamic-zone").unwrap(),
                        update,
                        sender: zone::Sender::new(
                            std::net::IpAddr::from([192, 0, 2, 1]),
                            zone::Transport::Stream,
                        ),
                        transport: tadoru_core::Transport::Tcp,
                    },
                },
                UnixSeconds::new(300),
            )
            .unwrap();
    }

    /// The JSON of an answer.
    fn json(body: &str) -> serde_json::Value {
        serde_json::from_str(body).unwrap()
    }

    /// A checkpoint writes the updates of a zone into its files as a revision, says that it kept
    /// the layout, and records the account of the caller as its origin. A second one finds the
    /// zone at its files, answers `already` and writes nothing. A frozen zone is a 409
    /// `zone-frozen`, a zone with no journal a 422, a zone that is not there a 404, and
    /// `If-Match` and a body are a 400. None of the refusals writes a revision.
    #[tokio::test]
    async fn a_checkpoint_writes_the_updates_of_a_zone_into_its_files() {
        let token = Some(crate::testing::TOKEN);
        let (_dir, state, manager) = four_zones_state(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        update(&manager, "u1", 5);
        let before = manager.generations().current().unwrap().unwrap();

        let (status, _, body) = call(&router, post("dynamic-zone", token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let made = json(&body);
        assert_eq!(made["result"], "made", "{body}");
        assert_eq!(made["revision"], before.value() + 1, "{body}");
        assert_eq!(made["text"], "kept", "{body}");
        let row = &manager.audit(UnixSeconds::new(0), 1).unwrap()[0];
        assert_eq!(row.revision, Some(Revision::new(before.value() + 1)));
        assert_eq!(row.id.to_string(), made["command"].as_str().unwrap());
        assert_eq!(row.origin, tester());

        let (status, _, body) = call(&router, post("dynamic-zone", token)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let again = json(&body);
        assert_eq!(again["result"], "already", "{body}");
        assert_eq!(again["revision"], before.value() + 1, "{body}");

        for (zone, status, kind) in [
            ("frozen-zone", StatusCode::CONFLICT, "/problems/zone-frozen"),
            (
                "static-zone",
                StatusCode::UNPROCESSABLE_ENTITY,
                "/problems/invalid-configuration",
            ),
            ("no-zone", StatusCode::NOT_FOUND, "/problems/not-found"),
        ] {
            let (got, _, body) = call(&router, post(zone, token)).await;
            assert_eq!(got, status, "{zone}: {body}");
            assert_eq!(json(&body)["type"], kind, "{zone}: {body}");
        }
        for (headers, body) in [
            (&[("if-match", "\"1\"")][..], ""),
            (&[("content-type", "application/json")][..], "{}"),
            (&[("content-type", "application/json")][..], "{not json"),
            (&[][..], "some bytes"),
        ] {
            let (status, _, answer) = call(&router, post_with("dynamic-zone", headers, body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
        }
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(Revision::new(before.value() + 1)),
            "no refusal writes a revision"
        );
    }

    /// A keyed checkpoint that finds the zone at its files answers `already`, and a repeat of
    /// its key answers that again after an update, with the same revision and no new checkpoint.
    /// A first try of a key for a zone that the view does not hold is a 404, as with no key.
    /// Review found the repeat making a checkpoint, and the 404 recorded as a refusal.
    #[tokio::test]
    async fn a_keyed_checkpoint_keeps_its_answer() {
        let (_dir, state, manager) = four_zones_state(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        update(&manager, "u1", 5);
        let (status, _, body) = call(
            &router,
            post_with("dynamic-zone", &[("idempotency-key", "k1")], ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = json(&body)["revision"].as_u64().unwrap();
        let key = [("idempotency-key", "k2")];
        let (status, _, body) = call(&router, post_with("dynamic-zone", &key, "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json(&body)["result"], "already", "{body}");
        update(&manager, "u2", 6);
        let (status, _, body) = call(&router, post_with("dynamic-zone", &key, "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json(&body)["result"], "already", "{body}");
        assert_eq!(json(&body)["revision"], revision, "{body}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(Revision::new(revision))
        );

        let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let (status, _, body) = call(
            &router,
            post_with("no-zone", &[("idempotency-key", "k3")], ""),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
            rows,
            "nothing recorded"
        );
    }

    /// While a change of signed zones is not at its end, a repeat of a checkpoint that landed
    /// answers as before, with the same revision, and a new key is the 409 of the change and
    /// leaves no row. After that end the new key lands. Break: the gate before the stored answer.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_keyed_checkpoint_keeps_its_answer_under_a_change_of_signed_zones() {
        let (_dir, state, manager) = four_zones_state(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        update(&manager, "u1", 5);
        let send = |key: &'static str| {
            let request = post_with("dynamic-zone", &[("idempotency-key", key)], "");
            call(&router, request)
        };
        let (status, _, body) = send("k1").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = json(&body)["revision"].as_u64().unwrap();
        update(&manager, "u2", 6);
        let rows = || manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let before = rows();
        let open = config::CommandId::new("signs").unwrap();
        config::open_change_for_tests(&manager, &open, true);
        let (status, _, body) = send("k1").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json(&body)["revision"], revision, "{body}");
        let (status, _, body) = send("k2").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("signs"), "{body}");
        assert_eq!(rows(), before);
        config::open_change_for_tests(&manager, &open, false);
        let (status, _, body) = send("k2").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(json(&body)["revision"], revision + 1, "{body}");
    }

    /// A request of the socket with the kernel's word for uid 998, and no credential.
    fn local(zone: &str) -> Request<Body> {
        let mut request = post(zone, None);
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        request
    }

    /// The kernel's word on the socket proves an operator, and the audit names the uid. A viewer is
    /// a 403 and a request with no credential a 401, and neither writes anything.
    #[tokio::test]
    async fn the_socket_proves_an_operator_and_refuses_a_viewer_and_nobody() {
        let (_dir, state, manager) = four_zones_state(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        update(&manager, "u1", 5);
        let before = manager.generations().current().unwrap();
        let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
        let (status, _, body) =
            call(&router, post("dynamic-zone", Some(crate::testing::TOKEN))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, _, body) = call(&router, post("dynamic-zone", None)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(manager.generations().current().unwrap(), before);
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
            rows,
            "nothing recorded"
        );
        let (status, _, body) = call(&router, local("dynamic-zone")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let actor = manager.audit(UnixSeconds::new(0), 1).unwrap()[0]
            .origin
            .clone();
        assert_eq!(
            actor,
            tadoru_core::ChangeOrigin::Api {
                user: "uid:998".into()
            }
        );
    }

    /// On a TCP door the kernel's word never counts: a request with no credential is a 401 there,
    /// whatever the connection carries, a viewer is a 403, and neither writes anything. An
    /// operator's account checkpoints the zone, and the audit names the account.
    #[tokio::test]
    async fn a_tcp_door_takes_an_account_alone() {
        for door in [crate::Door::Api, crate::Door::Console] {
            let (_dir, state, manager) = four_zones_state(Role::Viewer);
            let router = crate::testing::router(state, door);
            update(&manager, "u1", 5);
            let before = manager.generations().current().unwrap();
            let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
            for (request, status) in [
                (post("dynamic-zone", None), StatusCode::UNAUTHORIZED),
                (local("dynamic-zone"), StatusCode::UNAUTHORIZED),
                (
                    post("dynamic-zone", Some(crate::testing::TOKEN)),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let (got, _, body) = call(&router, request).await;
                assert_eq!(got, status, "{door:?}: {body}");
            }
            assert_eq!(manager.generations().current().unwrap(), before, "{door:?}");
            assert_eq!(
                manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
                rows,
                "{door:?}"
            );
        }
        let (_dir, state, manager) = four_zones_state(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Api);
        update(&manager, "u1", 5);
        let (status, _, body) =
            call(&router, post("dynamic-zone", Some(crate::testing::TOKEN))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            manager.audit(UnixSeconds::new(0), 1).unwrap()[0].origin,
            tester()
        );
    }

    /// The handler checks the door itself. With no guard of the role in front of it, a request of
    /// a TCP door that carries the kernel's word as an extension, and no credential, is a 401 and
    /// writes nothing. Review found the extension trusted on any door.
    #[tokio::test]
    async fn the_handler_alone_refuses_the_kernels_word_on_a_tcp_door() {
        for door in [crate::Door::Api, crate::Door::Console] {
            let (_dir, state, manager) = four_zones_state(Role::Operator);
            update(&manager, "u1", 5);
            let before = manager.generations().current().unwrap();
            let rows = manager.audit(UnixSeconds::new(0), 1000).unwrap().len();
            let bare = axum::Router::new()
                .route(
                    "/api/zones/{id}/checkpoint",
                    axum::routing::post(super::checkpoint),
                )
                .with_state(state);
            let mut request = local("dynamic-zone");
            request.extensions_mut().insert(door);
            request.extensions_mut().insert(crate::guard::Remote {
                peer: tadoru_core::PeerAddress::new(std::net::SocketAddr::from((
                    [192, 0, 2, 9],
                    40000,
                )))
                .unwrap(),
                client: std::net::IpAddr::from([192, 0, 2, 9]),
            });
            let (status, _, body) = call(&bare, request).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?}: {body}");
            assert_eq!(manager.generations().current().unwrap(), before, "{door:?}");
            assert_eq!(
                manager.audit(UnixSeconds::new(0), 1000).unwrap().len(),
                rows,
                "{door:?}"
            );
        }
    }

    use crate::testing::Hold;
    use std::sync::atomic::Ordering::SeqCst;

    /// Clears the hold of a held write path when the test ends, on a failure too.
    struct Release(std::sync::Arc<Hold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.held.store(false, SeqCst);
        }
    }

    /// Run the runtime until `ready` holds, a bounded number of times.
    async fn until(ready: impl Fn() -> bool) {
        for _ in 0..5000 {
            if ready() {
                return;
            }
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(ready(), "the state the test waits for never came");
    }

    /// A checkpoint held past the write timeout answers `still-writing` with its command. An
    /// update waits behind it, and lands after it. A retry with the same key then answers the
    /// first checkpoint, though the zone moved on: one command, one revision, one row of the audit.
    /// Review found a retry making a second checkpoint.
    #[tokio::test(start_paused = true)]
    async fn a_keyed_retry_after_the_write_timeout_answers_the_first_checkpoint() {
        let hold = std::sync::Arc::new(Hold::default());
        let _release = Release(std::sync::Arc::clone(&hold));
        let (_dir, state, manager, _token, _writer) =
            crate::testing::served_holding(Role::Operator, std::sync::Arc::clone(&hold));
        let file = |name: &str, content: &str| config::Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/dynamic-zone/{name}")),
            content: content.into(),
        };
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("dynamic").unwrap(),
                    origin: config::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::Batch(vec![
                        file(
                            "zone.toml",
                            "name = \"dynamic.test\"\nkind = \"primary\"\n\
                             query_from = [\"0.0.0.0/0\", \"::/0\"]\n[[update.allow]]\n\
                             from = [\"192.0.2.1\"]\nnames = [\"dynamic.test\"]\ntypes = [\"*\"]\n",
                        ),
                        file(
                            "records.zone",
                            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\n\
                             ns IN A 192.0.2.1\n",
                        ),
                    ]),
                },
                UnixSeconds::new(200),
            )
            .unwrap();
        update(&manager, "u1", 5);
        let before = manager.generations().current().unwrap().unwrap();
        let entered = hold.entered.load(SeqCst);
        let router = crate::testing::router(state, crate::Door::Socket);
        hold.held.store(true, SeqCst);

        let key = [("idempotency-key", "checkpoint-once")];
        let first = {
            let router = router.clone();
            tokio::spawn(async move { call(&router, post_with("dynamic-zone", &key, "")).await })
        };
        // The checkpoint holds the lock of the applier, in the held check of its generation.
        until(|| hold.entered.load(SeqCst) == entered + 1).await;
        tokio::time::advance(crate::WRITE_TIMEOUT).await;
        until(|| first.is_finished()).await;
        let (status, _, body) = first.await.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(body.contains("still-writing"), "{body}");
        let command = body
            .split("as command ")
            .nth(1)
            .and_then(|rest| rest.split(". Send").next())
            .expect("the answer names its command")
            .to_string();

        // An update waits behind the checkpoint, and lands after it.
        let queued = {
            let manager = std::sync::Arc::clone(&manager);
            tokio::task::spawn_blocking(move || update(&manager, "u2", 6))
        };
        hold.held.store(false, SeqCst);
        until(|| queued.is_finished()).await;
        queued.await.unwrap();
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(Revision::new(before.value() + 1))
        );

        let (status, _, body) = call(&router, post_with("dynamic-zone", &key, "")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let again = json(&body);
        assert_eq!(again["result"], "made", "{body}");
        assert_eq!(again["revision"], before.value() + 1, "{body}");
        assert_eq!(again["command"], command.as_str(), "{body}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(Revision::new(before.value() + 1))
        );
        let rows: Vec<_> = manager
            .audit(UnixSeconds::new(0), 1000)
            .unwrap()
            .into_iter()
            .filter(|row| row.id.to_string() == command)
            .collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].revision, Some(Revision::new(before.value() + 1)));
    }
}
