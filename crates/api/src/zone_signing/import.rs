//! Giving a zone a signing key that a person brings:
//! `POST /api/zones/{id}/signing/keys/import`, on the socket alone.
//!
//! The body is the key file itself, PEM or DER, so no escape of JSON makes another copy of it. The
//! doors of the network have no such route, and on the socket the word of the kernel is the only one
//! that counts. The guard reads the body into one buffer that it wipes, and the handler drops that
//! buffer before the change starts.
//!
//! No answer, log line, row of the audit or identity of a command has an octet of the body, its
//! length or the place of a fault in it. The identity of a command is the zone, with the caller and
//! the header. The config manager refuses another algorithm or another key under the same command id.

use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::{Extension, Json, body::Bytes};
use config::{
    CommandError, FirstWrite, ImportError, KeyError, KeyImport, KeyOutcome, SignOnError, TurnedOn,
};
use serde::Deserialize;
use tadoru_core::rights::Level;
use zone::{PolicyAlgorithm, ZoneId};

use super::change::{self, AskedAlgorithm, SigningTurnedOn};
use crate::guard::Needs;
use crate::problem::Problem;
use crate::signing_override::override_caller;
use crate::zone_freeze::SentAgain;
use crate::{ApiState, Door, Local, WRITE_TIMEOUT, auth};

/// The path of the route.
pub(crate) const PATH: &str = "/api/zones/{id}/signing/keys/import";

/// What the caller can tell of the key.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportQuery {
    /// The algorithm of the key. Where it is absent, the one that the zone asks for, and
    /// `ecdsap256sha256` for a zone that asks for no signing.
    #[param(required = false)]
    algorithm: Option<AskedAlgorithm>,
}

/// Give a zone a signing key that you bring, in the running server.
///
/// The body is one private key of PKCS #8 with no encryption, in PEM or DER, 8 KiB at most. The key
/// signs everything in the zone. The server never gives it back, and it logs no part of it. Keep your
/// key file until the import is done.
///
/// A zone that asks for signing is signed with the key, and the answer comes once it serves its
/// signed version. A zone that asks for none, and a zone whose name is held, get the key file alone. A
/// key file that is in place stays under another name. A zone that is signed takes no key.
///
/// Send an `Idempotency-Key`. A repeat with the same key and the same key file gets the answer of the
/// first request, and another key file or another algorithm with it is refused. That answer says what the
/// first request did, and not what stands now, so read `GET` on the signing of the zone and the audit
/// before a new import. The change shows in the audit, and makes no revision.
///
/// Where the change did not begin within the time of the request, it does not begin later, and the answer
/// is `out-of-time`. A change that began goes on to its end.
///
/// This version cannot sign zones yet, so it refuses each request with `signing-refused`.
///
/// Role: the server's own uid or root on the socket, with no credential. The doors of the network
/// have no such route.
#[utoipa::path(
    post,
    path = "/api/zones/{id}/signing/keys/import",
    operation_id = "import_signing_key",
    tag = "zones",
    request_body(
        content = String,
        content_type = "application/octet-stream",
        description = "The key file, PEM or DER, 8 KiB at most",
        example = "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ImportQuery,
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers what the first one did"),
    ),
    responses(
        (
            status = 200,
            body = SigningTurnedOn,
            description = "The change ran, and it has no `revision`. `made` says that the key came into its place, and `in_place_before` that it was there already. With `not_in_place` and `not_known` the change is no success, and `problem` says what did not happen",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"key": {"outcome": "made", "tag": 60485, "algorithm": "ecdsap256sha256"}, "warnings": ["backup_needs_passphrase"]}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, or the query or the `Idempotency-Key` does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The request sends a credential, which this route does not take, also not one of an admin (`forbidden`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id. A door of the network answers the same for each request"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone cannot take this key as it stands, or this version cannot sign it (`signing-refused`), and the detail says why and what to do. Nothing of this request changed then. Or an earlier change is not at its end (`not-settled`). Or this change is recorded and not at its end (`not-settled`, and the detail says so). Or other changes sign zones now (`signing-busy`). Or this change failed (`already-refused`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body gives no key that the zone can take (`invalid-key`), and the detail says why. Or the command id names another command"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another import runs (`busy`). Send the request again after `Retry-After`"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed. It is not known if the change came, so read `GET` on the signing of the zone"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the change did not begin within the write timeout and this request changes nothing (`out-of-time`), it began and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub(crate) async fn import(
    State(state): State<ApiState>,
    headers: HeaderMap,
    (door, local): (Option<Extension<Door>>, Option<Extension<Local>>),
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ImportQuery>, QueryRejection>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    let (door, local) = (door.map(|door| door.0), local.map(|local| local.0));
    // The guard admits the word of the kernel, and a credential of an admin would pass it too.
    let Some(caller) = override_caller(door, local, &headers) else {
        return Problem::forbidden(
            "a signing key comes in on the socket alone, from the server's own uid or root, in a \
             request with no credential",
        )
        .into_response();
    };
    if let Err(problem) = auth::kernel_for_admin(client) {
        return problem.into_response();
    }
    let asked = read(&state, &headers, &caller, path, query);
    let (id, algorithm, command, again) = match asked {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let Some(place) = state.bodies.import_place() else {
        return busy();
    };
    let mut asked = match taken(id.clone(), body, algorithm) {
        Ok(asked) => asked,
        Err(fault) => return unread(&fault).into_response(),
    };
    // The deadline goes with the work, which can wait for the write path past it.
    let first_write = FirstWrite::until(deadline.into_std());
    asked.first_write = Some(first_write.clone());
    let (own, by) = (command.clone(), caller.by());
    let done =
        crate::zone_freeze::run_as(&state, deadline, Some((&command, again)), move |config| {
            // The place goes back with the work, also where the request ends before it.
            let _place = place;
            config.zones().signing().import_key(&own, &by, asked)
        })
        .await;
    match done {
        Ok(Ok(done)) => {
            let answer = answered(done.key, done.problem, |why| {
                change::without_key_files(&id, caller.reason(&why))
            });
            tracing::info!(
                actor = caller.id.as_str(),
                zone = id.as_str(),
                command = command.as_str(),
                key = answer.key.outcome.word(),
                "an import of a signing key ended"
            );
            ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
        }
        Ok(Err(error)) => refusal(&state, &caller, (&id, (&command, again)), error).into_response(),
        Err(answer) => {
            let is_late = tokio::time::Instant::now() >= deadline;
            unanswered(answer, is_late, (&first_write, &id, &command))
        }
    }
}

/// The answer for an import whose work gave no result: `answer`, unless the request ran out of time.
/// Each other error stays as it is, also one that comes past the deadline.
fn unanswered(
    answer: Response,
    is_late: bool,
    (first_write, id, command): (&FirstWrite, &ZoneId, &config::CommandId),
) -> Response {
    match is_late && answer.status() == StatusCode::SERVICE_UNAVAILABLE {
        true => ran_out(first_write, id, command).into_response(),
        false => answer,
    }
}

/// The answer to an import whose request ran out of time before its write began.
fn not_begun() -> Problem {
    let seconds = WRITE_TIMEOUT.as_secs();
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "out-of-time",
        "The request ran out of time",
        format!(
            "the write path held this import for {seconds} seconds, and this request changed nothing. \
             {KEEP}. Send it again in a moment, with the same Idempotency-Key where it had one, which \
             answers what an earlier try of it did"
        ),
    )
}

/// The answer to an import whose request ran out of time. Where its write did not begin, it never does.
fn ran_out(first_write: &FirstWrite, id: &ZoneId, command: &config::CommandId) -> Problem {
    if first_write.take_back() {
        return not_begun();
    }
    let seconds = WRITE_TIMEOUT.as_secs();
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        format!(
            "this import began and did not end in {seconds} seconds, so the key can still come. It \
             runs as command {command}. {KEEP}. Read GET /api/zones/{id}/signing and GET /api/audit, \
             which say what stands now"
        ),
    )
}

/// The zone, the algorithm of the query and the command of the request. It reads nothing of the body.
fn read(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ImportQuery>, QueryRejection>,
) -> Result<
    (
        ZoneId,
        Option<PolicyAlgorithm>,
        config::CommandId,
        SentAgain,
    ),
    Problem,
> {
    let id = crate::zones::zone_for(state, caller, path, Needs::OfZone(Level::Modify))?;
    let Query(query) = query.map_err(|_| {
        Problem::bad_request(
            "the query takes `algorithm` alone, with ecdsap256sha256, ed25519 or rsasha256",
        )
    })?;
    change::operator_zone(state, caller, &id)?;
    let algorithm = query.algorithm.map(PolicyAlgorithm::from);
    // The caller, the route, the zone and the header name the command. The row of the command compares
    // the algorithm and the key, so another one with the same header is refused. No octet of the body:
    // the identity of a command can show in a row and in a log.
    let identity = config::Payload::CreateFile {
        path: std::path::Path::new(zone_store::zones::DIR).join(id.as_str()),
        content: String::from("tadoru zone signing import, form 1\n"),
    };
    let (command, again) = match crate::routes::keyed_id(headers, &identity, caller)? {
        Some(command) => (command, SentAgain::ByKey),
        None => (
            crate::zone_freeze::own_command("signing-import", &id)?,
            SentAgain::IsNew,
        ),
    };
    Ok((id, algorithm, command, again))
}

/// The import of the key of `body`. It takes the handle of the body, so the buffer of the guard is
/// wiped here, before the wait for the change.
fn taken(
    id: ZoneId,
    body: Bytes,
    algorithm: Option<PolicyAlgorithm>,
) -> Result<KeyImport, ImportError> {
    KeyImport::read(id, &body, algorithm, true)
}

/// The answer for a key that did what `key` says.
fn answered(
    key: KeyOutcome,
    problem: Option<String>,
    told: impl FnOnce(&str) -> String,
) -> SigningTurnedOn {
    let done = TurnedOn {
        revision: None,
        key,
        problem,
    };
    SigningTurnedOn::of(done, told)
}

/// The `429` of a second import, with `Retry-After: 1`.
fn busy() -> Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another import of a key runs",
        "one import of a key runs at a time. Try again in a second",
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    response
}

/// The answer to an input that gives no key.
fn unread(fault: &ImportError) -> Problem {
    let way = match fault {
        // An import reads from memory and makes no key, so neither can come.
        ImportError::Unread(_) | ImportError::Key(KeyError::NotMade) => return broken(fault),
        ImportError::TooLarge | ImportError::MoreThanOne => "Send the private key alone",
        ImportError::NotAKey => {
            "Send the private key as `openssl genpkey` writes it. A key file of BIND has another form, \
             and this server does not read it"
        }
        ImportError::Encrypted => {
            "Take the encryption off: openssl pkcs8 -in old.pem -out key.pem. Delete key.pem after the \
             import"
        }
        ImportError::OtherForm => {
            "Where it is an EC PRIVATE KEY or an RSA PRIVATE KEY, change its form: openssl pkcs8 -topk8 \
             -nocrypt -in old.pem -out key.pem. Delete key.pem after the import"
        }
        ImportError::Key(KeyError::NotLoaded | KeyError::RsaSize | KeyError::RsaTrial) => {
            "Send another key"
        }
    };
    invalid_key(format!("{fault}. {way}"))
}

fn invalid_key(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid-key",
        "The key was not taken",
        detail,
    )
}

/// A fault that the input of a request cannot make.
fn broken(fault: &ImportError) -> Problem {
    tracing::error!(error = %fault, "an import of a signing key failed where it cannot");
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "The key was not taken",
        "the key did not load, and nothing changed. The log of the server has the reason",
    )
}

/// What the person does with the file of the key while its import is open.
const KEEP: &str = "Keep your key file until the import is done";

/// The answer of `error` for `caller` to the command `own`. Where the words of `PUT` on the signing fit,
/// they are these.
fn refusal(
    state: &ApiState,
    caller: &auth::Caller,
    (id, (own, again)): (&ZoneId, (&config::CommandId, SentAgain)),
    error: SignOnError,
) -> Problem {
    match error {
        // The work found the time of the request over before its write.
        SignOnError::Command(CommandError::TooLate) => not_begun(),
        SignOnError::NotOpen => {
            refused("this version cannot sign zones yet, so it took no key and changed nothing")
        }
        SignOnError::NoImport { ref fault, .. } => match fault {
            ImportError::Unread(_) | ImportError::Key(KeyError::NotMade) => broken(fault),
            _ => invalid_key(error.to_string()),
        },
        SignOnError::Command(CommandError::NotSettled { command }) if command == *own => {
            let next = match again {
                SentAgain::ByKey | SentAgain::AsItWas => {
                    "send this request again with the same Idempotency-Key, which gets its answer"
                }
                SentAgain::IsNew => "read the signing of the zone before you send it again",
            };
            Problem::not_settled(format!(
                "this import is recorded and goes on, so the key can still come. {KEEP}. Read GET \
                 /api/zones/{id}/signing and GET /api/audit. Then {next}"
            ))
        }
        error @ SignOnError::Command(
            CommandError::Storage(_) | CommandError::AlreadyFailed { .. },
        ) => {
            let told = change::refusal(state, caller, (id, (own, again)), error);
            Problem {
                detail: format!("{}. {KEEP}", told.detail),
                ..told
            }
        }
        error => {
            let told = change::refusal(state, caller, (id, (own, again)), error);
            match told.kind.ends_with("/signing-refused") {
                true => refused(told.detail),
                false => told,
            }
        }
    }
}

fn refused(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "signing-refused",
        "The key was not imported",
        detail,
    )
}

// The tests make their keys with `key_file_for_tests`, which a release build has not.
#[cfg(all(test, debug_assertions))]
#[allow(clippy::unwrap_used)]
mod tests;
