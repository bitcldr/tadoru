//! The two routes of `sign-in.toml`: `GET` and `PATCH /api/sign-in-settings`.
//!
//! The file says who comes in from outside, so an admin alone reads it. A change needs the proof of the person
//! in the header `Tadoru-Proof`, whatever it changes. The word of the kernel on the socket does not count:
//! its two users can edit the file.
//!
//! No refusal here repeats a text of the body, because somebody can paste a secret into any part of it. No
//! answer holds the client secret or says for which provider it was set.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use settings::sign_in::{self, SignIn};
use tokio::sync::oneshot;

use super::files::{one_setting_twice, repeated_member, running_bytes};
use super::proved_change::{self, Asks, Showing};
use super::{Applied, now_seconds, session_alone, settings_payload, tagged};
use crate::guard::Needs;
use crate::node_secrets::{Asked, SecretAsk, nobody_answers};
use crate::problem::Problem;
use crate::settings_file::SettingsFile;
use crate::{ApiState, auth};

/// Where the provider sends a person back to, below the address of the console.
const CALLBACK: &str = "/api/session/oidc/callback";

/// The settings of the login at a provider that run, and what a person needs beside them.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SignInSettings {
    /// Each setting of `sign-in.toml` with its value, also at its default. An address, a name or an id that is
    /// not set is an empty text.
    pub settings: settings::raw::SignIn,
    /// The address to register at the provider, where it sends a person back to. `null` where `node.toml` has
    /// no `console_url`.
    pub callback: Option<String>,
    pub client_secret: ClientSecretState,
}

/// Whether the client secret that this server holds fits the settings that run. No value of it and no
/// provider that it was set for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientSecretState {
    /// No client secret is set.
    Absent,
    /// It is set for the `issuer`, the `client_id` and the `metadata_url` that run.
    Ready,
    /// It is set, but for another provider or for none. The server sends it to nobody. Write it again.
    OtherProvider,
    /// A file is there or may be there, and it does not read.
    Unreadable,
}

/// The body of `PATCH /api/sign-in-settings`: the settings to change, by their dotted names.
pub(crate) struct SignInPatch;

impl utoipa::PartialSchema for SignInPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <settings::raw::SignIn as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/sign-in-settings`: the settings of `sign-in.toml` to change, with each \
                 key of `[oidc]` by its dotted name. A key that the body leaves out stays as it is, and a key \
                 sent as `null` goes back to its default.",
            ));
            object.properties.remove("oidc");
            if let RefOr::T(Schema::Object(oidc)) =
                <settings::raw::Oidc as utoipa::PartialSchema>::schema()
            {
                for (key, value) in oidc.properties {
                    object.properties.insert(format!("oidc.{key}"), value);
                }
            }
        }
        file
    }
}

impl utoipa::ToSchema for SignInPatch {}

/// The settings of the login at a provider, and the state of the client secret.
///
/// `client_secret` says whether the stored secret fits these settings. The answer holds no value of it.
///
/// Role: `admin`. An API token of an administrator can read them. The local socket needs a credential too.
#[utoipa::path(
    get,
    path = "/api/sign-in-settings",
    tag = "configuration",
    responses(
        (
            status = 200,
            body = SignInSettings,
            description = "The settings that run",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"settings": {"outside_login_days": 30, "oidc": {"enabled": false, "name": "Company login", "issuer": "https://id.example.net/", "metadata_url": "", "client_id": "tadoru", "client_auth": "basic", "scopes": ["openid", "profile"], "groups_claim": "groups", "sign_up": "mapped"}}, "callback": "https://dns1.lan:5343/api/session/oidc/callback", "client_secret": "ready"}),
        ),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an administrator"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The file of the running revision could not be read"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers for the secrets of the server, or the state of the client secret did not come in time (`unavailable`)"),
    ),
)]
pub(super) async fn read_sign_in_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    match running(&state, &headers, client).await {
        Ok((revision, answer)) => tagged(&state, revision, Json(answer)).await,
        Err(refused) => refused,
    }
}

async fn running(
    state: &ApiState,
    headers: &HeaderMap,
    client: crate::guard::Client,
) -> Result<(u64, SignInSettings), Response> {
    auth::reader(state, headers, client, Needs::Admin, now_seconds)
        .await
        .map_err(IntoResponse::into_response)?;
    // One snapshot names the revision of the file, of the address of the console and of the tag.
    let snapshot = state.live.snapshot();
    let revision = snapshot.revision.value();
    let sign_in = Arc::new(running_file(state, revision).await?);
    let client_secret = client_secret(state, &sign_in)
        .await
        .map_err(IntoResponse::into_response)?;
    let console = snapshot.node.console_url();
    Ok((
        revision,
        SignInSettings {
            settings: settings::raw::SignIn::from(&*sign_in),
            callback: console.map(|url| format!("{}{CALLBACK}", url.as_str())),
            client_secret,
        },
    ))
}

/// The settings of the file in `revision`, which is the one that runs.
pub(super) async fn running_file(state: &ApiState, revision: u64) -> Result<SignIn, Response> {
    let bytes = running_bytes(state, SettingsFile::SignIn, revision).await?;
    checked(&bytes).ok_or_else(|| {
        // The reason can hold a part of the file, so neither the log nor the answer has it.
        tracing::error!(target: "api::routes", file = sign_in::FILE, revision, "a running file does not read");
        Problem::storage(
            "The configuration could not be read",
            format!(
                "{} of revision {revision} does not read as the file it was checked as. Roll back to a revision \
                 that verifies, or restore from a backup",
                sign_in::FILE
            ),
        )
        .into_response()
    })
}

fn checked(bytes: &[u8]) -> Option<SignIn> {
    let text = std::str::from_utf8(bytes).ok()?;
    sign_in::from_text(text, std::path::Path::new(sign_in::FILE)).ok()
}

/// The word of the task that holds the secrets about the client secret and `sign_in`.
async fn client_secret(
    state: &ApiState,
    sign_in: &Arc<SignIn>,
) -> Result<ClientSecretState, Problem> {
    let control = state.node_secrets.clone().ok_or_else(nobody_answers)?;
    let (reply, answer) = oneshot::channel();
    let ask = SecretAsk::ClientSecret {
        of: Arc::clone(sign_in),
        reply,
    };
    match control.ask(ask, answer).await {
        Asked::Answered(state) => Ok(state),
        Asked::Closed => Err(Problem::unavailable(
            "the server is stopping, so nothing answers for the client secret",
        )),
        Asked::Full | Asked::Unanswered => Err(Problem::unavailable(
            "the state of the client secret did not come in time. Ask again",
        )),
    }
}

/// Change the settings of the login at a provider that this names, and leave the rest of the file alone.
///
/// The server judges the change before it looks at the proof. So a value that it does not take is 422, and no
/// code is used up. After a change of `issuer`, `client_id` or `metadata_url`, write the client secret again.
///
/// Role: `admin`, from a session, with a proof in `Tadoru-Proof`. An API token cannot change them.
#[utoipa::path(
    patch,
    path = "/api/sign-in-settings",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("tadoru-proof" = Option<String>, Header, description = "Needed for each change, but for a repeat with the same `Idempotency-Key`, which gets its answer with no proof. The JSON object with `password`, the current password of your own account, and with a second factor `code`, in base64url with no padding, 8 KiB at most. It is used once, also where the change then fails"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change"),
    ),
    request_body(
        content = SignInPatch,
        description = "The settings to change, by their dotted names. Anything left out is left alone. A key sent as `null` goes back to its default. A key that this server does not know is refused with 422, also as `null`, and the refusal does not repeat it",
        example = json!({"oidc.issuer": "https://id.example.net/", "oidc.client_id": "tadoru", "outside_login_days": 14}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read, or a body that names no setting or one setting twice. Or: `Tadoru-Proof` came twice or is no proof (`bad-request`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the password in `Tadoru-Proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and the proof has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account, your role or your session changed during the request, and neither the change nor the code was used"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an administrator, or a session with no forgery token. Or: no `Tadoru-Proof` came (`proof-needed`, with `setting` set to `proof`). An API token gets the same type with no `setting`, also with a proof"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match, or a change already refused"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting that this server does not know, or a value that it does not take. It never repeats the value, and no proof was used. Or: the proof has a `code` that is no code (`invalid-code`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential, or too many wrong passwords in proofs. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing. Or the server is stopping (`stopping`). Or: a change with the same `Idempotency-Key` runs (`still-writing`), or too many changes wait (`too-many-changes`, `changes-busy`). Then the proof of this request was not used. Or: too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`)"),
    ),
)]
pub(super) async fn patch_sign_in_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    showing: Showing,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let caller = match auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // The guard asked both before the body.
    if let Err(problem) = session_alone(&caller) {
        return problem.into_response();
    }
    let payload = crate::problem::text_of(&body).and_then(|body| {
        names_known_settings(&headers, &body)?;
        settings_payload(&headers, SettingsFile::SignIn.path(), &body)
    });
    match payload {
        Ok(payload) => {
            proved_change::apply(&state, &headers, payload, &caller, showing, Asks::Always).await
        }
        Err(problem) => problem.into_response(),
    }
}

/// Refuse a body with a name or a value that no setting of the file takes, in words that hold nothing of the
/// body. The readers after this repeat names, so each name that they see is one of the file.
fn names_known_settings(headers: &HeaderMap, body: &str) -> Result<(), Problem> {
    let asked: serde_json::Value = crate::problem::json_of(headers, body.as_bytes())?;
    let Some(object) = asked.as_object() else {
        return Err(Problem::bad_request(
            "the body has to be a JSON object of settings",
        ));
    };
    // The read above keeps the last one of two with one name, and the reader after this names both spellings.
    if repeated_member(body).is_some() || one_setting_twice(object.keys()).is_some() {
        return Err(Problem::bad_request(
            "the body names a setting twice, or a part of its value. A change names each once",
        ));
    }
    for (name, value) in object {
        let Some(setting) = sign_in::one_setting(name) else {
            return Err(refused(
                None,
                "the body names a setting that sign-in.toml does not have. This answer does not repeat the \
                 name. Each key of [oidc] goes by its dotted name, such as oidc.issuer",
            ));
        };
        if !is_plain(value) {
            return Err(refused(
                Some(setting),
                "takes one text, one number, true or false, or a list of texts, or null for its default. This \
                 answer does not repeat the value",
            ));
        }
    }
    Ok(())
}

fn is_plain(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Array(items) => items.iter().all(serde_json::Value::is_string),
        serde_json::Value::Object(_) => false,
        _ => true,
    }
}

fn refused(setting: Option<&'static str>, words: &str) -> Problem {
    Problem::invalid(&settings::ConfigError {
        setting: setting.map(str::to_owned),
        ..settings::ConfigError::invalid(std::path::Path::new(sign_in::FILE), "", words)
    })
}
