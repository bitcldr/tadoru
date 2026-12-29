//! The three routes of the secrets of the server as one set: `GET /api/secrets`, which lists every
//! secret that no account holds, and `PUT` and `DELETE /api/secrets/{name}`, which change one that
//! all nodes share.
//!
//! Each of the three needs an admin. On the socket, the kernel's word proves the caller where no
//! credential arrived: root and the uid of the server can write `secrets/` on the disk already. A
//! credential that arrives decides, as on every door. Each handler checks this itself, beside the
//! guard.
//!
//! A change goes the way of the secrets of the node ([`crate::node_secrets`]): the same channel,
//! the same permit, the same writer. A secret of the node has no route here, and a shared one has
//! none there: the name of the other set is a name that does not exist.
//!
//! No route returns a value, a length, a hash, a path or a count.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, header};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::{BadValue, ServerSecret, SharedSecret};

use crate::guard::Charge;
use crate::node_secrets::{
    SecretChange, SecretChanged, bad_value, body, change, changer, not_json, unreadable,
};
use crate::problem::Problem;
use crate::{ApiState, auth};

mod list;
pub(crate) use list::{__path_read_secrets, read_secrets};
pub use list::{
    Listed, ListedEntry, ListedFault, ListedReason, ListedSecret, ListedState, SecretList,
    SecretScope,
};

/// A secret that all nodes share, by its name. The set is closed.
#[derive(Debug, Clone, Copy, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SharedSecretName {
    /// The secret of this server as a client of an OpenID Connect provider.
    OidcClientSecret,
}

/// The body of a write of a secret that all nodes share: one JSON object with the one member
/// `value`, and no other member.
#[derive(Debug, utoipa::ToSchema)]
pub struct SharedSecretValue {
    /// The secret, as a string: 1 to 1024 bytes of printable ASCII, which are the letters, the
    /// digits, the punctuation and the space.
    pub value: String,
}

/// Write a secret that all nodes share. The server stores the value and does not try it, so the
/// answer says `reload: none`. No route returns the value.
///
/// The client secret is stored with its provider: `issuer`, `client_id` and `metadata_url` of
/// `sign-in.toml` of the configuration in force at the write. The answer says in `bound` whether
/// this write stored it with one, and names the issuer and the client id. With `bound: false` the
/// settings named no provider. Write the value again after you set one, and after a change of one
/// of the three.
///
/// The checks come in this order: the caller, the size of the body, the name, the content type, the
/// body, the value, and whether another change runs. The audit has a row for a change that passed
/// them all. The answer can come a moment before that row has its end.
///
/// A change is idempotent: the same value again, with the same settings, ends in the same state. A
/// retry after a change whose answer did not come writes the value of the retry, also over a change
/// that another admin made in between.
#[utoipa::path(
    put,
    path = "/api/secrets/{name}",
    tag = "configuration",
    params(("name" = SharedSecretName, Path, description = "The name of the secret")),
    request_body(content = SharedSecretValue, description = "One member, `value`, and no other: 1 to 1024 bytes of printable ASCII", example = json!({"value": "the secret of the client"})),
    responses(
        (status = 200, body = SecretChanged, description = "The value is in place and durable. Nothing tried it", example = json!({"reload": "none", "bound": true, "issuer": "https://id.example", "client_id": "tadoru"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not one object with the one member `value`, a string. The problem holds nothing of the body"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No secret that all nodes share has this name. A secret of the node has its own route"),
        (status = 408, body = Problem, content_type = "application/problem+json", description = "The body did not come whole within 10 seconds"),
        (status = 413, body = Problem, content_type = "application/problem+json", description = "`secret-too-long`: the value is longer than 1024 bytes. `body-too-large`: the body is past 16 KiB"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`invalid-secret`: the value is empty or holds a character that is not printable ASCII"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a secret is running, also one of the node. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`secret-unwritten`: the value of before stands. `secret-uncertain`: the change is in place and a crash can still lose it, or whether it took is not known. `unavailable`: nothing answers the routes of the secrets, or the audit takes no row"),
    ),
)]
pub(crate) async fn write_secret(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    Path(name): Path<String>,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Read after the credential is checked, so a stranger learns about their rights first.
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = SharedSecret::from_name(&name) else {
        return no_such_secret().into_response();
    };
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return not_json().into_response();
    }
    let value = match body::read(&body) {
        Ok(value) => value,
        Err(body::Unread::TooLong) => return bad_value(BadValue::TooLong).into_response(),
        Err(body::Unread::Unreadable) => return unreadable().into_response(),
    };
    drop(body);
    if let Err(bad) = secret.check(&value) {
        return bad_value(bad).into_response();
    }
    // The value is a copy of the body, so the ask keeps its charge.
    let keep = charge.map(|axum::Extension(charge)| charge);
    let secret = ServerSecret::Shared(secret);
    change(&state, by, secret, SecretChange::Write(value), keep).await
}

/// Clear a secret that all nodes share. A clear of a secret that is not set succeeds too, so a
/// retry of a clear whose answer was lost ends with the secret not set, also over a write that
/// another admin made in between. It takes no body, and the server reads none.
#[utoipa::path(
    delete,
    path = "/api/secrets/{name}",
    tag = "configuration",
    params(("name" = SharedSecretName, Path, description = "The name of the secret")),
    responses(
        (status = 200, body = SecretChanged, description = "The secret is not set, and that is durable", example = json!({"reload": "none"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No secret that all nodes share has this name. A secret of the node has its own route"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Another change of a secret is running, also one of the node. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`secret-unwritten`: the value of before stands. `secret-uncertain`: the clear is in place and a crash can still lose it, or whether it took is not known. `unavailable`: nothing answers the routes of the secrets, or the audit takes no row"),
    ),
)]
pub(crate) async fn clear_secret(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    Path(name): Path<String>,
) -> axum::response::Response {
    let by = match changer(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = SharedSecret::from_name(&name) else {
        return no_such_secret().into_response();
    };
    change(&state, by, secret.into(), SecretChange::Clear, None).await
}

fn no_such_secret() -> Problem {
    let names: Vec<&str> = SharedSecret::ALL
        .iter()
        .map(|secret| secret.name())
        .collect();
    Problem::not_found(format!(
        "no secret that all nodes share has this name. The names are: {}. A secret of the node has \
         its route at /api/node/secrets",
        names.join(", ")
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
