//! The routes of the four settings files, `/api/server`, `/api/node`, `/api/blocking` and
//! `/api/clients`: the reads, the `PATCH` of the settings that a change names, and the `PUT` of
//! the whole text of a file.

use crate::guard::Needs;
use std::path::PathBuf;
use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, header};
use axum::response::IntoResponse;
use config::Payload;
use serde::Serialize;

use super::proved_change::{Asks, Showing};
use super::{
    Applied, BlockedMode, GroupSources, PrivateRelay, QueryColumn, StillStored, apply,
    apply_and_say, now_seconds, proved_change, tagged,
};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::settings_file::SettingsFile;
use crate::{ApiState, auth};

/// Whether this caller asked for the file's own text rather than its settings.
///
/// `Accept: text/plain`, and nothing cleverer. A reader that wants the settings gets
/// JSON, and one that means to edit the file wants the bytes it would send back to
/// `PUT`: the comments, the order, and the parts a JSON object does not carry.
///
/// The command line is the caller this exists for. `tadoru config edit` against a
/// running server has to start from what is running, and the generation is where that
/// lives.
fn wants_text(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/plain"))
}

/// One configuration file, as the text of the generation that is running.
///
/// From the generation and not from the config root. The config root is an editable
/// checkout, so it can hold an edit nobody adopted; the generation is what the server
/// runs.
///
/// The one file, read alone and held to the manifest recorded for the revision
/// (`ConfigManager::file_of`). Reading the whole generation for it held up to
/// `MAX_TOTAL_BYTES` for each request, and served a damaged file as if it were what
/// runs. Review found the first.
///
/// A generation without `blocking.toml` or `clients.toml` answers empty text, because an absent
/// file of either name is the empty file. So `tadoru config edit` starts from it, with the tag to
/// send back. Every other file keeps the 404, and a file that does not read keeps the 500.
///
/// The text and the tag are of one revision: the number is read once, and [`file_text_at`] uses it
/// for both.
pub(crate) async fn file_text(state: &ApiState, file: SettingsFile) -> axum::response::Response {
    file_text_at(state, file, (state.live.snapshot().revision).value()).await
}

/// [`file_text`] of `revision`, which the text and the tag both name.
pub(crate) async fn file_text_at(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> axum::response::Response {
    match running_bytes(state, file, revision).await {
        // The same entity tag a JSON read carries, so a caller that edits this text can
        // send it back as `If-Match` and have the write refused when the revision moved.
        Ok(contents) => {
            tagged(
                state,
                revision,
                (
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    text_of(contents),
                ),
            )
            .await
        }
        Err(problem) => problem,
    }
}

/// The bytes of a file of the running configuration as text.
///
/// Lossy, as every text read here is: a byte that is not UTF-8 reads as U+FFFD rather than
/// failing the read. A generation holds a file that was checked as TOML, which is UTF-8, and
/// [`running_bytes`] holds it to its record, so such a byte is damage that the record already
/// refuses. The text then shows what is there.
fn text_of(contents: Vec<u8>) -> String {
    match String::from_utf8(contents) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// `file` in the generation of `revision`, read alone and held to what was recorded for it, or the
/// answer that says why it cannot be read.
///
/// An absent `blocking.toml` or `clients.toml` in a generation that is there is the empty file.
/// Every other absent file is 404, and a file that does not read is a 500 with the way out.
///
/// The read of the file and of its record is blocking work, so it runs on a blocking thread and
/// does not hold a worker of the runtime.
pub(crate) async fn running_bytes(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || running_bytes_of(&config, file, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`running_bytes`] on the thread that calls it.
pub(crate) fn running_bytes_of(
    config: &config::ConfigManager,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let name = file.path();
    let read = match config.file_of(Revision::new(revision), std::path::Path::new(name)) {
        // An absent file is empty only in a generation that is there. Without its directory, the
        // file is gone with the rest of the revision, and that is damage. Review found the empty
        // answer hiding it.
        Ok(None) if file.optional() => {
            let directory = config.generations().directory(Revision::new(revision));
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.is_dir() => Ok(Some(Vec::new())),
                Ok(_) => Err(String::from(": its generation is not a directory.")),
                Err(_) => Err(String::from(": its generation is gone.")),
            }
        }
        Ok(read) => Ok(read),
        Err(error) => {
            // The summary of the error goes to the log, which the console shows, and the answer
            // names the file and the way out, and no path of the state root, which is not the
            // caller's to know. Review found the path in the answer and no way out.
            tracing::error!(
                target: "api::routes",
                error = %error.logged(),
                file = name,
                revision,
                "a running file could not be read"
            );
            Err(match &error {
                config::CommandError::Invalid(invalid) => format!(": {}.", invalid.problem),
                _ => String::from(": could not be read."),
            })
        }
    };
    match read {
        Ok(Some(contents)) => Ok(contents),
        Ok(None) => {
            Err(Problem::not_found(format!("revision {revision} has no {name}")).into_response())
        }
        Err(problem) => Err(unreadable(name, revision, &problem)),
    }
}

/// The 500 of a running file that cannot be read: the file, the revision, what is wrong with it,
/// and the way out. No path of the state root, which is not the caller's to know.
fn unreadable(name: &str, revision: u64, problem: &str) -> axum::response::Response {
    Problem::storage(
        "The configuration could not be read",
        format!(
            "{name} of revision {revision}{problem} Roll back to a revision that verifies, or \
             restore from a backup"
        ),
    )
    .into_response()
}

/// `clients.toml` of `revision` as the file wrote it, or the 500 that says it cannot be read.
///
/// An absent file is the empty file, with no key. A file that does not read as `raw::Clients` is
/// damage, as one that does not match its record is: the generation was checked as that type.
///
/// The read and the parse run on a blocking thread, as the read of [`running_bytes`] does.
pub(crate) async fn clients_file_at(
    state: &ApiState,
    revision: u64,
) -> Result<settings::raw::Clients, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || clients_file_on(&config, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`clients_file_at`] on the thread that calls it.
pub(crate) fn clients_file_on(
    config: &config::ConfigManager,
    revision: u64,
) -> Result<settings::raw::Clients, axum::response::Response> {
    let contents = running_bytes_of(config, SettingsFile::Clients, revision)?;
    clients_file_of(&contents).map_err(|error| {
        tracing::error!(target: "api::routes", %error, file = settings::clients::FILE, revision, "a running file does not read");
        unreadable(
            settings::clients::FILE,
            revision,
            ": does not read as the file it was checked as.",
        )
    })
}

/// The bytes of `clients.toml` as its raw type. Strict UTF-8, unlike [`text_of`], because a value
/// with a replacement character in it is not what the file says.
fn clients_file_of(contents: &[u8]) -> Result<settings::raw::Clients, String> {
    let text = std::str::from_utf8(contents).map_err(|error| error.to_string())?;
    // Its line alone, as a log line shows it: the message of the parser can quote a value of the
    // file.
    toml::from_str(text).map_err(|error| file_io::toml_line::unread_at(text, &error))
}

/// How this server resolves.
///
/// Two answers, and `Accept` picks one. The settings as JSON is what a dashboard reads.
/// The file's own text is what an editor needs. `PUT` takes the text, and a JSON object
/// carries no comments.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `resolver`.
#[utoipa::path(
    get,
    path = "/api/server",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = settings::raw::Server,
            description = "The resolver settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"forwarders": ["1.1.1.1", "9.9.9.9"], "resolution_deadline_ms": 3000, "upstream_timeout_ms": 2000, "max_retries": 2, "latency_alpha": 20, "cache_bytes": 67108864, "minimum_ttl": 0, "maximum_ttl": 86400, "failure_ttl": 60, "rebind_protection": true, "rebind_allow": ["nas.example.com"], "rebind_inside": ["2001:db8:1234::/56"], "rebind_nat64": ["64:ff9b::/96"], "local_zones": true, "store_names": true, "store_clients": true, "retention_days": 30, "forward": []}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn read_server(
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
        Needs::view(Section::Resolver),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    // From the snapshot, so this answers what the server is using rather than what
    // is on disk. The two differ for the moment between a write and its
    // activation, which is exactly when somebody is watching.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Server).await;
    }
    tagged(
        &state,
        snapshot.revision.value(),
        Json(settings::raw::Server::from(&snapshot.server)),
    )
    .await
}

/// What this machine does.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `node`.
#[utoipa::path(
    get,
    path = "/api/node",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = settings::raw::Node,
            description = "The node settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"listen": ["127.0.0.1:5300"], "metrics_listen": "127.0.0.1:9153", "api_listen": [], "udp_workers": 0, "allow_recursion": ["127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7"]}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn read_node(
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
        Needs::view(Section::Node),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Node).await;
    }
    tagged(
        &state,
        snapshot.revision.value(),
        Json(settings::raw::Node::from(&snapshot.node)),
    )
    .await
}

/// What this server blocks: `blocking.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. A generation without the file
/// runs every default, so the JSON is the defaults and the text is empty.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `blocking`. On the socket, the server's own uid or root needs no credential.
#[utoipa::path(
    get,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = crate::setting_rules::BlockingRead,
            description = "The blocking settings and lists that are running. Every setting is present in an answer, with `null` where no one value applies: the addresses of the `address` mode, and the numbers that each source takes from the gate. The `action` of a source is `allow` for a source that allows, and `null` for one that blocks, so a source written back keeps no key that an older build refuses. `enabled` is `true` or `false`, and a whole read sent back with `PATCH` writes it, so a build older than the key refuses the file. An allow source takes no `exceptions`, so its `exceptions` is `null`. `gate_defaults` is not a setting of the file: it gives the six numbers that a gate of a source takes where neither the source nor the file names one, as `url` for a source with a `url` and as `path` for a source with a `path`. They differ in `min_rules` alone. A read sent back with `PATCH` or `POST /api/blocking/check` may hold it, and the server drops it, whatever its value. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `blocking.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"enabled": true, "refresh_hours": 24, "min_refresh_minutes": 60, "mode": "zero", "block_v4": null, "block_v6": null, "answer_ttl_seconds": 2, "block_report": true, "cname_blocking": true, "canary": true, "private_relay": "allow", "bypass": [], "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null, "gate_defaults": {"url": {"min_rules": 100, "max_source_bytes": 67108864, "max_invalid_percent": 20, "min_share_percent": 50, "max_compiled_bytes": 268435456, "max_count_drift_percent": 5}, "path": {"min_rules": 1, "max_source_bytes": 67108864, "max_invalid_percent": 20, "min_share_percent": 50, "max_compiled_bytes": 268435456, "max_count_drift_percent": 5}}, "source": [{"id": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "path": null, "action": null, "subtree": true, "exceptions": "source", "format": "auto", "refresh_hours": null, "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null}], "block": [{"name": "ads.example.com", "note": "the banner of the news site"}], "allow": [], "regex": []}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn read_blocking(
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
    // One snapshot, so the JSON, the text and the tag all name its revision. The JSON is the
    // checked value that runs, so a copy of the file that is damaged on disk fails the text alone,
    // as for `/api/server`.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Blocking, snapshot.revision.value()).await;
    }
    tagged(
        &state,
        snapshot.revision.value(),
        Json(crate::setting_rules::BlockingRead::of(
            settings::raw::Blocking::from(&snapshot.blocking),
        )),
    )
    .await
}

/// Change the settings and the lists of `blocking.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::BlockingPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A list of tables, `source`, `block`, `allow` or `regex`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused. A server that has no `blocking.toml` gets one with the first change that writes into it, and a change that leaves it empty adds none and spends no revision. A whole read sent back writes every setting it holds into the file, so send the settings that change alone. A body can hold `gate_defaults`, as the read gives it, and the server drops it, whatever its value: it is no setting, and it writes nothing",
        example = json!({"mode": "nxdomain", "block": [{"name": "ads.example.com", "note": "the banner of the news site"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:3e5a91c07bd24f68a1c9e0d2", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting or a list the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn patch_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/node`.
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
    // `gate_defaults` of a whole read sent back is no key of the file, so it goes before the body
    // is read as settings.
    let body = crate::setting_rules::without_gate_defaults(&headers, &body);
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone, and reads no state. Whether the
    // generation holds the file is the applier's to decide, under its lock.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `blocking.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. A server that has no `blocking.toml` gets one, and an empty body writes an empty file, so every setting is at its default and every list is empty",
        example = "# what this house blocks\nmode = \"nxdomain\"\n\n[[block]]\nname = \"ads.example.com\"\nnote = \"the banner\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9d04e7b3c15a28f6e0b1c4a7", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn replace_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/server`. Whether the generation holds the
    // file is the applier's to decide, under its lock.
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
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        keep,
    )
    .await
}

/// Change the settings this names, and leave the rest of the file alone.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = ServerPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A key of a table, such as `zones`, goes one at a time by its dotted name, such as `zones.default_ttl`: the table sent whole as an object is refused. A list of tables, `forward` or `negative_trust_anchor`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused",
        example = json!({"max_retries": 4, "zones.default_ttl": 600}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:2644e6b680cedf4d73fba923", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use. A value of `zones.transfer.allow` of a wrong shape, such as a `client_certificate` that is not a list of strings, is refused at its place with fixed words that repeat no part of it, and nothing is recorded. Where the text of the body names `primary_pins`, `client_certificate` or `transfer`, every refusal of the body has fixed words that repeat no part of it, with its status and its type"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn patch_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Resolver),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // Which settings this change turns off, decided before it applies because that
    // is when the old value is still readable. The counting happens after, so a row
    // written in between is in the number.
    let turned_off = turning_off(&state, &body);
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Server,
        &body,
        &caller,
        turned_off,
        keep,
    )
    .await
}

/// Which privacy settings this change turns off.
///
/// Read before the change applies, because that is when the value it replaces is
/// still there. Empty when the body turns nothing off.
fn turning_off(state: &ApiState, body: &str) -> Vec<query_log::Column> {
    let Ok(asked) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let running = state.live.snapshot();

    let mut turned_off = Vec::new();
    for (setting, column, was_on) in [
        (
            "store_names",
            query_log::Column::Name,
            running.server.store_names(),
        ),
        (
            "store_clients",
            query_log::Column::Client,
            running.server.store_clients(),
        ),
    ] {
        if was_on && asked.get(setting).and_then(serde_json::Value::as_bool) == Some(false) {
            turned_off.push(column);
        }
    }
    turned_off
}

/// What the log still carries for each of those columns.
///
/// Counted **after** the change, so a row written between the request and the
/// change is in the number. A column whose count cannot be read is still reported,
/// without a number: absent is not zero. Found by review.
pub(super) async fn still_carried(
    state: &ApiState,
    columns: Vec<query_log::Column>,
) -> Vec<StillStored> {
    if columns.is_empty() {
        return Vec::new();
    }
    let clear_with = String::from("POST /api/queries/redact");
    let Some(store) = state.queries.clone() else {
        return columns
            .into_iter()
            .map(|column| StillStored {
                column: QueryColumn::from(column),
                rows: None,
                at_least: false,
                clear_with: clear_with.clone(),
            })
            .collect();
    };

    // The count reads the catalog of the log and the snapshot of its writer.
    let counted = store.flow().map(|flow| {
        columns
            .iter()
            .map(|column| (*column, flow.carrying(*column)))
            .collect::<Vec<_>>()
    });
    let counted = match counted {
        Ok(counted) => counted,
        Err(unready) => {
            // A log that starts, or that is off, has a count nobody knows yet. That is not a fault
            // of the count, and the start logs its own failure, so no warning here.
            tracing::debug!(target: "api::routes", ?unready, "the query log cannot count what it carries now");
            return columns
                .into_iter()
                .map(|column| StillStored {
                    column: QueryColumn::from(column),
                    rows: None,
                    at_least: false,
                    clear_with: clear_with.clone(),
                })
                .collect();
        }
    };
    counted
        .into_iter()
        .filter_map(|(column, rows)| match rows {
            // Nothing carries it, so there is nothing to tell anybody about.
            Ok(query_log::Carried::Exact(0)) => None,
            Ok(query_log::Carried::Exact(rows)) => Some(StillStored {
                column: QueryColumn::from(column),
                rows: Some(rows),
                at_least: false,
                clear_with: clear_with.clone(),
            }),
            Ok(query_log::Carried::AtLeast { rows, .. }) => Some(StillStored {
                column: QueryColumn::from(column),
                rows: Some(rows),
                at_least: true,
                clear_with: clear_with.clone(),
            }),
            Err(error) => {
                tracing::debug!(target: "api::routes", %error, "the query log cannot count what it carries now");
                Some(StillStored {
                    column: QueryColumn::from(column),
                    rows: None,
                    at_least: false,
                    clear_with: clear_with.clone(),
                })
            }
        })
        .collect()
}

/// Change what this machine does, one setting at a time.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("tadoru-proof" = Option<String>, Header, description = "Needed where the change sets another `console_url`, and a session alone can send it. The JSON object with `password`, the current password of your own account, and with a second factor `code`, in base64url with no padding, 8 KiB at most. A proof that comes is always checked and used, also where the change does not need it, but for a repeat with the same `Idempotency-Key`, which gets its answer with no proof. It is used once, also where the change then fails"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::NodePatch,
        description = "The settings to change. Anything left out is left alone. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`",
        example = json!({"udp_workers": 4}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9f31c0a7de54b18e2b7ac641", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read. Or: `Tadoru-Proof` came twice or is no proof (`bad-request`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the password in `Tadoru-Proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and the proof has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account, your role or your session changed during the request, and neither the change nor the code was used"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`. Or: an administrator changed who can log in and sent no `Tadoru-Proof` (`proof-needed`, with `setting` set to `proof`). An API token gets the same type with no `setting`, also with a proof. Who is no administrator gets `not-permitted` for such a change"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use. Or: the proof has a `code` that is no code (`invalid-code`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back. Or: a change with the same `Idempotency-Key` runs with a proof (`still-writing`), or the server runs 256 changes with a proof (`changes-busy`). Then the proof of this request was not used. Or: too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: too many wrong passwords in proofs. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait"),
    ),
)]
pub(super) async fn patch_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    showing: Showing,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Node),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    match settings_payload(&headers, SettingsFile::Node.path(), &body) {
        Ok(payload) => {
            proved_change::apply(
                &state,
                &headers,
                payload,
                &caller,
                showing,
                Asks::WhereNeeded,
            )
            .await
        }
        Err(problem) => problem.into_response(),
    }
}

/// Replace the whole file with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this server forwards to\nforwarders = [\"1.1.1.1\", \"9.9.9.9\"]\nmax_retries = 3\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:57bd2e94af10c8d63e0b95f2", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn replace_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Resolver),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(&state, &headers, SettingsFile::Server, &body, &caller, keep).await
}

/// Replace `node.toml` with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("tadoru-proof" = Option<String>, Header, description = "Needed where the change sets another `console_url`, and a session alone can send it. The JSON object with `password`, the current password of your own account, and with a second factor `code`, in base64url with no padding, 8 KiB at most. A proof that comes is always checked and used, also where the change does not need it, but for a repeat with the same `Idempotency-Key`, which gets its answer with no proof. It is used once, also where the change then fails"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this machine answers on\nlisten = [\"127.0.0.1:5300\"]\nudp_workers = 4\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:c8a4f61b0d97e532ab146d80", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read. Or: `Tadoru-Proof` came twice or is no proof (`bad-request`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the password in `Tadoru-Proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and the proof has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account, your role or your session changed during the request, and neither the change nor the code was used"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`. Or: an administrator changed who can log in and sent no `Tadoru-Proof` (`proof-needed`, with `setting` set to `proof`). An API token gets the same type with no `setting`, also with a proof. Who is no administrator gets `not-permitted` for such a change"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use. Or: the proof has a `code` that is no code (`invalid-code`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back. Or: a change with the same `Idempotency-Key` runs with a proof (`still-writing`), or the server runs 256 changes with a proof (`changes-busy`). Then the proof of this request was not used. Or: too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: too many wrong passwords in proofs. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait"),
    ),
)]
pub(super) async fn replace_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    showing: Showing,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Node),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match replace_payload(SettingsFile::Node, &body) {
        Ok(payload) => {
            proved_change::apply(
                &state,
                &headers,
                payload,
                &caller,
                showing,
                Asks::WhereNeeded,
            )
            .await
        }
        Err(problem) => problem.into_response(),
    }
}

/// Replace `file` with the text of `body`: one `ReplaceFile`.
///
/// The payload comes from the body alone, as for [`patch_file`]. The applier adds a
/// `blocking.toml` or a `clients.toml` that the generation does not hold, under its lock. The
/// write keeps `keep`, the charge of the body, as [`patch_file`] does.
pub(crate) async fn replace_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &[u8],
    caller: &auth::Caller,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match replace_payload(file, body) {
        Ok(payload) => apply(state, headers, payload, caller, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `ReplaceFile` of `file` with the text of `body`. A body that is not UTF-8 is not a
/// configuration file, and it used to answer with the framework's bare status rather than a
/// problem document. Found by review.
pub(crate) fn replace_payload(file: SettingsFile, body: &[u8]) -> Result<Payload, Problem> {
    Ok(Payload::ReplaceFile {
        path: PathBuf::from(file.path()),
        content: crate::problem::text_of(body)?,
    })
}

/// The clients and the groups of the running revision, and `clients.toml` as that revision holds
/// it.
///
/// Two lists, and a client carries the name of its group rather than a copy of the policy. To read
/// what one machine is tested against, take its `group` and find that name in `groups`. The lists
/// answer what a query gets, and `file` answers what the file says.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientPolicy {
    /// Every client this revision names, `default` first.
    pub clients: Vec<ClientRow>,
    /// Every group this revision holds, `default` first.
    pub groups: Vec<ClientGroup>,
    /// `clients.toml` as the running revision holds it, in the shape that a change of the file
    /// takes back. A top-level key the file leaves out is left out here too, and a key that an
    /// entry leaves out is `null`. A file that is not there is an object with no key.
    ///
    /// It differs from the lists in three places. The lists name `default` as a client, give the
    /// group of a client that names none, and count the entries of a group that the file lists.
    pub file: settings::raw::Clients,
}

/// One client, the group whose policy applies to it, and the selectors that pick it.
///
/// The selectors are the ones the server matches with, as the running revision checked them, and
/// not the text of the file: `file` of the answer holds that.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientRow {
    /// The name a log row carries. `default` is the client every unmatched query gets.
    pub name: String,
    /// The group this client joined, or `default` where it named none.
    pub group: String,
    /// The source addresses that are this client, sorted, such as `192.168.1.20`. Empty for
    /// `default`.
    pub addresses: Vec<String>,
    /// The prefixes whose addresses are this client, longest first, such as `192.168.20.0/24`. A
    /// prefix of one address reads as the address alone, such as `192.0.2.9`. Empty for
    /// `default`.
    pub subnets: Vec<String>,
    /// The listening addresses of this server that make a query this client, sorted. Empty for
    /// `default`.
    pub arrived_on: Vec<String>,
}

/// One group, as the running revision holds it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientGroup {
    /// What the group is called, which is what a blocked row carries in `block_group`.
    pub name: String,
    /// What the file wrote: `all` for `sources = "all"`, or `named` for a list of ids.
    pub sources: GroupSources,
    /// Which sources that is in this revision, in the order they are tried.
    ///
    /// Beside the word rather than instead of it. `all` follows a source added tomorrow and a
    /// list does not, so an answer holding the resolved list alone cannot say whether the next
    /// revision changes this group.
    ///
    /// Empty for `all` where the account cannot view `blocking`, which names those sources, and `hidden`
    /// says so.
    pub resolved_sources: Vec<String>,
    /// `true` where `resolved_sources` leaves out what the account cannot view. Absent otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub hidden: bool,
    /// Whether anything is tested for this group at all. `false` blocks nothing, including the
    /// names the group itself names.
    pub blocking: bool,
    /// How many names of its own this group blocks, above the baseline entries.
    pub blocks: usize,
    /// How many names of its own this group allows.
    pub allows: usize,
    /// What a blocked answer is for this group: `zero`, `nodata`, `nxdomain` or `address`.
    ///
    /// Absent where the group names no mode, and then the `blocking.toml` answer applies. This is
    /// the group's own setting rather than the answer resolved out of the two files.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub mode: Option<BlockedMode>,
    /// The IPv4 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v4: Option<String>,
    /// The IPv6 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v6: Option<String>,
    /// Whether this group tests the names inside an answer as well as the name asked for.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies. The
    /// group's own setting rather than the answer resolved out of the two files, the same as
    /// `mode`.
    //
    // Review found the field missing from a route that otherwise described a group whole. A plain
    // comment, because the generated page is for whoever runs the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cname_blocking: Option<bool>,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group, which tells Firefox
    /// that this network filters DNS.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies, the
    /// same as `mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary: Option<bool>,
    /// What this group does about the two names Apple Private Relay starts up through: `allow` or
    /// `block`.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub private_relay: Option<PrivateRelay>,
}

/// The clients and the groups the server is running, and `clients.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. Both read the file of the
/// running revision from the disk, so a copy of `clients.toml` that is damaged fails both.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `clients`. On the socket, the server's own uid or root needs no credential. A
/// viewer sees the addresses, the subnets and the listening addresses that pick each client, in the
/// lists and in `file`. It is policy rather than content: no query and no address that asked.
#[utoipa::path(
    get,
    path = "/api/clients",
    tag = "clients",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the policy and the file as JSON"),
    ),
    responses(
        (
            status = 200,
            body = ClientPolicy,
            description = "The clients, their selectors and the groups of the running revision, and the file as that revision holds it. A viewer sees the addresses, the subnets and the listening addresses that pick each client. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `clients.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"clients": [{"name": "default", "group": "default", "addresses": [], "subnets": [], "arrived_on": []}, {"name": "kids-tablet", "group": "kids", "addresses": ["192.168.1.20"], "subnets": [], "arrived_on": []}], "groups": [{"name": "default", "sources": "all", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 0, "allows": 0}, {"name": "kids", "sources": "named", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 2, "allows": 1, "mode": "nxdomain"}], "file": {"client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "subnets": null, "arrived_on": null, "group": "kids"}], "group": [{"name": "kids", "sources": ["hagezi-pro"], "blocking": null, "allow": ["school.example.org"], "block": ["games.example.net", "video.example.net"], "mode": "nxdomain", "block_v4": null, "block_v6": null, "cname_blocking": null, "canary": null, "private_relay": null}]}}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading `clients.toml` of the running revision failed, for either answer"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word on the socket proves a reader here, for `tadoru config show clients.toml`
    // against a running server. Of the routes of `blocking.toml` and `clients.toml`, the socket's
    // word counts for these eight alone.
    let read = auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::Clients),
        now_seconds,
    )
    .await;
    let caller = match read {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    // From the snapshot, so this answers the policy the query path is using. The text, `file` and
    // the tag are of its revision, read from its generation and not from the config root, which
    // can hold an edit nobody adopted.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Clients, snapshot.revision.value()).await;
    }
    // The file as it was written, because a checked group holds compiled entries and not the
    // names. A file that cannot be read is a 500 rather than an answer without it, which a form
    // would save as no clients.
    let file = match clients_file_at(&state, snapshot.revision.value()).await {
        Ok(file) => file,
        Err(problem) => return problem,
    };
    // What `sources = "all"` means in this revision. Every source `blocking.toml` defines, in the
    // order the file wrote them, which is the order the binary builds the keys in
    // (`build_groups` in `tadoru/src/main.rs`).
    let every: Vec<String> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| String::from(source.id().as_str()))
        .collect();
    let hides = !caller.covers(Needs::view(Section::Blocking));
    let groups: Vec<ClientGroup> = snapshot
        .clients
        .groups()
        .iter()
        .map(|group| ClientGroup {
            name: String::from(group.name.as_str()),
            sources: GroupSources::from(&group.sources),
            resolved_sources: match &group.sources {
                settings::clients::Selection::AllEnabled if hides => Vec::new(),
                settings::clients::Selection::AllEnabled => every.clone(),
                // Every id here names a source this revision defines, because a group naming one
                // nothing defines is a refused revision.
                settings::clients::Selection::Only(named) => {
                    named.iter().map(|id| String::from(id.as_str())).collect()
                }
            },
            hidden: hides && matches!(group.sources, settings::clients::Selection::AllEnabled),
            blocking: group.blocking,
            blocks: group.entries.block_rules(),
            allows: group.entries.allow_rules(),
            mode: group.blocked.map(BlockedMode::from),
            block_v4: group
                .blocked
                .and_then(|blocked| blocked.v4())
                .map(|four| four.to_string()),
            block_v6: group
                .blocked
                .and_then(|blocked| blocked.v6())
                .map(|six| six.to_string()),
            cname_blocking: group.cname_blocking,
            canary: group.canary,
            // The word the file writes rather than the bool the code checks, because an answer
            // that a command sends back has to read as the file it came from.
            private_relay: group.private_relay_blocked.map(PrivateRelay::of),
        })
        .collect();
    let table = snapshot.clients.clients();
    let clients: Vec<ClientRow> = table
        .rows()
        .map(|(id, name, group)| {
            let selectors = table.selectors(id);
            let shown = |addresses: &[std::net::IpAddr]| -> Vec<String> {
                addresses.iter().map(ToString::to_string).collect()
            };
            ClientRow {
                name: String::from(name.as_str()),
                // The name of that group, or `default` for an id the group list does not hold. One
                // file is checked as one value, so a published snapshot cannot disagree with itself.
                // `pipeline::Groups::at` answers the same way for an id past its end, so this answers
                // what the query path does to that client rather than a refusal about it.
                group: String::from(
                    snapshot
                        .clients
                        .group(group)
                        .map_or(tadoru_core::GroupName::default_group(), |found| {
                            found.name.clone()
                        })
                        .as_str(),
                ),
                addresses: shown(selectors.addresses()),
                subnets: selectors
                    .subnets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                arrived_on: shown(selectors.arrived_on()),
            }
        })
        .collect();
    let revision = snapshot.revision;
    drop(snapshot);

    tagged(
        &state,
        revision.value(),
        Json(ClientPolicy {
            clients,
            groups,
            file,
        }),
    )
    .await
}

/// Change the clients or the groups of `clients.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::ClientsPatch,
        description = "The lists to change, `client`, `group` or both, as `file` of `GET /api/clients` gives them. A list left out is left alone. A list goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. A key of an entry sent as `null` is left out of the entry. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, so `file` of a read sent back spends no revision. An empty list or `null` takes every block out. The two lists are checked together and with `blocking.toml`, so a group renamed goes in one body with the clients that name it. A server that has no `clients.toml` gets one with the first change that writes an entry, and a change that leaves it empty adds none and spends no revision",
        example = json!({"group": [{"name": "kids", "sources": ["hagezi-pro"], "block": ["games.example.net"]}], "client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "group": "kids"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:5c7e02a9d14b3f68e1a0b7c4", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A client, a group or a list the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn patch_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`.
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Clients),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone. The applier checks the two files
    // together under its lock, so a change of `blocking.toml` that races this one sees its result.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `clients.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. The file is checked whole and with `blocking.toml`. A server that has no `clients.toml` gets one, and an empty body writes an empty file, so no client and no group but `default` is left",
        example = "# the devices of the house\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\n[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.20\"]\ngroup = \"kids\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:4b8e1f06c27d93a5e0c1b7d2", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
pub(super) async fn replace_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`. The applier checks the file
    // whole and with `blocking.toml` under its lock, so a change of that file that races this one
    // sees its result.
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Clients),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        keep,
    )
    .await
}

/// The body of `PATCH /api/server`: the settings of `server.toml`, with each key of `[zones]` by
/// its dotted name, such as `zones.default_ttl`, and no `zones` object.
///
/// Its own schema, made from the schema of the file, because the route sends a body one setting at
/// a time and refuses a table sent whole. The schema of the file named a `zones` object and
/// forbade any other key, so a client built from it sent the one body that is refused. Review
/// found it.
pub(crate) struct ServerPatch;

impl utoipa::PartialSchema for ServerPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <settings::raw::Server as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/server`: the settings of `server.toml` to change, with \
                 each key of `[zones]` and of `[audit]` by its dotted name. A key that the body leaves out stays \
                 as it is, and a key sent as `null` goes back to its default. `forward` and \
                 `negative_trust_anchor` take the whole list and replace every block of it: the \
                 comment lines above each block stay by place, and those inside a block are \
                 lost. A list equal to the one that runs changes nothing, and an empty list or \
                 `null` takes every block out. `zones.transfer.allow` takes the rules of zone \
                 transfers the same way, as `[[zones.transfer.allow]]` blocks after every other \
                 key of `[zones]`. The table `zones.transfer` is not sent by its own name.",
            ));
            object.properties.remove("audit");
            if let RefOr::T(Schema::Object(audit)) =
                <settings::raw::Audit as utoipa::PartialSchema>::schema()
            {
                for (key, value) in audit.properties {
                    object.properties.insert(format!("audit.{key}"), value);
                }
            }
            object.properties.remove("zones");
            if let RefOr::T(Schema::Object(zones)) =
                <settings::raw::ZoneDefaults as utoipa::PartialSchema>::schema()
            {
                for (key, value) in zones.properties {
                    let setting = format!("zones.{key}");
                    // A table that holds a list of tables, `zones.transfer`, goes by the list, as
                    // a body sends it: this body takes no table.
                    let path = std::path::Path::new(settings::server::FILE);
                    if let Some(array) = settings::rules::array_inside(path, &setting) {
                        let inner = array.setting.rsplit('.').next().unwrap_or(array.setting);
                        if let RefOr::T(Schema::Object(table)) =
                            <settings::raw::ZoneTransfer as utoipa::PartialSchema>::schema()
                            && let Some(list) = table.properties.get(inner)
                        {
                            object
                                .properties
                                .insert(array.setting.to_string(), list.clone());
                        }
                        continue;
                    }
                    object.properties.insert(setting, value);
                }
            }
        }
        file
    }
}

impl utoipa::ToSchema for ServerPatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <settings::raw::Server as utoipa::ToSchema>::schemas(schemas);
    }
}

/// Turn a JSON body into one `Set` per setting it names, and apply them together.
///
/// A batch, so several settings become one revision: a client that changes two
/// things asked for one change, and half of it applying is a state nobody asked
/// for.
///
/// The payload comes from the body and the file alone. Whether the generation holds the file is the
/// applier's to decide, under its lock, so two writers that race see one outcome.
///
/// `keep` is the charge of the body. The payload is a copy of the body, so the write keeps the
/// charge until it ends, also past a `503 still-writing`.
pub(crate) async fn patch_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &str,
    caller: &auth::Caller,
    turned_off: Vec<query_log::Column>,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match settings_payload(headers, file.path(), body) {
        Ok(payload) => apply_and_say(state, headers, payload, caller, turned_off, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `Set` of each setting of a JSON object in `body`, for `file`, and the `Unset` of each one
/// sent as `null`: one, or a `Batch` of them. A `null` inside an array is refused with the rest of
/// what the body cannot carry. The refusals are the answers of `patch_file`.
///
/// Public for the fuzz target `settings_body` alone: a pure function of the headers, the file and
/// the body, which reads no state, so the target and `tests/regressions.rs` call it as the routes
/// do. Its rules are in `tests/support/settings_body.rs`.
///
/// Where the text of the body names a setting of transfers over TLS, each refusal has fixed words.
/// The scan reads the text before any parse, which keeps the last copy of a member named twice.
/// The routes get the same words from the choke point of their answers, which scans the bytes as
/// the request brought them, before a route drops `gate_defaults`.
pub fn settings_payload(headers: &HeaderMap, file: &str, body: &str) -> Result<Payload, Problem> {
    read_settings(headers, file, body).map_err(|problem| {
        match crate::pin_shape::raw_names(body.as_bytes()) {
            true => crate::pin_shape::fixed(problem, crate::pin_shape::Setting::Place),
            false => problem,
        }
    })
}

/// The payload of [`settings_payload`], or its refusal in the words of each check.
fn read_settings(headers: &HeaderMap, file: &str, body: &str) -> Result<Payload, Problem> {
    // The content type is checked here, not only the body. Every other route that
    // takes JSON checks it through this function, and these two declare the 415 it
    // gives. Parsing a body labelled TOML as JSON is the confusion that costs an
    // operator an hour. Found by review of a declared answer no code produced.
    let asked: serde_json::Value = crate::problem::json_of(headers, body.as_bytes())?;
    let Some(object) = asked.as_object() else {
        return Err(Problem::bad_request(
            "the body has to be a JSON object of settings",
        ));
    };
    if object.is_empty() {
        return Err(Problem::bad_request(
            "the body names no settings, so there is nothing to change",
        ));
    }
    // A wrong shape of a setting of transfers over TLS, at any depth, before any check that can
    // repeat a part of the value. A member that names a table which holds a list of tables keeps
    // its refusal below, which names the setting alone.
    for (setting, value) in object {
        if held_table_refusal(file, setting).is_none()
            && let Some((place, sentence)) = crate::pin_shape::wrong_shape(setting, value)
        {
            return Err(Problem::invalid(&settings::ConfigError::invalid(
                std::path::Path::new(file),
                &place,
                sentence,
            )));
        }
    }
    // A member named twice in one object, at any depth, keeps its last value in the read above,
    // so a rule that a later copy narrows or widens would change unseen. Refused, as two names
    // that spell one setting are below.
    if let Some(name) = repeated_member(body) {
        return Err(Problem::bad_request(format!(
            "the body names {name} twice in one object, and a change names each member once"
        )));
    }
    if let Some((first, second)) = one_setting_twice(object.keys()) {
        return Err(Problem::bad_request(format!(
            "{first} and {second} name the same setting, and a change names each setting once"
        )));
    }

    let mut members = Vec::with_capacity(object.len());
    for (setting, value) in object {
        // Before the value is read, so `null` and an object are refused as a list is.
        if let Some(problem) = held_table_refusal(file, setting) {
            return Err(problem);
        }
        // `null` takes the setting out of the file, so its default applies (RFC 7396 section 2).
        if value.is_null() {
            members.push(Payload::Unset {
                path: PathBuf::from(file),
                setting: setting.clone(),
            });
            continue;
        }
        // JSON in, TOML out. They spell a number and a string the same way and a
        // list the same way, which is what makes this honest for the settings
        // these files hold. A value neither can express is refused rather than
        // guessed at.
        // A list takes values alone. `null` there has no place in the file.
        if holds_null(value) {
            return Err(Problem::bad_request(format!(
                "{setting} holds null in its list, and a list takes values alone. To put the \
                 setting back to its default, send null for the whole of it"
            )));
        }
        // `member` and `group` of a secondary catalog zone go whole, with `transfer` as an object
        // inside each table: the writer of the file judges their shape.
        if settings::replaced_whole(std::path::Path::new(file), setting) {
            // The member that names the settings taken out is the server's own, made from the
            // `null` members of a table alone, so a body cannot send it as intent.
            if tables_of(value).any(|table| table.contains_key(settings::TAKEN_OUT)) {
                return Err(Problem::bad_request(format!(
                    "{setting} holds {}, which is no setting of a table. Send a setting as null to \
                     take it out",
                    settings::TAKEN_OUT
                )));
            }
            let Some(mut toml) = nested_as_value(value) else {
                return Err(Problem::bad_request(format!(
                    "{setting} was sent as a value this body cannot carry: null inside a list, or \
                     a number past what TOML holds"
                )));
            };
            mark_taken_out(&mut toml, value);
            members.push(Payload::Set {
                path: PathBuf::from(file),
                setting: setting.clone(),
                value: toml.to_string(),
            });
            continue;
        }
        // A list of objects is the whole of an array of tables, such as `forward`, and goes to
        // no other setting.
        if let Some(items) = value.as_array()
            && items.iter().any(serde_json::Value::is_object)
        {
            members.push(Payload::Set {
                path: PathBuf::from(file),
                setting: setting.clone(),
                value: tables_as_toml(file, setting, items)?,
            });
            continue;
        }
        let Some(toml) = json_as_toml(value) else {
            // With no object in it, what the value cannot carry is a number past what TOML holds,
            // and the hint about tables would send the caller the wrong way. Review found it.
            if !holds_object(value) {
                return Err(Problem::bad_request(format!(
                    "{setting} was sent as a number past what TOML holds. A whole number goes \
                     from -9223372036854775808 to 9223372036854775807"
                )));
            }
            // The file can hold a table. This body cannot carry one, because it changes one
            // setting at a time and a table is a group of them. Review found the earlier wording
            // blaming the file for that.
            return Err(Problem::bad_request(match own_lists(file) {
                Some(lists) => format!(
                    "{setting} was sent as a value this body cannot carry. {file} holds no \
                     table of settings, and its lists of tables, {lists}, go as lists of objects"
                ),
                None => format!(
                    "{setting} was sent as a value this body cannot carry. A list of tables, \
                     such as forward, goes as a list of objects. One key of a table such as \
                     [zones] goes by its dotted name, such as zones.default_ttl"
                ),
            }));
        };
        members.push(Payload::Set {
            path: PathBuf::from(file),
            setting: setting.clone(),
            value: toml,
        });
    }

    Ok(if members.len() == 1 {
        members.remove(0)
    } else {
        Payload::Batch(members)
    })
}

/// Whether the JSON `body` names one member twice in one object, at any depth, or whether two of
/// `names`, the members of its top object, read as one TOML key path. The routes that change a
/// body before `settings_payload` reads it ask this first, so the refusal sees the body as it came.
pub(crate) fn names_one_thing_twice<'n>(
    body: &str,
    names: impl Iterator<Item = &'n String>,
) -> bool {
    repeated_member(body).is_some() || one_setting_twice(names).is_some()
}

/// The first member that one object of the JSON `body` names twice, at any depth, or `None`. A
/// body that does not read gives `None`: the read of the route refuses it with its own words.
pub(super) fn repeated_member(body: &str) -> Option<String> {
    use serde::de::{Deserializer as _, MapAccess, SeqAccess, Visitor};

    /// The first member named twice in a value, where there is one.
    struct Repeated(Option<String>);

    struct Walk;

    impl<'de> Visitor<'de> for Walk {
        type Value = Repeated;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_i64<E>(self, _: i64) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_u64<E>(self, _: u64) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_f64<E>(self, _: f64) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_str<E>(self, _: &str) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_unit<E>(self) -> Result<Repeated, E> {
            Ok(Repeated(None))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Repeated, A::Error> {
            let mut found = None;
            while let Some(Repeated(inner)) = items.next_element()? {
                found = found.or(inner);
            }
            Ok(Repeated(found))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Repeated, A::Error> {
            let mut seen = std::collections::HashSet::new();
            let mut found = None;
            while let Some(name) = members.next_key::<String>()? {
                let Repeated(inner) = members.next_value()?;
                if found.is_none() && seen.contains(&name) {
                    found = Some(name.clone());
                }
                seen.insert(name);
                found = found.or(inner);
            }
            Ok(Repeated(found))
        }
    }

    impl<'de> serde::Deserialize<'de> for Repeated {
        fn deserialize<D: serde::Deserializer<'de>>(read: D) -> Result<Self, D::Error> {
            read.deserialize_any(Walk)
        }
    }

    let mut read = serde_json::Deserializer::from_str(body);
    read.deserialize_any(Walk)
        .ok()
        .and_then(|Repeated(name)| name)
}

/// The first two names of `names` that read as one TOML key path, such as `update.allow` and
/// `'update'.allow`, or `None`. A name that does not read is the applier's to refuse.
pub(super) fn one_setting_twice<'n>(
    names: impl Iterator<Item = &'n String>,
) -> Option<(&'n str, &'n str)> {
    let mut seen: std::collections::HashMap<Vec<String>, &str> = std::collections::HashMap::new();
    for name in names {
        let Ok(keys) = toml_edit::Key::parse(name) else {
            continue;
        };
        let path: Vec<String> = keys.iter().map(|key| key.get().to_owned()).collect();
        if let Some(first) = seen.get(&path) {
            return Some((first, name));
        }
        seen.insert(path, name);
    }
    None
}

/// The refusal of `setting` of `file` where it names the table that holds a list of tables, such as
/// `transfer` of `zone.toml` (`settings::rules::array_inside`), whatever its value. A body sends the
/// list by its own name: a list of objects, an empty list or `null`, which the table alone cannot
/// say. Without this, `null` would reach the applier as the unset of a table, which it refuses
/// with no word of the list. The setting is read as a TOML key path, as the applier reads it, so
/// `"transfer"` and `'transfer'` are refused too. A key that does not read is
/// the applier's to refuse.
fn held_table_refusal(file: &str, setting: &str) -> Option<Problem> {
    let array = settings::rules::array_inside(std::path::Path::new(file), setting)?;
    let list = array.setting;
    // The rules of updates are a key of a primary zone, which a secondary refuses.
    let whose = match list {
        "update.allow" => ". A primary zone alone takes it",
        _ => "",
    };
    Some(Problem::bad_request(format!(
        "{setting} is the table that holds {list}, and a body changes the list by its own name. \
         Send {list} as a list of objects, [] or null{whose}"
    )))
}

/// A JSON list of objects as the TOML list of inline tables that a `Set` of an array of tables
/// carries. A key sent as `null` is left out of its entry. Refused with 400 for a setting of `file`
/// that takes no tables, for a list that mixes objects with other values, and for an object that
/// holds an object.
fn tables_as_toml(
    file: &str,
    setting: &str,
    items: &[serde_json::Value],
) -> Result<String, Problem> {
    // By the key path, as the applier reads it, so a quoted spelling of the name takes its tables
    // as an empty list and `null` of it reach the writer.
    let takes_tables = settings::rules::array_named(std::path::Path::new(file), setting).is_some();
    if !takes_tables {
        return Err(Problem::bad_request(match own_lists(file) {
            Some(lists) => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of {file}, {lists}, takes objects"
            ),
            None => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of the file, such as forward, takes objects"
            ),
        }));
    }
    let mut array = toml_edit::Array::new();
    for (at, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            return Err(Problem::bad_request(format!(
                "{setting} mixes objects with other values, and each entry of it is an object"
            )));
        };
        let mut entry = toml_edit::InlineTable::new();
        for (key, member) in object {
            // A key read as `null`, such as the `note` of a forward that has none, is a key the
            // entry leaves out, so the list that a read gave goes back as it came.
            if member.is_null() {
                continue;
            }
            // The place of the key, as the check of the file names it.
            let place = format!("{setting}[{at}].{key}");
            if holds_null(member) {
                return Err(Problem::bad_request(format!(
                    "{place} holds null in its list, and a list takes values alone. To leave the \
                     key out of the entry, send null for the whole of it"
                )));
            }
            let Some(value) = json_as_value(member) else {
                return Err(Problem::bad_request(format!(
                    "{place} was sent as a value this body cannot carry: an object, or a number \
                     past what TOML holds. Each key of an entry is a string, a number, a boolean \
                     or a list of those, or null to leave it out"
                )));
            };
            entry.insert(key, value);
        }
        array.push(entry);
    }
    Ok(array.to_string())
}

/// The lists of tables of `file` in words, such as `source, block, allow or regex`, where the
/// refusals of a body name the lists of the file itself: `blocking.toml` and `clients.toml`, which
/// hold no table of settings. `None` for every other file, whose refusals keep the words that name
/// `forward` and `[zones]`, byte for byte.
fn own_lists(file: &str) -> Option<String> {
    if file != settings::blocking::FILE && file != settings::clients::FILE {
        return None;
    }
    let names: Vec<&str> = settings::rules::arrays_of(std::path::Path::new(file))
        .iter()
        .map(|array| array.setting)
        .collect();
    match names.split_last()? {
        (last, []) => Some((*last).to_string()),
        (last, rest) => Some(format!("{} or {last}", rest.join(", "))),
    }
}

/// Whether `value` is an object, or a list that holds one at any depth.
fn holds_object(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(_) => true,
        serde_json::Value::Array(items) => items.iter().any(holds_object),
        _ => false,
    }
}

/// Whether a list in `value`, at any depth, holds `null`.
fn holds_null(value: &serde_json::Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.is_null() || holds_null(item)))
}

/// One JSON value as the TOML text a configuration file holds.
///
/// Through `toml_edit` rather than through `format!`, because a string is not
/// written the same way in the two languages. Rust writes a control character as
/// `\u{7f}` and TOML spells it `\u007F`, so formatting the debug form produced
/// text that TOML then refused. Found by review.
fn json_as_toml(value: &serde_json::Value) -> Option<String> {
    Some(json_as_value(value)?.to_string())
}

/// The objects of a body of `member` or `group`: the object of `member`, and each object of the
/// list of `group`.
fn tables_of(
    value: &serde_json::Value,
) -> impl Iterator<Item = &serde_json::Map<String, serde_json::Value>> {
    let objects: Box<dyn Iterator<Item = &serde_json::Value>> = match value {
        serde_json::Value::Array(items) => Box::new(items.iter()),
        other => Box::new(std::iter::once(other)),
    };
    objects.filter_map(serde_json::Value::as_object)
}

/// Write into each table of `toml`, the TOML of `sent`, the settings of [`settings::PROTECTED`] that
/// its object of `sent` sends as `null`, as the member [`settings::TAKEN_OUT`]. The writer of the
/// file refuses to drop such a setting where the table does not name it so.
fn mark_taken_out(toml: &mut toml_edit::Value, sent: &serde_json::Value) {
    let mark = |table: &mut toml_edit::InlineTable, object: &serde_json::Map<String, _>| {
        let names: toml_edit::Array = settings::PROTECTED
            .iter()
            .filter(|setting| {
                object
                    .get(**setting)
                    .is_some_and(serde_json::Value::is_null)
            })
            .copied()
            .collect();
        if !names.is_empty() {
            table.insert(settings::TAKEN_OUT, toml_edit::Value::Array(names));
        }
    };
    match (toml, sent) {
        (toml_edit::Value::InlineTable(table), serde_json::Value::Object(object)) => {
            mark(table, object);
        }
        (toml_edit::Value::Array(list), serde_json::Value::Array(items)) => {
            for (entry, item) in list.iter_mut().zip(items) {
                if let (toml_edit::Value::InlineTable(table), serde_json::Value::Object(object)) =
                    (entry, item)
                {
                    mark(table, object);
                }
            }
        }
        _ => {}
    }
}

/// One JSON value as a TOML value, an object as an inline table, with each key sent as `null`
/// left out, so a table that a read gave goes back as it came. For `member` and `group`, whose
/// tables hold `transfer` as a table inside.
fn nested_as_value(value: &serde_json::Value) -> Option<toml_edit::Value> {
    match value {
        serde_json::Value::Object(object) => {
            let mut table = toml_edit::InlineTable::new();
            for (key, member) in object {
                if member.is_null() {
                    continue;
                }
                table.insert(key, nested_as_value(member)?);
            }
            Some(table.into())
        }
        serde_json::Value::Array(items) => {
            let mut array = toml_edit::Array::new();
            for item in items {
                array.push(nested_as_value(item)?);
            }
            Some(array.into())
        }
        other => json_as_value(other),
    }
}

fn json_as_value(value: &serde_json::Value) -> Option<toml_edit::Value> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(yes) => Some((*yes).into()),
        serde_json::Value::Number(number) => {
            // TOML integers are signed and 64 bits. A JSON number above that is
            // refused rather than turned into a float, which would change it.
            if let Some(whole) = number.as_i64() {
                Some(whole.into())
            } else if number.is_u64() || number.is_i64() {
                None
            } else {
                number.as_f64().map(Into::into)
            }
        }
        serde_json::Value::String(text) => Some(text.as_str().into()),
        serde_json::Value::Array(items) => {
            let mut array = toml_edit::Array::new();
            for item in items {
                array.push(json_as_value(item)?);
            }
            Some(array.into())
        }
        // A nested object is a table, and a table is a group of settings rather
        // than a value. Whoever wants to change one names it with a dotted
        // setting, which is what `Set` takes.
        serde_json::Value::Object(_) => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "place_settings_tests.rs"]
mod place_settings_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "read_blocking_tests.rs"]
mod read_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "patch_blocking_tests.rs"]
mod patch_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "put_blocking_tests.rs"]
mod put_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "check_blocking_tests.rs"]
mod check_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "blocking_gate_defaults_tests.rs"]
mod blocking_gate_defaults_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "grant_tests.rs"]
mod grant_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "read_clients_tests.rs"]
mod read_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "patch_clients_tests.rs"]
mod patch_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "put_clients_tests.rs"]
mod put_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "check_clients_tests.rs"]
mod check_clients_tests;

#[cfg(test)]
#[path = "files_tests.rs"]
mod tests;
