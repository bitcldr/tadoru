//! `GET /api/blocking/export`: the operator's own entries of the allow or the block list of the
//! revision that runs, as the file that `tadoru blocklist export` writes.

use crate::guard::Needs;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse as _, Response};
use settings::list_import::{self, Which};
use tadoru_core::rights::Section;

use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// The path of the export, as its row in the guard names it.
pub const PATH: &str = "/api/blocking/export";

/// Which list an export writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExportList {
    /// The names of `[[allow]]`.
    Allow,
    /// The names of `[[block]]`.
    Block,
}

/// The query of an export.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// `allow` or `block`.
    #[param(example = "block")]
    pub list: ExportList,
}

/// The names of the allow or the block list of the revision that runs, as a file.
///
/// The file that `tadoru blocklist export` writes: one name a line, sorted, and the note of a name
/// as `# ` lines above it. Only the operator's own entries of that list: the names of a source,
/// the patterns of `[[regex]]` and the other list are not in it. The text and the tag name one
/// revision, the one that runs, and not an edit of the config root that waits. An empty list is
/// empty text. The import of this file into the same list adds nothing, and a note does not come
/// back with it.
///
/// Role: any. No socket: the offline `tadoru blocklist export` reads the config root.
#[utoipa::path(
    get,
    path = "/api/blocking/export",
    tag = "blocking",
    params(ExportQuery),
    responses(
        (status = 200, body = String, content_type = "text/plain; charset=utf-8", description = "The names of the list, one a line, sorted, with the note of each name as `# ` lines above it", headers(("etag" = String, description = "The revision this text is from, with its record. Send it back as If-Match to write against it")), example = "# the banner of the news site\nads.example.com\ntracker.example.net\n"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No `list`, a word that is not `allow` or `block`, or another query key"),
    ),
)]
pub async fn export_entries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    query: Result<Query<ExportQuery>, QueryRejection>,
) -> Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Blocking),
        now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let Ok(Query(asked)) = query else {
        return Problem::bad_request("the query takes `list`: allow or block").into_response();
    };
    let which = match asked.list {
        ExportList::Allow => Which::Allow,
        ExportList::Block => Which::Block,
    };
    // One snapshot, so the text and the tag name its revision, whatever lands while the tag is
    // read.
    let snapshot = state.live.snapshot();
    let text = list_import::exported(&snapshot.blocking, which);
    let revision = snapshot.revision;
    drop(snapshot);
    #[cfg(test)]
    hooks::exported(&state.config).await;
    crate::routes::tagged(
        &state,
        revision.value(),
        ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text),
    )
    .await
}

/// The place where a test holds the next export of one server after its snapshot, by the address
/// of its manager, so tests that run at once do not meet.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::{Arc, Mutex};

    pub(crate) use crate::list_import::hooks::Pause;

    type Pauses = Mutex<Vec<(usize, Arc<Pause>)>>;

    static EXPORTS: Pauses = Mutex::new(Vec::new());

    fn key(config: &Arc<config::ConfigManager>) -> usize {
        Arc::as_ptr(config) as usize
    }

    /// Pause the next export of the server of `config` after its snapshot.
    pub(crate) fn pause(config: &Arc<config::ConfigManager>) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = EXPORTS.lock() {
            pauses.push((key(config), Arc::clone(&pause)));
        }
        pause
    }

    pub(super) async fn exported(config: &Arc<config::ConfigManager>) {
        let key = key(config);
        let taken = EXPORTS.lock().ok().and_then(|mut pauses| {
            let at = pauses.iter().position(|(held, _)| *held == key)?;
            Some(pauses.remove(at).1)
        });
        if let Some(pause) = taken {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}

#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;
