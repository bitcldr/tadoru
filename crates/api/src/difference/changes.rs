//! What one revision changed, with the values: `GET /api/revisions/{revision}/changes`.
//!
//! The same read as the difference of a rollback, between the revision and the one that ran before
//! it. So it has the bounds of that read: two comparisons at once, one file of each side in memory,
//! and one page of files. Both configurations must be on disk, and the server keeps the 10 before
//! the one that runs, so an older revision answers 404. Its row still names what changed.

use crate::guard::Needs;
use std::path::{Path, PathBuf};
use tadoru_core::rights::Section;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use settings::changes::{Change, SettingValues};
use tadoru_core::Revision;

use super::{BUDGET, DifferencePage, Pair, Reader, after_a_failed_read, compared, listing, page};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// What one revision changed, one page of files in the order of their paths.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MadeChange {
    /// The revision that made the change.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The revision that ran before it, which the files are compared with.
    pub before: u64,
    /// The files that the revision changed, each with every setting that differs and its two
    /// values.
    pub files: Vec<ChangedFile>,
    /// The `after` of the next page: the last file of this page. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, value_type = Option<String>)]
    pub next: Option<PathBuf>,
    /// `true` where the revision also changed a file that the account cannot view, on this page or on
    /// another one. Absent where it did not, and for an account that can view each part of the
    /// configuration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub hidden: bool,
}

/// What a revision changed in one file.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChangedFile {
    /// The path in the config root.
    #[schema(value_type = String)]
    pub file: PathBuf,
    /// `added`, `replaced` or `removed`.
    pub change: Change,
    /// Each setting that differs, for a file of settings whose two texts read as TOML. An empty
    /// list means that only comments or the layout differ. Absent for any other file, such as the
    /// records of a zone or a blocklist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub settings: Option<Vec<ChangedSetting>>,
}

/// One setting that a revision changed, with the value before it and the value after it.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ChangedSetting {
    /// The dotted name, as `changed` of a revision gives it.
    pub setting: String,
    /// The value before the revision, as JSON of the type of the setting: a number, a string, a
    /// list, a table as an object. Absent where the file did not hold it: the default applied.
    /// Inside a setting of transfers over TLS, a pin, a network and a flag show where each
    /// decodes, and fixed words show in place of every other value and of each TSIG key name of a
    /// rule. In `catalog`, `catalog_leaving` and `member_of`, fixed words stand for a zone that the
    /// account cannot view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Value)]
    pub before: Option<serde_json::Value>,
    /// The value of the revision, as JSON as `before` is. Absent where its file does not hold it:
    /// the default applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Value)]
    pub after: Option<serde_json::Value>,
}

impl ChangedFile {
    fn of(file: PathBuf, change: Change, settings: Option<Vec<SettingValues>>) -> Self {
        let settings = settings.map(|settings| {
            settings
                .into_iter()
                .map(|one| ChangedSetting {
                    setting: one.setting,
                    before: one.before,
                    after: one.after,
                })
                .collect()
        });
        Self {
            file,
            change,
            settings,
        }
    }
}

/// What one revision changed: each file, each setting, and the value before the revision beside
/// the value after it.
///
/// The same comparison as the `changed` of a row, with no bound of files or settings and with the
/// values. It needs the configuration of the revision and of the one that ran before it, and the
/// server keeps the 10 configurations before the one that runs. For an older revision, read the
/// names in the `changed` of its row.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `history`. The answer holds the parts of
/// the configuration that the account can view, and says where something else changed.
#[utoipa::path(
    get,
    path = "/api/revisions/{revision}/changes",
    tag = "revisions",
    params(
        ("revision" = u64, Path, description = "The revision that made the change", example = 43),
        DifferencePage,
    ),
    responses(
        (status = 200, body = MadeChange, description = "One page of the files that the revision changed, in the order of their paths", example = json!({"revision": 43, "before": 42, "files": [{"file": "server.toml", "change": "replaced", "settings": [{"setting": "max_retries", "before": 2, "after": 4}, {"setting": "rebind_allow", "after": ["nas.example.com"]}]}, {"file": "zones/home-arpa/records.zone", "change": "replaced"}]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The revision is not a number, `after` is not a path in the config root, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The revision is not kept: no record of it, its change was refused, or its configuration is gone. Or no revision before it is kept, as for the first one"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "A file does not match its record, or the kept configurations could not be listed (`storage`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Two comparisons run already and none ended within 5 seconds (`busy-comparing`). Try again"),
    ),
)]
pub(crate) async fn changes(
    State(state): State<ApiState>,
    axum::extract::Path(revision): axum::extract::Path<String>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<DifferencePage>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    let caller = match auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::History),
        crate::routes::now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let (target, after, limit) = match super::asked(&revision, asked) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let reader = Reader::of(&state, &caller);
    compared(&state, move |config| {
        made(config, target, (after.as_deref(), limit), reader.as_ref())
    })
    .await
}

/// The body of one page: `target` against the revision that ran before it, past `after`, at most
/// `limit` files, and of them what `reader` can view.
fn made(
    config: &config::ConfigManager,
    target: u64,
    (after, limit): (Option<&Path>, usize),
    reader: Option<&Reader>,
) -> Result<Vec<u8>, Problem> {
    let not_kept = || Problem::not_found(format!("revision {target} is not kept"));
    let none_before =
        || Problem::not_found(format!("no revision before revision {target} is kept"));
    let kept = config.kept().map_err(|error| listing(&error))?;
    let Ok(at) = kept.binary_search(&Revision::new(target)) else {
        return Err(not_kept());
    };
    if !ran(config, target)? {
        return Err(not_kept());
    }
    // A prune deletes the oldest first, so the newest kept one below the target that was not
    // refused is the one that ran before it.
    let mut before = None;
    for older in kept.get(..at).unwrap_or_default().iter().rev() {
        if ran(config, older.value())? {
            before = Some(older.value());
            break;
        }
    }
    let before = before.ok_or_else(none_before)?;
    let digests = |revision: u64| {
        config
            .recorded_digests(Revision::new(revision))
            .map_err(|error| Problem::storage("The history could not be read", error))
    };
    let mut pair = Pair {
        running: before,
        target,
        before: digests(before)?,
        after: digests(target)?,
    };
    let mut body = format!("{{\"revision\":{target},\"before\":{before},\"files\":[").into_bytes();
    let hidden = reader.is_some_and(|reader| reader.narrow(config, &mut pair));
    let read = |revision: u64, path: &Path| config.file_of(Revision::new(revision), path);
    let shown = |file, change, mut settings: Option<Vec<SettingValues>>| {
        if let (Some(reader), Some(settings)) = (reader, &mut settings) {
            reader.withhold(settings);
        }
        ChangedFile::of(file, change, settings)
    };
    let next = match page(&pair, after, limit, BUDGET, &mut body, read, shown) {
        Ok(page) => page.next,
        Err(failed) => {
            // A prune between the listing and the read took the older one first.
            let kept = config.kept().map_err(|error| listing(&error))?;
            return Err(if kept.binary_search(&Revision::new(before)).is_err() {
                none_before()
            } else {
                after_a_failed_read(config, &pair, failed)
            });
        }
    };
    body.push(b']');
    if let Some(next) = &next {
        body.extend_from_slice(b",\"next\":");
        serde_json::to_writer(&mut body, next)
            .map_err(|error| Problem::storage("The changes could not be written", error))?;
    }
    if hidden {
        body.extend_from_slice(b",\"hidden\":true");
    }
    body.push(b'}');
    Ok(body)
}

/// Whether the revision has a record and was not refused.
fn ran(config: &config::ConfigManager, revision: u64) -> Result<bool, Problem> {
    let row = config
        .revisions(revision.checked_add(1).map(Revision::new), 1)
        .map_err(|error| Problem::storage("The history could not be read", error))?
        .into_iter()
        .find(|row| row.revision == Some(Revision::new(revision)));
    Ok(row
        .as_ref()
        .is_some_and(|row| config::holds_record(row) && !config.row_failed(row)))
}
