//! What a rollback to an older revision changes now: `GET /api/revisions/{revision}/difference`.
//!
//! A read. It compares the manifests of the running revision and of the older one by digest, and
//! reads the two texts of a file of settings that differs, one file at a time, each held to its
//! record by [`config::ConfigManager::file_of`]. It reads no master file and no file whose digest
//! is the same on both sides. A permit bounds the requests that compare at once, and a page bounds
//! the text that one request reads and the answer that it holds.
//!
//! The answer is a fact of the moment of the read, as `restorable` of a row is. A row can turn
//! `failed` during one apply after the read, and a prune can delete the revision. The rollback
//! then refuses it with its own checks, and the `tag` of the answer makes a rollback after any
//! change a 409.

use crate::guard::Needs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tadoru_core::rights::Section;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use config::{CommandError, generation::Digests};
use serde::{Deserialize, Serialize};
use settings::changes::{Change, SettingValues, reads_settings, setting_values};
use tadoru_core::Revision;

use crate::problem::Problem;
use crate::{ApiState, auth};

pub mod changes;

/// How many requests compare at once. Each holds the texts of one file at a time, at most 8 MiB,
/// so all of them together hold the texts of two files.
pub const COMPARING_AT_ONCE: usize = 2;

/// The places of [`COMPARING_AT_ONCE`] readers.
pub fn places() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(COMPARING_AT_ONCE))
}

/// How long a request waits for its permit before it answers 503 `busy-comparing`.
const COMPARING_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// What one page may read and hold, past which it stops after the file that took it there. A page
/// always holds one file. So a page holds at most 16 MiB of answer plus the answer of the file
/// that crosses a bound, and one file's texts, tables and values at a time: those of one file are
/// dropped once it is written into the body.
#[derive(Debug, Clone, Copy)]
struct Budget {
    /// The text that it reads, of both sides.
    read: usize,
    /// The answer that it holds, written as JSON. The values of a file can take more room than its
    /// text, so the answer has its own bound.
    answer: usize,
}

/// The budget of a page: 16 MiB of text read, and 16 MiB of answer.
const BUDGET: Budget = Budget {
    read: 16 * 1024 * 1024,
    answer: 16 * 1024 * 1024,
};

/// The longest `after` that reads, in bytes.
const LONGEST_PATH: usize = 4096;

/// What a rollback to `revision` changes now, one page of files in the order of their paths.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Difference {
    /// The revision of the path, whose content a rollback brings back.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The revision that runs, which the files are compared with. A later page can name another
    /// one where a change landed in between, and then the reader starts again.
    pub running: u64,
    /// The entity tag of the running revision, quotes and all, as `If-Match` takes it. A rollback
    /// sent with it after this preview answers 409 where anything changed in between.
    pub tag: String,
    /// The files whose digests differ, each with every setting that differs and its two values.
    /// Empty for the running revision.
    pub files: Vec<FileDifference>,
    /// The `after` of the next page: the last file of this page. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, value_type = Option<String>)]
    pub next: Option<PathBuf>,
    /// `true` where the rollback also changes a file that the account cannot view, on this page or on
    /// another one. Absent where it does not, and for an account that can view each part of the
    /// configuration. It speaks of files: a rollback also changes the state of each zone that has a
    /// journal, and it needs the right on those zones too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub hidden: bool,
}

/// What a rollback changes in one file.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FileDifference {
    /// The path in the config root.
    #[schema(value_type = String)]
    pub file: PathBuf,
    /// `added` for a file that the rollback brings back, `removed` for one that it deletes, and
    /// `replaced` for one whose content it changes.
    pub change: Change,
    /// Each setting that differs, for a file of settings whose two texts read as TOML. An empty
    /// list means that only comments or the layout differ. Absent for a master file, which holds
    /// records: a rollback can also move the serial of a zone whose `records.zone` is the same,
    /// and this does not show it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub settings: Option<Vec<SettingDifference>>,
}

/// One setting that a rollback changes, with the value that runs and the value that comes back.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SettingDifference {
    /// The dotted name, as `changed` of a revision gives it.
    pub setting: String,
    /// The value that runs, as JSON of the type of the setting: a number, a string, a list, a
    /// table as an object. Absent where the running file does not hold it: the default applies.
    /// Inside a setting of transfers over TLS, a pin, a network and a flag show where each
    /// decodes, and fixed words show in place of every other value and of each TSIG key name of a
    /// rule. In `catalog`, `catalog_leaving` and `member_of`, fixed words stand for a zone that the
    /// account cannot view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Value)]
    pub running: Option<serde_json::Value>,
    /// The value that the rollback brings back, as JSON as `running` is. Absent where that file
    /// does not hold it: the default applies after the rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Value)]
    pub restored: Option<serde_json::Value>,
}

impl FileDifference {
    /// The file, with the value before it as `running` and the value after it as `restored`.
    fn of(file: PathBuf, change: Change, settings: Option<Vec<SettingValues>>) -> Self {
        let settings = settings.map(|settings| {
            settings
                .into_iter()
                .map(|one| SettingDifference {
                    setting: one.setting,
                    running: one.before,
                    restored: one.after,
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

/// What a route that compares two revisions asks for: one page of files.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DifferencePage {
    /// List the files after this path, which is the `next` of the page before. Absent, the page
    /// starts at the first path.
    pub after: Option<String>,
    /// The most files the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 2)]
    pub limit: Option<String>,
}

impl DifferencePage {
    const DEFAULT: usize = 200;
    const MOST: usize = 1000;

    /// The page, or the problem of a parameter that does not read.
    fn read(&self) -> Result<(Option<PathBuf>, usize), Problem> {
        let after = match self.after.as_deref() {
            None => None,
            Some(text) => {
                let path = Path::new(text);
                let inside = !text.is_empty()
                    && text.len() <= LONGEST_PATH
                    && path
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)));
                if !inside {
                    return Err(Problem::bad_request(format!(
                        "after: {text:?} is not a path in the config root"
                    )));
                }
                Some(path.to_path_buf())
            }
        };
        let limit = match self.limit.as_deref() {
            None => Self::DEFAULT,
            Some(text) => text
                .parse::<usize>()
                .map_err(|_| Problem::bad_request(format!("limit: {text:?} is not a number")))?,
        };
        if !(1..=Self::MOST).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {}",
                Self::MOST
            )));
        }
        Ok((after, limit))
    }
}

/// What a rollback to an older revision changes now: each file, each setting, and the value that
/// runs beside the value that comes back.
///
/// The same comparison as the `changed` of a row, with the running revision before and the
/// revision of the path after, with no bound of files or settings and with the values. A
/// revision whose change failed answers the 422 that a rollback to it answers.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `history`. The answer holds the parts of
/// the configuration that the account can view, and says where something else changed.
#[utoipa::path(
    get,
    path = "/api/revisions/{revision}/difference",
    tag = "revisions",
    params(
        ("revision" = u64, Path, description = "The revision that a rollback would bring back", example = 38),
        DifferencePage,
    ),
    responses(
        (status = 200, body = Difference, description = "One page of the files that a rollback changes, in the order of their paths. The running revision gives no files. Send `tag` in `If-Match` with the rollback, so a change that lands after the preview answers 409. This is what the files hold. A rollback can also move the serial of a zone, which this does not show, and it is refused where it changes the files of a frozen zone (409 `zone-frozen`) or while a thaw waits for the start (422), which this does not check", example = json!({"revision": 38, "running": 43, "tag": "\"43.4f1c09a2be57d3e8106fa9c4d2b0e771\"", "files": [{"file": "server.toml", "change": "replaced", "settings": [{"setting": "max_retries", "running": 4, "restored": 2}, {"setting": "rebind_allow", "running": ["nas.example.com"]}]}, {"file": "zones/home-arpa/records.zone", "change": "replaced"}], "next": "zones/home-arpa/records.zone"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The revision is not a number, `after` is not a path in the config root, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The revision is not kept: no record of it, or its configuration is gone. The server keeps the 10 configurations before the one that runs"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The refusal of a rollback to the revision, with the same type and fields: the row says `failed`, or its change was refused and the server could not write that, so the row still says `staged` (`revision N failed, so a rollback cannot reach it`), or the record names a file under a name that the walk of the config root skips, which an older build could write (`Revision N was recorded with the file`, whose `file` is `generations/N/<path>`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "A file does not match its record, the record of the running revision does not read, or the kept configurations could not be listed (`storage`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Two comparisons run already and none ended within 5 seconds (`busy-comparing`), or the running revision changed and went while this one read it (`unavailable`). Try again"),
    ),
)]
pub(crate) async fn difference(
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
    let (target, after, limit) = match self::asked(&revision, asked) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    // Once, so every running text of the request is of one revision.
    let running = state.live.revision();
    let reader = Reader::of(&state, &caller);
    compared(&state, move |config| {
        let page = (after.as_deref(), limit);
        compare(config, running.value(), target, page, reader.as_ref())
    })
    .await
}

/// The revision of the path and the page of the query, or the problem of one that does not read.
fn asked(
    revision: &str,
    asked: Result<axum::extract::Query<DifferencePage>, axum::extract::rejection::QueryRejection>,
) -> Result<(u64, Option<PathBuf>, usize), Problem> {
    let target = revision
        .parse::<u64>()
        .map_err(|_| Problem::bad_request(format!("revision: {revision:?} is not a revision")))?;
    let axum::extract::Query(asked) = asked.map_err(|_| {
        Problem::bad_request(
            "the page is asked with `after`, a path, and `limit`, a number, each once",
        )
    })?;
    let (after, limit) = asked.read()?;
    Ok((target, after, limit))
}

/// A place of `places`, or the `503` where none is free in time.
pub(crate) async fn place(
    places: &Arc<tokio::sync::Semaphore>,
) -> Result<tokio::sync::OwnedSemaphorePermit, Problem> {
    let waited = tokio::time::timeout(COMPARING_WAIT, Arc::clone(places).acquire_owned());
    match waited.await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy-comparing",
            "Too many comparisons run at once",
            "this server compares two revisions at a time, so that what it reads stays bounded. \
             Try again in a moment",
        )),
    }
}

/// The answer of `compare`, which gives the body, on a blocking thread and under a permit.
async fn compared(
    state: &ApiState,
    compare: impl FnOnce(&config::ConfigManager) -> Result<Vec<u8>, Problem> + Send + 'static,
) -> axum::response::Response {
    let permit = match place(&state.comparing).await {
        Ok(permit) => permit,
        Err(problem) => return problem.into_response(),
    };
    let config = Arc::clone(&state.config);
    // The permit goes with the reads, so a client that hangs up frees it when they end.
    let compared = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        compare(&config)
    })
    .await;
    match compared {
        Ok(Ok(body)) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Ok(Err(problem)) => problem.into_response(),
        Err(error) => Problem::storage(
            "The revisions could not be compared",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// A caller who cannot view each part of the configuration, with the zones that run.
pub(crate) struct Reader {
    caller: auth::Caller,
    zones: Option<Arc<config::command::view::ZoneView>>,
}

impl Reader {
    /// The reader where something can be hidden from `caller`, and `None` for every other caller, who
    /// gets each file and each value.
    pub(crate) fn of(state: &ApiState, caller: &auth::Caller) -> Option<Self> {
        (!caller.views_every_file()).then(|| Self {
            caller: caller.clone(),
            zones: state.config.zones().zone_view(),
        })
    }

    /// Take the files that the caller cannot view out of `pair`, before anything of a file is read, and
    /// say whether one went.
    fn narrow(&self, config: &config::ConfigManager, pair: &mut Pair) -> bool {
        let mut parts = config::command::parts::Parts::of(config);
        let (before, after) = (Revision::new(pair.running), Revision::new(pair.target));
        let differs = |path: &PathBuf| pair.before.get(path) != pair.after.get(path);
        let paths: std::collections::BTreeSet<PathBuf> = pair
            .before
            .keys()
            .chain(pair.after.keys())
            .filter(|path| differs(path))
            .cloned()
            .collect();
        let mut hidden = false;
        for path in paths {
            let before = config::command::parts::Before::Revision(before);
            let needed = parts.needed(&path, before, after);
            if !needed.iter().all(|part| self.caller.rights.allows(part)) {
                pair.before.remove(&path);
                pair.after.remove(&path);
                hidden = true;
            }
        }
        hidden
    }

    /// Whether the value `value` of `setting` names a zone that the caller cannot view. A `zone.toml`
    /// names another zone of this server by its id in these three settings alone.
    pub(crate) fn withholds(&self, setting: &str, value: &serde_json::Value) -> bool {
        const NAMES_A_ZONE: [&str; 3] = ["catalog", "catalog_leaving", "member_of"];
        if !NAMES_A_ZONE.contains(&setting) || self.caller.views_every_zone() {
            return false;
        }
        let id = value.as_str().and_then(|id| zone::ZoneId::new(id).ok());
        let seen = |id: &zone::ZoneId| {
            let zones = self.zones.as_ref();
            zones.is_some_and(|view| self.caller.sees(&view.snapshot, id))
        };
        !id.as_ref().is_some_and(seen)
    }

    /// Put fixed words in the place of each value of `settings` that names a hidden zone.
    fn withhold(&self, settings: &mut [SettingValues]) {
        for one in settings {
            for value in [&mut one.before, &mut one.after].into_iter().flatten() {
                if self.withholds(&one.setting, value) {
                    *value = serde_json::Value::from(WITHHELD_ZONE);
                }
            }
        }
    }
}

/// The value of a setting that names a zone that the account cannot view.
const WITHHELD_ZONE: &str = "a zone that this account cannot view";

/// The body of one page: `target` against `running`, past `after`, at most `limit` files, and of them
/// what `reader` can view.
fn compare(
    config: &config::ConfigManager,
    running: u64,
    target: u64,
    (after, limit): (Option<&Path>, usize),
    reader: Option<&Reader>,
) -> Result<Vec<u8>, Problem> {
    let row = config
        .revisions(target.checked_add(1).map(Revision::new), 1)
        .map_err(|error| Problem::storage("The history could not be read", error))?
        .into_iter()
        .find(|row| row.revision == Some(Revision::new(target)));
    let not_kept = || Problem::not_found(format!("revision {target} is not kept"));
    // The order of the rollback's own checks: a row that failed first, then its record. A row
    // whose refusal the server could not write says `staged`, and fails all the same
    // (`ConfigManager::row_failed`).
    if row.as_ref().is_some_and(|row| config.row_failed(row)) {
        return Err(Problem::invalid(&config::ConfigManager::failed_refusal(
            Revision::new(target),
        )));
    }
    if !row.as_ref().is_some_and(config::holds_record) {
        return Err(not_kept());
    }
    // A record that names a file under a name the walk skips, which the rollback refuses before it
    // compares anything: the same answer here, rather than a difference that lists the file as one
    // the rollback would add.
    if let Some(refused) = row.as_ref().and_then(config::skipped_record_refusal) {
        // The refusal names the file, which can be one that the caller cannot view.
        return Err(match reader {
            None => Problem::invalid(&refused),
            Some(_) => Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-configuration",
                "The configuration does not validate",
                format!("revision {target} holds a file under a name that no revision takes"),
            ),
        });
    }
    let unread = |error: Option<CommandError>| {
        // The summary, which quotes no value.
        tracing::error!(
            error = %error.as_ref().map_or_else(
                || String::from("no record"),
                |error| error.logged().to_string()
            ),
            revision = running,
            "the record of the running revision does not read"
        );
        Problem::storage(
            "The running revision could not be read",
            format!("the record of revision {running} does not read"),
        )
    };
    let identity = match config.record_identity(Revision::new(running)) {
        Ok(Some(identity)) => identity,
        Ok(None) => return Err(unread(None)),
        Err(error) => return Err(unread(Some(error))),
    };
    let tag = crate::entity_tag::header(&config::RecordTag::of(Revision::new(running), &identity));
    let kept = config.kept().map_err(|error| listing(&error))?;
    if target != running && kept.binary_search(&Revision::new(target)).is_err() {
        return Err(not_kept());
    }
    let written =
        |error: serde_json::Error| Problem::storage("The difference could not be written", error);
    // The files go straight into the body, between its head and its tail.
    let mut body = format!(
        "{{\"revision\":{target},\"running\":{running},\"tag\":{},\"files\":[",
        serde_json::to_string(&tag).map_err(written)?
    )
    .into_bytes();
    let (mut next, mut hidden) = (None, false);
    if target != running {
        let mut pair = Pair {
            running,
            target,
            before: config
                .recorded_digests(Revision::new(running))
                .map_err(|error| unread(Some(error)))?,
            // A record that holds no revision is one that is not kept. Any other error is the
            // store's.
            after: config
                .recorded_digests(Revision::new(target))
                .map_err(|error| match error {
                    CommandError::Invalid(_) => not_kept(),
                    other => Problem::storage("The history could not be read", other),
                })?,
        };
        hidden = reader.is_some_and(|reader| reader.narrow(config, &mut pair));
        let read = |revision: u64, path: &Path| config.file_of(Revision::new(revision), path);
        let shown = |file, change, mut settings: Option<Vec<SettingValues>>| {
            if let (Some(reader), Some(settings)) = (reader, &mut settings) {
                reader.withhold(settings);
            }
            FileDifference::of(file, change, settings)
        };
        match page(&pair, after, limit, BUDGET, &mut body, read, shown) {
            Ok(page) => next = page.next,
            Err(failed) => return Err(after_a_failed_read(config, &pair, failed)),
        }
    }
    body.push(b']');
    if let Some(next) = &next {
        body.extend_from_slice(b",\"next\":");
        serde_json::to_writer(&mut body, next).map_err(written)?;
    }
    if hidden {
        body.extend_from_slice(b",\"hidden\":true");
    }
    body.push(b'}');
    Ok(body)
}

/// The problem of a listing of the kept configurations that did not read.
fn listing(error: &CommandError) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The kept configurations could not be listed",
        error.to_string(),
    )
}

/// The answer to a read of a file that failed. A prune between the listing and the read is not
/// damage: a target that went is not kept, and a running revision that went is a moment to try
/// again in. Anything else is a file that does not match its record.
fn after_a_failed_read(config: &config::ConfigManager, pair: &Pair, failed: Unread) -> Problem {
    let Unread {
        revision,
        path,
        error,
    } = failed;
    let kept = match config.kept() {
        Ok(kept) => kept,
        Err(error) => return listing(&error),
    };
    if kept.binary_search(&Revision::new(pair.target)).is_err() {
        return Problem::not_found(format!("revision {} is not kept", pair.target));
    }
    if kept.binary_search(&Revision::new(pair.running)).is_err() {
        return Problem::unavailable(format!(
            "revision {} stopped running and went while it was read. Read the difference again",
            pair.running
        ));
    }
    // The summary of the error goes to the log, which the console shows. The answer names the
    // file and the way out, and no path of the state root, as a read of the text of a file does.
    tracing::error!(
        error = %error.logged(),
        file = %path.display(),
        revision,
        "a kept file could not be read"
    );
    let problem = match &error {
        CommandError::Invalid(invalid) => format!(": {}.", invalid.problem),
        _ => String::from(": could not be read."),
    };
    Problem::storage(
        "The configuration could not be read",
        format!(
            "{} of revision {revision}{problem} Roll back to a revision that verifies, or \
             restore from a backup",
            path.display()
        ),
    )
}

/// The two manifests of a comparison, by digest.
struct Pair {
    running: u64,
    target: u64,
    before: Digests,
    after: Digests,
}

/// A read of one file that failed.
struct Unread {
    revision: u64,
    path: PathBuf,
    error: CommandError,
}

/// What one page wrote: how many files, and the `after` of the next page.
#[derive(Debug, Default)]
struct Page {
    files: usize,
    next: Option<PathBuf>,
}

/// One page of the files whose digests differ in `pair`, past `after`, at most `limit`, each
/// written into `body` as JSON, with a comma between two. `read` gives one file of one revision. A
/// file of settings takes its two texts, which are dropped with its tables and values before the
/// next file. `shown` gives the file as the answer has it. Any other file is read not at all. The page stops after the file that takes the text
/// read, or the answer written, past its budget.
fn page<T: AsRef<[u8]>, F: Serialize>(
    pair: &Pair,
    after: Option<&Path>,
    limit: usize,
    budget: Budget,
    body: &mut Vec<u8>,
    mut read: impl FnMut(u64, &Path) -> Result<Option<T>, CommandError>,
    shown: impl Fn(PathBuf, Change, Option<Vec<SettingValues>>) -> F,
) -> Result<Page, Unread> {
    let mut paths: Vec<&PathBuf> = pair
        .before
        .keys()
        .chain(pair.after.keys())
        .filter(|path| pair.before.get(*path) != pair.after.get(*path))
        .filter(|path| after.is_none_or(|after| path.as_path() > after))
        .collect();
    paths.sort();
    paths.dedup();
    let mut one = |revision: u64, path: &Path| match read(revision, path) {
        Ok(Some(text)) => Ok(text),
        Ok(None) => Err(Unread {
            revision,
            path: path.to_path_buf(),
            error: CommandError::Invalid(settings::ConfigError::invalid(
                path,
                "generation",
                "is in what this revision was recorded as holding and is not there",
            )),
        }),
        Err(error) => Err(Unread {
            revision,
            path: path.to_path_buf(),
            error,
        }),
    };
    let (mut read_bytes, start) = (0, body.len());
    let mut page = Page::default();
    for (at, path) in paths.iter().enumerate() {
        let (old, new) = (
            pair.before.contains_key(*path),
            pair.after.contains_key(*path),
        );
        let change = match (old, new) {
            (false, _) => Change::Added,
            (true, true) => Change::Replaced,
            (true, false) => Change::Removed,
        };
        let settings = if reads_settings(path) {
            let before = old.then(|| one(pair.running, path)).transpose()?;
            let after = new.then(|| one(pair.target, path)).transpose()?;
            read_bytes += before.as_ref().map_or(0, |text| text.as_ref().len())
                + after.as_ref().map_or(0, |text| text.as_ref().len());
            setting_values(
                path,
                before.as_ref().map(AsRef::as_ref),
                after.as_ref().map(AsRef::as_ref),
            )
        } else {
            None
        };
        let file = shown((*path).clone(), change, settings);
        if page.files > 0 {
            body.push(b',');
        }
        serde_json::to_writer(&mut *body, &file).map_err(|error| Unread {
            revision: pair.target,
            path: (*path).clone(),
            error: CommandError::Invalid(settings::ConfigError::invalid(
                path,
                "generation",
                format!("could not be written as JSON: {error}"),
            )),
        })?;
        page.files += 1;
        let full =
            page.files == limit || read_bytes > budget.read || body.len() - start > budget.answer;
        if full {
            if at + 1 < paths.len() {
                page.next = Some((*path).clone());
            }
            break;
        }
    }
    Ok(page)
}

#[cfg(test)]
#[path = "difference/tests.rs"]
mod tests;
