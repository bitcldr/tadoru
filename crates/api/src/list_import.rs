//! `POST /api/blocking/import`: the import of a file of names or patterns into the operator's own
//! entries of `blocking.toml`. [`export`] holds `GET /api/blocking/export`.
//!
//! The import does the work of `tadoru blocklist import` with the code that the command line uses,
//! `settings::list_import`, against the `blocking.toml` of the revision that runs. It makes one
//! `ReplaceFile` of `blocking.toml` against that revision, through the steps of the upload of a list
//! (`crate::list_upload::write`), so a change in between is a `409` and a keyed repeat gets its
//! first answer.

use crate::guard::Needs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use serde::Serialize;
use settings::list_import::{self, Refused, Untaken, Which, Written};
use tadoru_core::Revision;

use crate::list_upload::landing::{self, Act, Landed};
use crate::list_upload::write::{self, Request};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

pub mod export;

/// The path of the import, as its row in the guard names it.
pub const PATH: &str = "/api/blocking/import";

/// Where the entries of an import go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImportInto {
    /// Names, into `[[allow]]`.
    Allow,
    /// Names, into `[[block]]`.
    Block,
    /// Patterns of a blocker regex list, into `[[regex]]`.
    Regex,
}

impl ImportInto {
    /// Where the entries go, for the words of the audit row.
    fn place(self) -> &'static str {
        match self {
            Self::Allow => "the allow list",
            Self::Block => "the block list",
            Self::Regex => "the regex rules",
        }
    }

    /// The word of the query, which also names the command.
    fn word(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::Regex => "regex",
        }
    }
}

/// The query of an import.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ImportQuery {
    /// `allow` or `block` for a file of names, `regex` for a file of patterns.
    #[param(example = "block")]
    pub into: ImportInto,
}

/// The answer of an import.
///
/// Three forms. A revision that this request made gives `revision`, `command`, `added`, `already`,
/// and `address` where an added `;reply=IP` rule answers with the address of `blocking.toml`. A
/// keyed repeat gives `revision` and `command` of the first try, with `repeat: true`, and no counts,
/// because the ledger keeps the revision and the command alone. A file that adds nothing, sent with
/// no key, gives the revision that runs, `added: 0`, `already` and `unchanged: true`, and no
/// `command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListImported {
    /// The revision that the import made, or the one that runs where nothing changed.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command of the change, or of the first try on a repeat. A keyed file that adds nothing
    /// has one too, because it makes a revision of its own. Absent only where the request had no
    /// key and the file added nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub command: Option<String>,
    /// How many names or rules of the file this added. Absent on a repeat.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub added: Option<u64>,
    /// How many names or rules of the file were there already, or twice in the file. Absent on a
    /// repeat.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub already: Option<u64>,
    /// With `into=regex`, the address that the added `;reply=IP` rules answer with, as
    /// `blocking.toml` names it. Absent otherwise, and on a repeat.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub address: Option<String>,
    /// True for the answer of a keyed repeat. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub repeat: Option<bool>,
    /// True where the request had no key and the revision that runs holds every name or rule of
    /// the file. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unchanged: Option<bool>,
}

/// Import a file of names into the allow or the block list of `blocking.toml`, or a file of
/// patterns into its `[[regex]]` entries, as one revision.
///
/// The file is read as `tadoru blocklist import` reads it: plain names, `*.name` lines and hosts
/// lines for `allow` and `block`, and one pattern a line with `;querytype=`, `;reply=` and
/// `;invert` for `regex`. A comment and a blank line are skipped. All or nothing: one line that
/// the import cannot take refuses the whole file, and the refusal names the line. What the file
/// holds is added to what the list holds, and a name or a rule that is there already is counted,
/// not added. The import is checked against `blocking.toml` of the revision that runs, and written
/// against that revision, so a change in between is a `409`. A file that adds nothing, sent with no
/// key, changes nothing. With a key it makes a revision of its own with the same `blocking.toml`,
/// so a retry of the key gets that answer. A key sent again with another file or another `into` is
/// another import. The body is read whatever its `Content-Type` says.
///
/// Role: `operator` or `admin`, or the server's own uid or root on the socket.
#[utoipa::path(
    post,
    path = "/api/blocking/import",
    tag = "blocking",
    params(
        ImportQuery,
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. An import written against a tag that does not run is refused with 409, before the file is read"),
        ("idempotency-key" = Option<String>, Header, description = "Names this import, by the file and `into`, so sending it again answers with the first outcome rather than importing twice. The same key with another file or another `into` is another import"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The file, up to 4 MiB, the bound of `blocking.toml`: one name or one pattern a line. Any content type is taken, so `curl --data-binary @names.txt` works. A line that is not UTF-8 is refused as that line",
        example = "ads.example.com\n0.0.0.0 tracker.example.net\n",
    ),
    responses(
        (status = 200, body = ListImported, description = "Imported, with the revision it became and the counts. A keyed repeat gets `revision` and `command` of its first try and `repeat: true`, with no counts, whatever runs now. A file that adds nothing, sent with no key, answers `unchanged: true` with the revision that runs, and no command", example = json!({"revision": 9, "command": "api:0be1c0a7de54b18e2b7ac641", "added": 2, "already": 1})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No `into`, a word that is not `allow`, `block` or `regex`, another query key, an empty or unreadable `Idempotency-Key`, or an `If-Match` this cannot read. Nothing is recorded, with a key too"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "An `If-Match` that does not name the revision that runs, or a revision that moved between the read of `blocking.toml` and the write (`stale-revision`): nothing was imported, so read again and send it again. Or the first try of the key was refused (`already-refused`), with its words: send it again with a new key, or with none. A request with a key keeps its first refusal, the 409 of an `If-Match` and each 422 included. A revision that moved is not kept, so the same request with the same key reads the new revision and can land"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A line of the file that the import cannot take, or a file that holds no name or no rule (`invalid-import`), with `line` where one line is at fault. A pattern file of more than 200 different rules is refused at the 201st, as a line. A `;reply=IP` rule where `blocking.toml` names no `block_v4` or `block_v6` is `invalid-import` too, with its `line` and `file` `blocking.toml`. A list that would pass its bound, 10,000 names in one list or 200 patterns, with what it holds already (`too-many-entries`): a file of names is read up to the name past the bound, and refused there. Or `blocking.toml` with the import would not be valid (`invalid-configuration`), with `file` and `setting`"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "`blocking.toml` of the revision that runs could not be read, or a thread of the import before the write did not end: nothing was submitted (`storage`, `internal`). Or the thread of the write, or of the record of a refusal, did not end: the answer names the command in `command`, whose outcome is not known, so send it again with the same key, or look for the command in `GET /api/revisions`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The import ran out of time with nothing of it recorded (`out-of-time`), which is safe to send again. Too many changes wait (`too-many-changes`), with nothing submitted. The ledger did not answer for the key in time (`ledger-unread`): an earlier try may have landed, so send it again with the same key. The change did not settle in time (`still-writing`): its outcome is not known, and the answer names the command in `command`, so send it again with the same key, or look for it in `GET /api/revisions`. Or the server is stopping (`stopping`), and nothing changed"),
    ),
)]
pub async fn import_entries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    query: Result<Query<ImportQuery>, QueryRejection>,
    charge: Option<axum::Extension<Arc<crate::guard::Charge>>>,
    body: axum::body::Bytes,
) -> Response {
    // The bytes of the body, which each task that holds the body or its text keeps until it ends,
    // also past the answer.
    let charge = charge.map(|axum::Extension(charge)| charge);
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
    let Ok(Query(asked)) = query else {
        return Problem::bad_request(
            "the query takes `into`: allow or block for a file of names, regex for a file of \
             patterns",
        )
        .into_response();
    };
    let against = match crate::entity_tag::against(&headers) {
        Ok(against) => against,
        Err(problem) => return problem.into_response(),
    };
    let deadline = tokio::time::Instant::now() + crate::WRITE_TIMEOUT;
    let digest = match digest_of(body.clone(), charge.clone(), deadline).await {
        Ok(digest) => digest,
        Err(problem) => return problem.into_response(),
    };
    let identity = identity_of(asked.into, &digest);
    let keyed = match crate::routes::keyed_id(&headers, &identity, &caller) {
        Ok(keyed) => keyed,
        Err(problem) => return problem.into_response(),
    };
    let unkeyed = keyed.is_none();
    if let Some(first) = landing::repeat(
        &state.config,
        keyed.map(|id| caller.command(id, None, identity.clone())),
        deadline,
        Act::Import,
        |error| caller.heard_and_told(&state, error),
    )
    .await
    {
        return match first {
            Ok(landed) => answer(landed, None),
            Err(problem) => problem.into_response(),
        };
    }
    let base = state.live.snapshot().revision;
    let summary = format!(
        "import into {} of {}",
        asked.into.place(),
        settings::blocking::FILE
    );
    #[cfg(test)]
    hooks::reach(hooks::Point::Snapshot, &body).await;
    let request = Request {
        state: &state,
        headers: &headers,
        identity: &identity,
        caller: &caller,
        base: base.value(),
        deadline,
        act: Act::Import,
        summary: Some(&summary),
    };
    match write::stale_for(
        &state.config,
        against.as_ref(),
        base.value(),
        deadline,
        Act::Import,
    )
    .await
    {
        Ok(None) => {}
        Ok(Some(stale)) => return refused(&request, stale).await,
        Err(problem) => return problem.into_response(),
    }
    #[cfg(test)]
    let marked = body.clone();
    let planned = match plan(
        &state.config,
        asked.into,
        body,
        charge.clone(),
        base.value(),
        deadline,
    )
    .await
    {
        Ok(Ok(planned)) => planned,
        Ok(Err(refusal)) => return refused(&request, refusal).await,
        Err(problem) => return problem.into_response(),
    };
    #[cfg(test)]
    hooks::reach(hooks::Point::Plan, &marked).await;
    let Planned { text, written } = planned;
    let counts = Counts {
        added: written.added,
        already: written.already,
        address: written.address,
    };
    let content = match (written.added, unkeyed) {
        // Nothing to add and no key: nothing is submitted. The base and the
        // `If-Match` are held under the lock of the applier first, so the answer never says that
        // a revision that no longer runs holds the file.
        (0, true) => {
            return match write::confirm(&request).await {
                Ok(()) => answer_unchanged(base.value(), &counts),
                Err(problem) => problem.into_response(),
            };
        }
        // Nothing to add, with a key: the command is recorded with the bytes that run, as a keyed
        // upload of the same text is, so a retry of the key gets this answer.
        (0, false) => text,
        (_, _) => written.content,
    };
    let payload = config::Payload::ReplaceFile {
        path: PathBuf::from(settings::blocking::FILE),
        content,
    };
    match write::submit(&request, payload, charge).await {
        Ok(landed) => answer(landed, Some(&counts)),
        Err(problem) => problem.into_response(),
    }
}

/// What an import read and will write.
struct Planned {
    /// `blocking.toml` of the base, as the revision holds it.
    text: String,
    /// What the import writes, with its counts.
    written: Written,
}

/// The counts of an import that this request ran.
struct Counts {
    added: usize,
    already: usize,
    address: Option<String>,
}

/// The SHA-256 of the body, on a blocking thread by `deadline`, which keeps `keep` until it ends.
async fn digest_of(
    body: axum::body::Bytes,
    keep: Option<Arc<crate::guard::Charge>>,
    deadline: tokio::time::Instant,
) -> Result<[u8; 32], Problem> {
    let hashing = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        config::zone_import::digest(&body)
    });
    match tokio::time::timeout_at(deadline, hashing).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(digest)) => Ok(digest),
        Ok(Err(error)) => Err(landing::unjoined(
            &error,
            "the digest of the file",
            Act::Import,
        )),
    }
}

/// The payload that names the command of the import of the body with `digest` into `into`,
/// whatever `blocking.toml` holds when it lands.
///
/// A batch of two members: a `ReplaceFile` of `blocking.toml` whose content is the SHA-256 of the
/// body, and a `Set` named `import` of `blocking.toml` with the word of `into`. No other route names
/// its command by a batch that starts with a `ReplaceFile` of `blocking.toml`: `PUT /api/blocking`
/// sends a lone `ReplaceFile`, `PATCH` sends `Set` and `Unset`, and the upload of a list starts its
/// batch with the list file. So a key used on two routes is two commands, and a key sent again with
/// another file or another `into` is another command. Nothing applies this payload.
fn identity_of(into: ImportInto, digest: &[u8; 32]) -> config::Payload {
    let file = PathBuf::from(settings::blocking::FILE);
    config::Payload::Batch(vec![
        config::Payload::ReplaceFile {
            path: file.clone(),
            content: format!("sha256:{}", hex(digest)),
        },
        config::Payload::Set {
            path: file,
            setting: String::from("import"),
            value: format!("\"{}\"", into.word()),
        },
    ])
}

/// `bytes` as lowercase hexadecimal digits.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The deadline of the plan of `body`: `deadline`, or a shorter one that a test set.
fn hooks_deadline(_body: &[u8], deadline: tokio::time::Instant) -> tokio::time::Instant {
    #[cfg(test)]
    if let Some(shorter) = hooks::deadline_of(_body) {
        return shorter;
    }
    deadline
}

/// Why the plan of an import did not come to a write.
enum Unplanned {
    /// The revision `base` no longer runs, and its file did not read: the `409` of a moved base.
    Moved,
    /// The file of the running revision did not read, with the words for the log.
    Broken(String),
}

/// The plan of the import of `body` into `into`, against `blocking.toml` of revision `base`, on a
/// blocking thread by `deadline`, which keeps `keep` until it ends. `Ok(Err)` is a refusal of the
/// file or of the result, which a key records. `Err` is an answer that records nothing.
async fn plan(
    config: &Arc<config::ConfigManager>,
    into: ImportInto,
    body: axum::body::Bytes,
    keep: Option<Arc<crate::guard::Charge>>,
    base: u64,
    deadline: tokio::time::Instant,
) -> Result<Result<Planned, Problem>, Problem> {
    if tokio::time::Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let deadline = hooks_deadline(&body, deadline);
    let manager = Arc::clone(config);
    let planning = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        #[cfg(test)]
        hooks::hold(&body);
        let text = running_text(&manager, base)?;
        Ok(planned(into, &body, text))
    });
    match tokio::time::timeout_at(deadline, planning).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(Ok(planned))) => Ok(planned),
        Ok(Ok(Err(Unplanned::Moved))) => Err(landing::moved(base, Act::Import)),
        Ok(Ok(Err(Unplanned::Broken(why)))) => {
            tracing::warn!(
                revision = base,
                reason = %why,
                "blocking.toml of the running revision does not read, so an import stopped"
            );
            Err(Problem::storage(
                "The configuration could not be read",
                format!(
                    "{} of revision {base}, which runs, could not be read, and nothing was \
                     imported. The log of the server says why",
                    settings::blocking::FILE
                ),
            ))
        }
        Ok(Err(error)) => Err(landing::unjoined(
            &error,
            "the plan of the import",
            Act::Import,
        )),
    }
}

/// `blocking.toml` of revision `base`, from its generation. A generation without the file holds
/// the empty file, as the applier reads it.
fn running_text(manager: &config::ConfigManager, base: u64) -> Result<String, Unplanned> {
    match manager.file_of(Revision::new(base), Path::new(settings::blocking::FILE)) {
        Ok(Some(bytes)) => String::from_utf8(bytes)
            .map_err(|_| Unplanned::Broken(String::from("the file is not UTF-8"))),
        Ok(None) => Ok(String::new()),
        Err(error) => match manager.generations().current() {
            Ok(current) if current != Some(Revision::new(base)) => Err(Unplanned::Moved),
            _ => Err(Unplanned::Broken(error.logged().to_string())),
        },
    }
}

/// The plan of the import of `body` into `into` against `text`: what it writes, or its refusal.
fn planned(into: ImportInto, body: &[u8], text: String) -> Result<Planned, Problem> {
    let written = match into {
        ImportInto::Allow | ImportInto::Block => {
            let which = match into {
                ImportInto::Allow => Which::Allow,
                _ => Which::Block,
            };
            let read =
                list_import::distinct_names_in(body).map_err(|refused| unimportable(&refused))?;
            list_import::with_distinct_names(&text, which, &read)
                .map_err(|untaken| untakeable(&untaken, untaken.said_of_names(which)))?
        }
        ImportInto::Regex => {
            let rules = list_import::rules_in(body).map_err(|refused| unimportable(&refused))?;
            list_import::with_rules(&text, &rules)
                .map_err(|untaken| untakeable(&untaken, untaken.said_of_rules()))?
        }
    };
    Ok(Planned { text, written })
}

/// The `422 invalid-import` of a file that the reader refuses: with its line where one line is at
/// fault. The words are built from the fields of the refusal, because `Refused::said_of` names a
/// file, and a body has no name.
fn unimportable(refused: &Refused) -> Problem {
    let detail = match refused.line {
        Some(at) => format!("line {at} {}", refused.reason),
        None => format!("the file {}, so nothing was imported", refused.reason),
    };
    Problem {
        line: refused.line,
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-import",
            crate::zone_import::INVALID_IMPORT,
            detail,
        )
    }
}

/// The `422` of an import that `blocking.toml` cannot take, with `said` its words: a list past its
/// bound is `too-many-entries`, and the rest is `invalid-import` about `blocking.toml`.
fn untakeable(untaken: &Untaken, said: String) -> Problem {
    match untaken {
        Untaken::TooMany { .. } => Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "too-many-entries",
            "The list would pass its bound",
            said,
        ),
        Untaken::NoAddress { line } => Problem {
            line: Some(*line),
            file: Some(String::from(settings::blocking::FILE)),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-import",
                crate::zone_import::INVALID_IMPORT,
                said,
            )
        },
        Untaken::Unreadable(_) => Problem {
            file: Some(String::from(settings::blocking::FILE)),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-import",
                crate::zone_import::INVALID_IMPORT,
                said,
            )
        },
    }
}

/// Answer `refusal` of the import, recorded under the key where the request has one.
async fn refused(request: &Request<'_>, refusal: Problem) -> Response {
    let detail = refusal.detail.clone();
    match write::refuse(request, refusal, &detail).await {
        Ok(landed) => answer(landed, None),
        Err(landing::Refusal::Stands(refusal)) => refusal.into_response(),
        Err(landing::Refusal::Problem(problem)) => (*problem).into_response(),
    }
}

/// The answer of `landed`, with the counts where this request planned the import.
fn answer(landed: Landed, counts: Option<&Counts>) -> Response {
    let counted = |counts: Option<&Counts>| {
        counts.map_or((None, None, None), |counts| {
            (
                Some(counts.added as u64),
                Some(counts.already as u64),
                counts.address.clone(),
            )
        })
    };
    let imported = match landed {
        Landed::Applied(applied) => {
            let (added, already, address) = counted(counts);
            ListImported {
                revision: applied.revision,
                command: Some(applied.id.to_string()),
                added,
                already,
                address,
                repeat: None,
                unchanged: None,
            }
        }
        // A repeat says what the ledger keeps, and no count of this request: the counts of the
        // first try are not kept, and this one did not write.
        Landed::Repeat(repeated) => ListImported {
            revision: repeated.first().revision,
            command: Some(repeated.first().id.to_string()),
            added: None,
            already: None,
            address: None,
            repeat: Some(true),
            unchanged: None,
        },
        Landed::Unchanged(unchanged) => {
            let (added, already, address) = counted(counts);
            ListImported {
                revision: unchanged.revision(),
                command: None,
                added,
                already,
                address,
                repeat: None,
                unchanged: Some(true),
            }
        }
    };
    (StatusCode::OK, Json(imported)).into_response()
}

/// The answer of a file that adds nothing, sent with no key, against revision `base`.
fn answer_unchanged(base: u64, counts: &Counts) -> Response {
    let imported = ListImported {
        revision: Revision::new(base),
        command: None,
        added: Some(counts.added as u64),
        already: Some(counts.already as u64),
        address: None,
        repeat: None,
        unchanged: Some(true),
    };
    (StatusCode::OK, Json(imported)).into_response()
}

/// The places where a test holds an import, by the body of its request, so tests that run at once
/// do not meet.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::{Arc, Mutex};

    use tokio::sync::Notify;

    /// A pause: told once the route reached it, and waiting for the test.
    #[derive(Debug, Default)]
    pub(crate) struct Pause {
        pub(crate) reached: Notify,
        pub(crate) resume: Notify,
    }

    /// Where an import waits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        /// After it read the revision that runs, before the check of `If-Match`.
        Snapshot,
        /// After its plan, before the submit or the answer of no change.
        Plan,
    }

    type Pauses = Mutex<Vec<(Point, Vec<u8>, Arc<Pause>)>>;

    static PAUSES: Pauses = Mutex::new(Vec::new());

    /// Pause the next import whose body is `body` at `point`.
    pub(crate) fn pause(point: Point, body: &[u8]) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        if let Ok(mut pauses) = PAUSES.lock() {
            pauses.push((point, body.to_vec(), Arc::clone(&pause)));
        }
        pause
    }

    type Holds = Mutex<
        Vec<(
            Vec<u8>,
            std::sync::mpsc::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >;

    static HOLDS: Holds = Mutex::new(Vec::new());
    static DEADLINES: Mutex<Vec<(Vec<u8>, tokio::time::Instant)>> = Mutex::new(Vec::new());

    /// Hold the blocking thread of the plan of the next import of `body` until the sender it gives
    /// back sends or drops. The receiver hears that the thread started.
    pub(crate) fn hold_plan(
        body: &[u8],
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (started, heard) = std::sync::mpsc::channel();
        let (release, waits) = std::sync::mpsc::channel();
        if let Ok(mut holds) = HOLDS.lock() {
            holds.push((body.to_vec(), started, waits));
        }
        (heard, release)
    }

    /// Give the plan of the next import of `body` the deadline `at`.
    pub(crate) fn plan_until(body: &[u8], at: tokio::time::Instant) {
        if let Ok(mut deadlines) = DEADLINES.lock() {
            deadlines.push((body.to_vec(), at));
        }
    }

    pub(super) fn deadline_of(body: &[u8]) -> Option<tokio::time::Instant> {
        let mut deadlines = DEADLINES.lock().ok()?;
        let at = deadlines.iter().position(|(named, _)| named == body)?;
        Some(deadlines.remove(at).1)
    }

    pub(super) fn hold(body: &[u8]) {
        let taken = HOLDS.lock().ok().and_then(|mut holds| {
            let at = holds.iter().position(|(named, _, _)| named == body)?;
            Some(holds.remove(at))
        });
        if let Some((_, started, waits)) = taken {
            let _ = started.send(());
            let _ = waits.recv();
        }
    }

    pub(super) async fn reach(point: Point, body: &[u8]) {
        let taken = PAUSES.lock().ok().and_then(|mut pauses| {
            let at = pauses
                .iter()
                .position(|(held, named, _)| *held == point && named == body)?;
            Some(pauses.remove(at).2)
        });
        if let Some(pause) = taken {
            pause.reached.notify_one();
            pause.resume.notified().await;
        }
    }
}

#[cfg(test)]
#[path = "list_import/tests.rs"]
mod tests;
