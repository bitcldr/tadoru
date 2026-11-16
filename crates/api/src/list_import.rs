//! `POST /api/blocking/import`: the import of a file of names or patterns into the operator's own
//! entries of `blocking.toml` (`11-console-parity/02-allow-and-block-lists.md`, "The import and
//! the export of the entries (gap C10)").
//!
//! The import does the work of `tadoru blocklist import` with the code that the command line uses,
//! `config::list_import`, against the `blocking.toml` of the revision that runs. It makes one
//! `ReplaceFile` of `blocking.toml` against that revision, through the steps of the upload of a list
//! (`crate::list_upload::write`), so a change in between is a `409` and a keyed repeat gets its
//! first answer.
//!
//! Task 26b1 holds the parts that the handler calls, and task 26b2 adds the handler, so until then
//! nothing calls them.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::http::StatusCode;
use config::list_import::{self, Refused, Untaken, Which, Written};

use crate::list_upload::landing::{self, Act};
use crate::problem::Problem;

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

/// What an import read and will write.
struct Planned {
    /// `blocking.toml` of the base, as the revision holds it.
    text: String,
    /// What the import writes, with its counts.
    written: Written,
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
/// another file or another `into` is another command (decision 638). Nothing applies this payload.
fn identity_of(into: ImportInto, digest: &[u8; 32]) -> config::Payload {
    let file = PathBuf::from(config::blocking::FILE);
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
                    config::blocking::FILE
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
    match manager.file_of(base, Path::new(config::blocking::FILE)) {
        Ok(Some(bytes)) => String::from_utf8(bytes)
            .map_err(|_| Unplanned::Broken(String::from("the file is not UTF-8"))),
        Ok(None) => Ok(String::new()),
        Err(error) => match manager.generations().current() {
            Ok(current) if current != Some(base) => Err(Unplanned::Moved),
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
            file: Some(String::from(config::blocking::FILE)),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-import",
                crate::zone_import::INVALID_IMPORT,
                said,
            )
        },
        Untaken::Unreadable(_) => Problem {
            file: Some(String::from(config::blocking::FILE)),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-import",
                crate::zone_import::INVALID_IMPORT,
                said,
            )
        },
    }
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
