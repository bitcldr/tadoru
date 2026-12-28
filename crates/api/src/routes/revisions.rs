//! The routes of `/api/revisions`: the history of the configuration, page by page, and the
//! rollback to an older revision.

use crate::guard::Needs;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use config::Payload;
use serde::Serialize;
use tadoru_core::rights::Section;
use tadoru_core::{Revision, UnixSeconds};

use super::proved_change::{self, Asks, Showing};
use super::{Applied, RevisionOrigin, RevisionState, now_seconds};
use crate::problem::Problem;
use crate::{ApiState, auth};

/// One revision, as the history shows it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = Revision)]
pub struct RevisionRow {
    /// The number this change became. Numbers only ever go up, including for a
    /// rollback and for a change that was refused.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The command that asked for it. A client whose change timed out with no key to
    /// retry with looks for this.
    pub command: String,
    /// What the change was, in words.
    pub summary: String,
    /// Where it came from: `api`, `filesystem`, `cluster`, `dynamic-update`, `acme`, `witness`,
    /// `expiry`, `catalog` or `signing`. An expiry sweep and a change of the keys of a zone make no
    /// revision, so no row of the history has `expiry` or `signing`. A sync of a secondary catalog
    /// zone is `catalog`, with the catalog as the actor.
    pub origin: RevisionOrigin,
    /// Who or what inside that origin. Absent for an origin with nobody behind it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Where it got to: `activated` for a change that is running, `failed` for one
    /// that was refused, and `staged` or `received` for one a crash interrupted.
    pub state: RevisionState,
    /// Why it was refused. Absent for a change that was applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// When it was recorded, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// The entity tag of this revision, as a read of it carries in `ETag`, quotes and all: the
    /// value that `If-Match` takes. Absent for a change that made no generation, such as
    /// a refused one, and where the record does not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// `true` on the row of the revision that runs, and `false` on every other row. A rollback
    /// sends the `tag` of this row in `If-Match`. Where the running row is not on the page, no
    /// row of the page says `true`.
    pub running: bool,
    /// `true` where a rollback to this revision can find its content now: the row holds a record
    /// that names the revision, `generations/<revision>/` is on disk, the revision does not run,
    /// and the row does not say `failed`. A fact of the moment of the read, not a promise: a prune
    /// can delete the directory before the rollback, which then answers 422.
    pub restorable: bool,
    /// The files that the revision changed, and the settings of each, by name and with no value.
    /// A refused change has it too: what it tried to change. Absent for a row recorded before the
    /// ledger recorded what a revision changed, for a change refused before it built a set of files
    /// (such as a stale `If-Match`), and where the server could not record it, which it logs as a
    /// warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub changed: Option<settings::changes::Changes>,
    /// `true` where the revision changed a file or thawed a zone that the account cannot view, or where
    /// nobody can tell what it changed. `changed` then holds what the account can view, `command` is `hidden`, and
    /// `actor` is absent. Absent for every other row. An account that cannot view each part of the
    /// configuration reads a `summary` made from the files that it can view, and fixed words in
    /// `problem`, on every row, because the words of a change can name something else. It reads an
    /// `actor` and a `command` for the origin `api` alone.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(value_type = Option<bool>, nullable = false)]
    pub hidden: bool,
}

/// The `problem` of a refused change for an account that cannot view each part of the configuration.
pub(crate) const REFUSED: &str =
    "it was refused, and the reason can name something that this account cannot view";

/// The most files that a summary names.
const NAMED: usize = 3;

impl RevisionRow {
    /// Leave in this row what `caller`, who cannot view each part of the configuration, can view of what
    /// the revision changed. The words that the ledger holds go in each case: a summary quotes a value or
    /// names a file that did not change, and a reason names whatever a check met.
    fn shown_to(&mut self, caller: &auth::Caller, parts: &mut config::command::parts::Parts<'_>) {
        let refused = self.state == RevisionState::Failed;
        let shown = Shown::of(&mut self.changed, self.revision, refused, caller, parts);
        self.hidden = shown.hidden;
        self.summary = shown.summary;
        self.problem = self.problem.take().map(|_| String::from(REFUSED));
        if self.hidden || self.origin != RevisionOrigin::Api {
            self.command = String::from("hidden");
            self.actor = None;
        }
    }
}

/// What an account that cannot view each part of the configuration is told of one revision. The history
/// and the audit both take it, so neither says more than the other.
pub(crate) struct Shown {
    /// The revision changed something that the account cannot view, or nobody can tell what it changed.
    pub(crate) hidden: bool,
    pub(crate) summary: String,
}

impl Shown {
    /// Leave in `changed` the files that `caller` can view.
    pub(crate) fn of(
        changed: &mut Option<settings::changes::Changes>,
        revision: Revision,
        refused: bool,
        caller: &auth::Caller,
        parts: &mut config::command::parts::Parts<'_>,
    ) -> Self {
        use config::command::parts::Before;
        let views = |needed: Vec<tadoru_core::rights::Touched>| {
            needed.iter().all(|part| caller.rights.allows(part))
        };
        let mut files = Vec::new();
        let mut hidden = true;
        if let Some(changed) = changed {
            let all = changed.files.len();
            changed
                .files
                .retain(|file| views(parts.needed(&file.file, Before::Parent, revision)));
            // The records of the ledger know the files that the row only counts.
            let counted = changed.more == 0
                || parts.changed(revision).is_some_and(|paths| {
                    let mut paths = paths.iter();
                    paths.all(|path| views(parts.needed(path, Before::Parent, revision)))
                });
            let mut whole = changed.files.len() == all && counted;
            if !whole {
                changed.more = 0;
            }
            // A change with no file changed the state of a zone, or repeated what ran.
            if whole && !refused {
                let beside = parts.needed_for_thaws(revision);
                whole = views(beside.clone()) && !(changed.files.is_empty() && beside.is_empty());
            }
            whole &= !(refused && changed.files.is_empty());
            hidden = !whole;
            files = changed
                .files
                .iter()
                .map(|file| file.file.display().to_string())
                .collect();
            files.extend(
                (0..changed.more)
                    .take(1)
                    .map(|_| String::from("more files")),
            );
        }
        Self {
            hidden,
            summary: summary_of(&files, hidden),
        }
    }
}

/// The summary of a row from the files that the account can view.
fn summary_of(files: &[String], hidden: bool) -> String {
    let mut named: Vec<String> = files.iter().take(NAMED).cloned().collect();
    if files.len() > NAMED {
        named.push(String::from("more files"));
    }
    match (named.is_empty(), hidden) {
        (true, true) => String::from("a change of something that this account cannot view"),
        (true, false) => String::from("a change of the state of a zone"),
        (false, true) => format!(
            "a change of {}, and of something that this account cannot view",
            named.join(", ")
        ),
        (false, false) => format!("a change of {}", named.join(", ")),
    }
}

/// What `GET /api/revisions` asks for: one page of the history.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RevisionPage {
    /// List the rows with a smaller revision than this one. The next page takes the smallest
    /// `revision` of the page before. Absent, the page starts at the newest row.
    #[param(value_type = Option<u64>, example = 38)]
    pub before: Option<String>,
    /// The most rows the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
}

impl RevisionPage {
    /// The rows of a page when the request names no `limit`.
    pub(super) const DEFAULT: usize = 200;
    /// The most rows a page holds.
    pub(super) const MOST: usize = 1000;

    /// The page as numbers, or the problem that a parameter which does not read answers. Each
    /// parameter is taken as text and read here, so a bad one answers a problem document and not
    /// the plain text 400 of the extractor.
    fn read(&self) -> Result<(Option<u64>, usize), Problem> {
        let before = match self.before.as_deref() {
            None => None,
            Some(text) => Some(text.parse::<u64>().map_err(|_| {
                Problem::bad_request(format!("before: {text:?} is not a revision"))
            })?),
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
        Ok((before, limit))
    }
}

/// The generation history, newest first, one page at a time.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `history`. The answer holds the parts of
/// the configuration that the account can view, and says where something else changed.
#[utoipa::path(
    get,
    path = "/api/revisions",
    tag = "revisions",
    params(RevisionPage),
    responses(
        (status = 200, body = Vec<RevisionRow>, description = "One page of the history, newest first. A refused change is here too, with the reason. An empty array is the end of the history", example = json!([{"revision": 2, "command": "api:2644e6b680cedf4d73fba923", "summary": "set max_retries to 4 in server.toml", "origin": "api", "actor": "alice", "state": "activated", "at": 1789137416, "tag": "\"2.4f1c09a2be57d3e8106fa9c4d2b0e771\"", "running": true, "restorable": false, "changed": {"files": [{"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}]}}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`before` is not a revision, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the history failed, or the listing of the kept configurations did not read (`storage`). A listing that fails is never a page where every row reads `restorable` false"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "For an account that cannot view each part of the configuration: two such pages are made already and none ended within 5 seconds (`busy-comparing`). Try again"),
    ),
)]
pub(super) async fn revisions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<RevisionPage>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    let caller = match auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::view(Section::History),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // A query that does not read at all, such as `limit` sent twice, is a problem document too,
    // and it comes after the credentials, as every other bad page does.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, a revision, and `limit`, a number, each once",
        )
        .into_response();
    };
    let (before, limit) = match asked.read() {
        Ok(page) => page,
        Err(problem) => return problem.into_response(),
    };
    // On a blocking thread, because SQLite is synchronous and a transaction must
    // never span an `await`.
    // The tag of each row reads its record, so it is made on the same thread. The listing of the
    // kept directories comes after the rows, once for the page, so a prune in between reads as
    // what a rollback would find.
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || {
        let rows = config
            .acts()
            .history(before.map(Revision::new), limit)
            .map_err(config::CommandError::from)
            .map(|rows| {
                rows.into_iter()
                    // A record that names a file under a name the walk skips is one a rollback
                    // refuses, so the row is not restorable.
                    // A row that failed is read after the rows, so a refusal that this process could
                    // not write before the check reads false. One after it reads true for this answer,
                    // and the rollback, under the lock, refuses it (`ConfigManager::row_failed`).
                    .map(|row| {
                        let reached = config::holds_record(&row)
                            && config::skipped_record_refusal(&row).is_none()
                            && !config.row_failed(&row);
                        (config::record_tag_of(&row), reached, row)
                    })
                    .collect::<Vec<_>>()
            });
        rows.map(|rows| (rows, config.kept()))
    })
    .await;
    // Read after the rows: a change that lands in between runs a revision that is not on the
    // page, so no row says `running`, rather than an older row that no longer runs.
    let running = state.live.revision();

    match read {
        Ok(Ok((_, Err(error)))) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The kept configurations could not be listed",
            error.to_string(),
        )
        .into_response(),
        Ok(Ok((rows, Ok(kept)))) => {
            // `revisions` reads the rows with a revision alone, so `filter_map` drops nothing.
            let history: Vec<RevisionRow> = rows
                .into_iter()
                .filter_map(|(tag, recorded, row)| {
                    let revision = row.revision?.value();
                    let restorable = recorded
                        && kept.binary_search(&Revision::new(revision)).is_ok()
                        && revision != running;
                    let changed = changed_of(&row);
                    Some(RevisionRow {
                        tag: tag.as_ref().map(crate::entity_tag::header),
                        revision: Revision::new(revision),
                        command: row.id.to_string(),
                        summary: row.summary,
                        origin: RevisionOrigin::from(&row.origin),
                        actor: row.origin.actor().map(ToString::to_string),
                        state: RevisionState::from(row.state),
                        problem: row.problem,
                        at: row.received_at,
                        running: revision == running,
                        restorable,
                        changed,
                        hidden: false,
                    })
                })
                .collect();
            if caller.views_every_file() {
                return Json(history).into_response();
            }
            // On a blocking thread again: what a file belongs to is in the record of its revision. It
            // reads the records of the page, so a few pages at once take a place. The comparisons have
            // places of their own, so no page keeps another account from one.
            let permit = match crate::difference::place(&state.narrowing).await {
                Ok(permit) => permit,
                Err(problem) => return problem.into_response(),
            };
            let config = std::sync::Arc::clone(&state.config);
            let shown = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut parts = config::command::parts::Parts::of(&config);
                let mut history = history;
                for row in &mut history {
                    row.shown_to(&caller, &mut parts);
                }
                history
            });
            match shown.await {
                Ok(history) => Json(history).into_response(),
                Err(error) => Problem::storage(
                    "The history could not be read",
                    crate::problem::ended(&error),
                )
                .into_response(),
            }
        }
        Ok(Err(error)) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The history could not be read",
            error.to_string(),
        )
        .into_response(),
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "The history could not be read",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
    }
}

/// What the row of a command says that it changed. A text that does not read gives none, with a
/// warning, so one row does not fail the page.
fn changed_of(row: &state::Recorded) -> Option<settings::changes::Changes> {
    let text = row.changes.as_deref()?;
    match settings::changes::Changes::from_text(text) {
        Ok(changes) => Some(changes),
        Err(error) => {
            tracing::warn!(
                target: "api::routes",
                command = %row.id,
                error = %error.logged(),
                "what a revision changed does not read, so its row says nothing"
            );
            None
        }
    }
}

/// Put an older revision's content back, as a new revision.
///
/// The revisions that a rollback reaches are the rows of `GET /api/revisions` that read
/// `restorable`: a revision whose record and configuration are kept, that does not run, and whose
/// change did not fail. A row that says `failed` is refused, and so is a row whose refusal the
/// server could not write, which still says `staged`.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    post,
    path = "/api/revisions/{revision}/rollback",
    tag = "revisions",
    params(
        ("revision" = u64, Path, description = "The revision whose content to restore", example = 4),
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("tadoru-proof" = Option<String>, Header, description = "Needed where the rollback changes `sign-in.toml` or `console_url`, and a session alone can send it. The JSON object with `password`, the current password of your own account, and with a second factor `code`, in base64url with no padding, 8 KiB at most. A proof that comes is always checked and used, also where the change does not need it, but for a repeat with the same `Idempotency-Key`, which gets its answer with no proof. It is used once, also where the change then fails"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the new revision it became", example = json!({"revision": 5, "command": "api:6c11a254b8879d46b4680d06", "warnings": []})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A header this cannot read. Or: `Tadoru-Proof` came twice or is no proof (`bad-request`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the password in `Tadoru-Proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and the proof has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account, your role or your session changed during the request, and neither the change nor the code was used"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is no admin, whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`. A rollback needs the right on each part that it changes back, and without one it is `not-permitted`. Or: an administrator changed who can log in and sent no `Tadoru-Proof` (`proof-needed`, with `setting` set to `proof`). An API token gets the same type with no `setting`, also with a proof. Who is no administrator gets `not-permitted` for such a change"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, a key that names a change of the records of a zone, or a rollback that changes the files of a frozen primary zone (`zone-frozen`). A request with a key that was refused goes again with a new key, or with none."),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The revision is not one to go back to (`invalid-configuration`), and the `detail` says why: `revision N failed, so a rollback cannot reach it` for a row that says `failed`, or that still says `staged` because the server could not write its refusal, `revision N is already running`, `there is no revision N in the command log` for a revision with no record, a revision that an older build recorded with a file under a name that the walk of the config root skips (`Revision N was recorded with the file`, whose `file` is `generations/N/<path>` and whose `setting` is `generation`), or a directory of its configuration that is gone or does not match its record. A rollback that changes a stub zone which holds the journal of a primary zone, or turns it into a primary, is refused too, its deletion first being the way out: `this stub holds the journal of a primary zone, and this rollback changes it`, whose `file` is the directory of the zone in the configuration root and whose `setting` is `zones`, whether or not that journal ends in a freeze. A rollback to a revision whose `zone.toml` turns `record_expiry` on is refused where the zone, with the changes of its journal, holds an expiry time at or before now (`expiry-past-on`, `setting` `record_expiry`, the records in `detail`), and while the clock gate does not trust the clock (`invalid-configuration`, the same `setting`). A rollback that turns the key off is never refused for its expiry times. A rollback to files whose every NS record of the apex has an expiry time, which a build before that rule took, is refused (`apex-ns-expiry`, `setting` `zones`, the file `records.zone`). The `file` names the directory of the revision, relative to the state root (`generations/N`) for a row that says `failed`, or the configuration root for one that runs, and for the first three the `setting` is `payload`. The refused rollback is a revision of its own, which says `failed`. Or: the proof has a `code` that is no code (`invalid-code`)", example = json!({"type": "/problems/invalid-configuration", "title": "The configuration would not be valid", "status": 422, "detail": "revision 4 failed, so a rollback cannot reach it", "file": "generations/4", "setting": "payload"})),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the change waited 20 seconds for its turn (`out-of-time`): it was refused and changed nothing, so send it again. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back. Or: a change with the same `Idempotency-Key` runs with a proof (`still-writing`), or the server runs 256 changes with a proof (`changes-busy`). Then the proof of this request was not used. Or: too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: too many wrong passwords in proofs. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait"),
    ),
)]
pub(super) async fn rollback(
    State(state): State<ApiState>,
    Path(revision): Path<u64>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    showing: Showing,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::History),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    // No stronger role than a write. A rollback restores the configuration files of
    // an older revision, and every one of those is a file an operator can change one
    // setting at a time. The one exception is what an admin alone gives in `blocking.toml`
    // and `node.toml`: `change_on` judges the grants of a rollback by
    // the record of its revision, so an operator's rollback to a revision that held one is
    // refused with `needs-admin`.
    //
    // It used to need the role that changes who exists, because `users.toml` was one of the files
    // it restored: rolling back was a way to restore somebody's old role, or their old password
    // verifier, without the role for either. Accounts left the configuration, so that whole class
    // of escalation went with them. Two earlier attempts at guarding it, one comparing the
    // revisions outside the write lock, are both gone.

    // The payload is the number in the path, so nothing of the body reaches the write.
    let payload = Payload::Rollback {
        to: Revision::new(revision),
    };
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

#[cfg(test)]
#[path = "revisions_tests.rs"]
mod tests;
