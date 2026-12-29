//! The audit: one list of who did what, from five ledgers.

use std::cell::Cell;
use std::hash::{BuildHasher as _, Hash as _, Hasher as _};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use config::ConfigManager;
use config::command::parts::{Before, Parts};
use serde::Serialize;
use settings::changes::Changes;
use settings::kept::{KeptChange, KeptChanges, KeptPart};
use state::{AuthStore, StoreError};
use tadoru_core::rights::Section;
use tadoru_core::{CommandId, Revision};

use crate::difference::{NAMES_A_ZONE, WITHHELD_ZONE};
use crate::guard::Needs;
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

mod lines;
mod merge;
mod rows;

pub use lines::follow;
pub use rows::{AuditLedger, AuditOutcome, AuditRow};

use merge::{BadCursor, Places, Read, Scope, Work, cursor_of, cursor_text};
use rows::Viewer;

/// The rows of a page when the request names no `limit`, and the most that it can name.
const DEFAULT_ROWS: usize = 200;
const MOST_ROWS: usize = 1_000;

/// The most rows that one request reads.
const MOST_READS: usize = 20_000;
/// The same for an account that cannot view each part of the configuration: what a revision belongs to
/// is in the records of two revisions, which is more work for a row.
const MOST_NARROWED_READS: usize = 2_000;
/// How many rows are read between two looks at the time.
const CHUNK: usize = 256;
/// The same for such an account. For one row, the whole list of the files of a revision can be read.
const NARROWED_CHUNK: usize = 8;
/// The most text that one request reads.
const MOST_BYTES: usize = 16 * 1024 * 1024;
/// How long one request reads, inside the budget of the reads of the accounts.
const MOST_TIME: Duration = Duration::from_secs(2);

/// This run of the server. A number that no other run has, and no secret.
static RUN: LazyLock<u64> = LazyLock::new(|| {
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
});

/// What `GET /api/audit` asks for.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
pub struct AuditPage {
    /// The `next` of the page before, with the same filters. Absent, the page starts at the newest row.
    pub before: Option<String>,
    /// The most rows of the page, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
    /// The rows of this time and later, in seconds since the Unix epoch.
    #[param(value_type = Option<i64>, example = 1789137416)]
    pub from: Option<String>,
    /// The rows of this time and earlier, in seconds since the Unix epoch.
    #[param(value_type = Option<i64>, example = 1789223816)]
    pub to: Option<String>,
    /// The rows of this actor, by the whole name or the whole identifier.
    #[param(example = "alice")]
    pub actor: Option<String>,
    /// The rows of this action.
    #[param(example = "cache-flush")]
    pub action: Option<String>,
    /// The rows whose `object` is this one.
    pub object: Option<String>,
    /// The rows of this ledger alone.
    #[param(value_type = Option<AuditLedger>)]
    pub ledger: Option<String>,
    /// `true` shows the changes of the records and of the keys of a zone too that the server made for a
    /// machine or for itself, such as a dynamic update.
    #[param(value_type = Option<bool>)]
    pub machines: Option<String>,
}

/// One page of the audit.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditList {
    /// The rows, newest first. A page can hold fewer rows than `limit`, or none, and still have a `next`.
    pub rows: Vec<AuditRow>,
    /// What the next page sends as `before`. Absent at the end of the audit.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub next: Option<String>,
}

/// One row of the audit with its values.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditEntry {
    #[serde(flatten)]
    pub row: AuditRow,
    /// The files that the revision changed, and the names of their settings, where the account can view
    /// them. Absent for each other row.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub changed: Option<Changes>,
    /// What the revision changed, with the values before and after. Absent for each other row, for a
    /// change that did not apply, and for a row of an older version. A secret, a note and a path are
    /// never in it: `hidden` says that such a setting changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub values: Option<KeptChanges>,
    /// What stood at the name when the person of an override decided. Absent for each other row.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub shown: Option<String>,
    /// The risk of the way that this person took, as they read it. Absent for each other row.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub said: Option<String>,
}

impl From<AuditRow> for AuditEntry {
    /// The entry of a row with no values.
    fn from(row: AuditRow) -> Self {
        Self {
            row,
            changed: None,
            values: None,
            shown: None,
            said: None,
        }
    }
}

/// The filters of a request, read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Filter {
    from: Option<i64>,
    to: Option<i64>,
    actor: Option<String>,
    action: Option<String>,
    object: Option<String>,
    ledger: Option<usize>,
    machines: bool,
}

impl Filter {
    /// Whether the finished row `row` is one that the request asks for.
    fn keeps(&self, row: &AuditRow) -> bool {
        let is = |asked: &Option<String>, held: Option<&String>| {
            asked.is_none() || asked.as_ref() == held
        };
        self.from.is_none_or(|from| row.at.value() >= from)
            && self.to.is_none_or(|to| row.at.value() <= to)
            && is(&self.action, Some(&row.action))
            && is(&self.object, row.object.as_ref())
            && (is(&self.actor, row.actor_name.as_ref()) || is(&self.actor, row.actor.as_ref()))
    }
}

impl AuditPage {
    fn read(self) -> Result<(Filter, usize, Option<String>), Problem> {
        fn number<T: std::str::FromStr>(
            name: &str,
            text: Option<String>,
        ) -> Result<Option<T>, Problem> {
            text.map(|text| {
                text.parse()
                    .map_err(|_| Problem::bad_request(format!("{name}: {text:?} is not a number")))
            })
            .transpose()
        }
        let limit = number("limit", self.limit)?.unwrap_or(DEFAULT_ROWS);
        if !(1..=MOST_ROWS).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {MOST_ROWS}"
            )));
        }
        let ledger = self.ledger.as_deref().map(ledger_of).transpose()?;
        let machines = match self.machines.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(other) => {
                return Err(Problem::bad_request(format!(
                    "machines: {other:?} is not true or false"
                )));
            }
        };
        let filter = Filter {
            from: number("from", self.from)?,
            to: number("to", self.to)?,
            actor: self.actor,
            action: self.action,
            object: self.object,
            ledger: ledger.map(|ledger| ledger as usize),
            machines,
        };
        Ok((filter, limit, self.before))
    }
}

fn ledger_of(text: &str) -> Result<AuditLedger, Problem> {
    let mut all = AuditLedger::ALL.into_iter();
    all.find(|ledger| ledger.label() == text).ok_or_else(|| {
        Problem::bad_request(format!(
            "ledger: {text:?} is not configuration, accounts, sessions, acts or overrides"
        ))
    })
}

/// Refuse a ledger that an admin alone reads, before anything of it is read.
fn may_read(viewer: &Viewer, ledger: AuditLedger) -> Result<(), Problem> {
    match ledger.of_admins() && !viewer.reads_all() {
        true => Err(Problem::forbidden(format!(
            "the ledger {} is for an admin",
            ledger.label()
        ))),
        false => Ok(()),
    }
}

/// The scope of a cursor: the filters, and what the caller can view now. A right that came or went makes
/// another list.
fn scope_of(filter: &Filter, viewer: &Viewer) -> Scope {
    let mut hasher = std::hash::DefaultHasher::new();
    let caller = viewer.caller();
    filter.hash(&mut hasher);
    viewer.reads_all().hash(&mut hasher);
    format!("{:?}", caller.rights).hash(&mut hasher);
    Scope {
        run: *RUN,
        asked: hasher.finish(),
    }
}

/// The audit, newest first: who did what, from where, and how it ended.
///
/// Each revision is in it, whoever made it, also the server itself. A change of the records or of the keys
/// of a zone that the server made for a machine or for itself is in it with `machines=true` alone.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `history`. The rows of the ledgers
/// `accounts` and `sessions`, and the fields `actor`, `credential` and `client`, are for an admin and for
/// the socket. Each other row needs the right that a read of the same thing needs.
#[utoipa::path(
    get,
    path = "/api/audit",
    tag = "audit",
    params(AuditPage),
    responses(
        (status = 200, body = AuditList, description = "One page of the audit. Inside one ledger the rows stand in the order of the writes. Between the ledgers the newest goes first, so a clock that jumped can put two rows of two ledgers in the wrong order", example = json!({"rows": [{"ledger": "acts", "row": "12", "at": 1789137420, "action": "cache-flush", "object": "all", "actor": "b470dfe3a6d01b92", "actor_name": "alice", "how": "session", "credential": "5f0c", "client": "192.0.2.7", "outcome": "done"}, {"ledger": "configuration", "row": "r43", "at": 1789137416, "action": "change", "detail": "set max_retries to 4 in server.toml", "actor": "b470dfe3a6d01b92", "actor_name": "alice", "how": "token", "credential": "91ab", "client": "192.0.2.7", "outcome": "done", "revision": 43}]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A parameter does not read. Or `before` is of an earlier run of the server (`cursor-old`), or of other filters or other rights (`cursor-other`): start at the first page"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this, or a ledger that is for an admin"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the audit failed (`storage`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read did not end within 3 seconds (`accounts-busy`), or two such pages are made already for accounts that cannot view each part of the configuration (`busy-comparing`). Try again"),
    ),
)]
pub(crate) async fn audit(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Result<Query<AuditPage>, QueryRejection>,
) -> Response {
    let viewer = match viewer(&state, &headers, local, client).await {
        Ok(viewer) => viewer,
        Err(problem) => return problem.into_response(),
    };
    let Ok(Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, `limit`, `from`, `to`, `actor`, `action`, `object`, \
             `ledger` and `machines`, each once",
        )
        .into_response();
    };
    match listed(&state, viewer, asked).await {
        Ok(list) => Json(list).into_response(),
        Err(problem) => problem.into_response(),
    }
}

async fn viewer(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Result<Viewer, Problem> {
    let need = Needs::view(Section::History);
    auth::reader_or_socket(state, headers, local, client, need, now_seconds)
        .await
        .map(Viewer::of)
}

async fn listed(state: &ApiState, viewer: Viewer, asked: AuditPage) -> Result<AuditList, Problem> {
    let (filter, limit, before) = asked.read()?;
    if let Some(ledger) = filter.ledger {
        may_read(&viewer, AuditLedger::ALL[ledger])?;
    }
    let scope = scope_of(&filter, &viewer);
    let from = match before.as_deref() {
        None => Places::TOP,
        Some(text) => cursor_of(text, scope).map_err(refused)?,
    };
    // What a hidden part belongs to is read from the records of the revisions, a few pages at once.
    let permit = match viewer.views_every_file() {
        true => None,
        false => Some(crate::difference::place(&state.narrowing).await?),
    };
    let config = std::sync::Arc::clone(&state.config);
    let page = auth::read(state, move |store| {
        let _permit = permit;
        read_page(&config, store, &viewer, &filter, from, limit)
    })
    .await?
    .map_err(|error| unread(&error))?;
    Ok(AuditList {
        rows: page.rows,
        next: page.next.map(|places| cursor_text(scope, places)),
    })
}

/// The text of the error goes to the log, because it can hold a word of a row.
fn unread(error: &StoreError) -> Problem {
    tracing::error!(target: "api::audit", error = %error, "the audit could not be read");
    Problem::storage(
        "The audit could not be read",
        "the log of the server says why",
    )
}

fn refused(cursor: BadCursor) -> Problem {
    let (kind, title, detail) = match cursor {
        BadCursor::Unread => {
            return Problem::bad_request("before: this is no `next` of a page of the audit");
        }
        BadCursor::Old => (
            "cursor-old",
            "The page is of an earlier run of the server",
            "the server started again since that page. Start at the first page",
        ),
        BadCursor::Other => (
            "cursor-other",
            "The page is of another request",
            "the filters or the rights of the account are not those of that page. Start at the first \
             page",
        ),
    };
    Problem::new(StatusCode::BAD_REQUEST, kind, title, detail)
}

fn read_page(
    config: &ConfigManager,
    store: &AuthStore,
    viewer: &Viewer,
    filter: &Filter,
    from: Places,
    limit: usize,
) -> Result<merge::Page<AuditRow>, StoreError> {
    let since = Instant::now();
    let bytes = Cell::new(0_usize);
    let (reads, chunk) = match viewer.views_every_file() {
        true => (MOST_READS, CHUNK),
        false => (MOST_NARROWED_READS, NARROWED_CHUNK),
    };
    let work = Work {
        rows: limit,
        reads,
        chunk,
    };
    let mut parts = Parts::of(config);
    let read = |ledger: usize, below: i64, most: usize| {
        let ledger = AuditLedger::ALL[ledger];
        let asked = filter.ledger.is_none_or(|only| only == ledger as usize);
        if !asked || (ledger.of_admins() && !viewer.reads_all()) {
            return Ok(Vec::new());
        }
        let rows = read_ledger(
            config, store, viewer, filter, &mut parts, &bytes, ledger, below, most,
        )?;
        let read: usize = rows
            .iter()
            .filter_map(|read| read.row.as_ref())
            .map(size_of_row)
            .sum();
        bytes.set(bytes.get() + read);
        Ok(rows)
    };
    let goes_on = || bytes.get() < MOST_BYTES && since.elapsed() < MOST_TIME;
    merge::page(from, work, read, |row| filter.keeps(row), goes_on)
}

/// The text that a row holds.
fn size_of_row(row: &AuditRow) -> usize {
    [
        &row.object,
        &row.name,
        &row.detail,
        &row.was,
        &row.actor_name,
        &row.problem,
    ]
    .into_iter()
    .flatten()
    .map(String::len)
    .sum()
}

#[allow(clippy::too_many_arguments)]
fn read_ledger(
    config: &ConfigManager,
    store: &AuthStore,
    viewer: &Viewer,
    filter: &Filter,
    parts: &mut Parts<'_>,
    bytes: &Cell<usize>,
    ledger: AuditLedger,
    below: i64,
    most: usize,
) -> Result<Vec<Read<AuditRow>>, StoreError> {
    let acts = config.acts();
    Ok(match ledger {
        AuditLedger::Configuration => acts
            .commands(below, most, !viewer.sees_records())?
            .into_iter()
            .map(|row| Read {
                place: row.place,
                at: row.at.value(),
                row: {
                    let id = row.id.clone();
                    let changed = || changed_of(config, &id, bytes);
                    let zones = || acts.zones_of(&id).unwrap_or_default();
                    let shown = viewer.command(row, filter.machines, changed, zones, parts);
                    shown.map(|(row, _)| row)
                },
            })
            .collect(),
        AuditLedger::Accounts => store
            .account_changes_page(u64::try_from(below).ok(), most)?
            .into_iter()
            .map(|(seq, change)| Read {
                place: i64::try_from(seq).unwrap_or(i64::MAX),
                at: change.at.value(),
                row: viewer.account(seq, change),
            })
            .collect(),
        AuditLedger::Sessions => store
            .session_acts_page(Some(below), most)?
            .into_iter()
            .map(|act| Read {
                place: act.seq,
                at: act.at.value(),
                row: viewer.session(act),
            })
            .collect(),
        AuditLedger::Acts => acts
            .page(below, most, viewer.acts().as_deref())?
            .into_iter()
            .map(|act| Read {
                place: act.seq,
                at: act.at.value(),
                row: viewer.act(act),
            })
            .collect(),
        // No work and no end of a page for a caller who sees none of them.
        AuditLedger::Overrides if !viewer.sees_records() => Vec::new(),
        AuditLedger::Overrides => acts
            .overrides(below, most)?
            .into_iter()
            .map(|row| Read {
                place: row.place,
                at: row.at.value(),
                row: viewer.overridden(row),
            })
            .collect(),
    })
}

/// What a revision changed, for the rule of what is hidden. One that does not read hides the revision.
/// `bytes` counts the text that is read.
fn changed_of(config: &ConfigManager, id: &CommandId, bytes: &Cell<usize>) -> Option<Changes> {
    let text = config.acts().changes_of(id).ok()??;
    bytes.set(bytes.get() + text.len());
    Changes::from_text(&text).ok()
}

/// One row of the audit, with the values before and after of a change of the configuration, or with what
/// the person of an override saw.
///
/// Role: as for `GET /api/audit`. The values are those of the files that the account can view.
#[utoipa::path(
    get,
    path = "/api/audit/{ledger}/{row}",
    tag = "audit",
    params(
        ("ledger" = AuditLedger, Path, description = "The `ledger` of the row"),
        ("row" = String, Path, description = "The `row` of the row", example = "r43"),
    ),
    responses(
        (status = 200, body = AuditEntry, description = "The row", example = json!({"ledger": "configuration", "row": "r43", "at": 1789137416, "action": "change", "detail": "set max_retries to 4 in server.toml", "actor_name": "alice", "how": "token", "outcome": "done", "revision": 43, "values": {"files": [{"file": "server.toml", "values": {"settings": [{"setting": "max_retries", "value": {"before": 3, "after": 4}}]}}]}})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "There is no such ledger"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this, or a ledger that is for an admin"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such row, or the account cannot view it"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the audit failed (`storage`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The read did not end within 3 seconds (`accounts-busy`), or too many comparisons run at once (`busy-comparing`). Try again"),
    ),
)]
pub(crate) async fn entry(
    State(state): State<ApiState>,
    Path((ledger, row)): Path<(String, String)>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Response {
    let found = async {
        let viewer = viewer(&state, &headers, local, client).await?;
        let ledger = ledger_of(&ledger)?;
        may_read(&viewer, ledger)?;
        let permit = match viewer.views_every_file() {
            true => None,
            false => Some(crate::difference::place(&state.narrowing).await?),
        };
        let config = std::sync::Arc::clone(&state.config);
        auth::read(&state, move |store| {
            let _permit = permit;
            read_entry(&config, store, &viewer, ledger, &row)
        })
        .await?
        .map_err(|error| unread(&error))?
        .ok_or_else(|| Problem::not_found("the audit has no such row"))
    };
    match found.await {
        Ok(entry) => Json(entry).into_response(),
        Err(problem) => problem.into_response(),
    }
}

fn read_entry(
    config: &ConfigManager,
    store: &AuthStore,
    viewer: &Viewer,
    ledger: AuditLedger,
    name: &str,
) -> Result<Option<AuditEntry>, StoreError> {
    let mut parts = Parts::of(config);
    if ledger == AuditLedger::Configuration {
        let acts = config.acts();
        let revision = name.strip_prefix('r').and_then(|text| text.parse().ok());
        let found = match (revision, CommandId::new(name)) {
            (Some(revision), _) => acts.command_of(Revision::new(revision))?,
            (None, Some(id)) => acts.command(&id)?,
            (None, None) => None,
        };
        let Some(found) = found else { return Ok(None) };
        let (id, revision) = (found.id.clone(), found.revision);
        let bytes = Cell::new(0);
        let zones = || acts.zones_of(&id).unwrap_or_default();
        let changes = || changed_of(config, &id, &bytes);
        let row = viewer.command(found, true, changes, zones, &mut parts);
        // Where the row does not give the id of its command, a request by that id finds nothing.
        let row = row.filter(|(row, _)| row.command.is_some() || name == row.row);
        let Some((row, left)) = row else {
            return Ok(None);
        };
        let changed = match (revision, viewer.views_every_file()) {
            (None, _) => None,
            (Some(_), true) => changes(),
            (Some(_), false) => left,
        };
        // A change that ended after its row was read has no values here.
        let values = match revision.filter(|_| row.outcome == AuditOutcome::Done) {
            None => None,
            Some(revision) => acts.values_of(&id)?.and_then(|text| {
                let kept = serde_json::from_str::<KeptChanges>(&text).ok()?;
                Some(match viewer.views_every_file() {
                    true => kept,
                    false => values_for(viewer, &mut parts, Revision::new(revision), kept),
                })
            }),
        };
        return Ok(Some(AuditEntry {
            changed,
            values,
            ..row.into()
        }));
    }
    if ledger == AuditLedger::Overrides {
        let found = CommandId::new(name).map(|id| config.acts().override_seen(&id));
        let Some((row, seen)) = found.transpose()?.flatten() else {
            return Ok(None);
        };
        let said = viewer.said(&row.asked, seen.said);
        return Ok(viewer.overridden(row).map(|row| AuditEntry {
            shown: Some(seen.shown),
            said: Some(said),
            ..row.into()
        }));
    }
    let Some(place) = name.parse::<i64>().ok().filter(|place| *place > 0) else {
        return Ok(None);
    };
    let rows = read_ledger(
        config,
        store,
        viewer,
        &Filter::default(),
        &mut parts,
        &Cell::new(0),
        ledger,
        place.saturating_add(1),
        1,
    )?;
    Ok(rows
        .into_iter()
        .find(|read| read.place == place)
        .and_then(|read| read.row)
        .map(AuditEntry::from))
}

/// Leave in `kept` the files that the caller can view, with no name of a zone that they cannot.
fn values_for(
    viewer: &Viewer,
    parts: &mut Parts<'_>,
    revision: Revision,
    mut kept: KeptChanges,
) -> KeptChanges {
    // The count of the files that did not fit can count a hidden one. The row says that some are.
    kept.more = 0;
    kept.files.retain(|file| {
        let needed = parts.needed(std::path::Path::new(&file.file), Before::Parent, revision);
        needed
            .iter()
            .all(|part| viewer.caller().rights.allows(part))
    });
    // The id of a zone that went can be the id of another zone now, so nobody can say what a zone was that
    // an old value names. A caller who views each zone gets it.
    let zones = viewer.caller().views_every_zone();
    for file in &mut kept.files {
        let KeptPart::Values(values) = &mut file.kept else {
            continue;
        };
        for one in &mut values.settings {
            if let KeptChange::Value { before, after } = &mut one.change {
                for value in [before, after].into_iter().flatten() {
                    if !zones && NAMES_A_ZONE.contains(&one.setting.as_str()) {
                        *value = serde_json::Value::from(WITHHELD_ZONE);
                    }
                }
            }
        }
    }
    kept
}
