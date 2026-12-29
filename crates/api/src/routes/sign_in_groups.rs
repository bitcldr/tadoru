//! The map of the groups of a login provider: `GET` and `PUT /api/sign-in-settings/groups`.
//!
//! A line can make an administrator of a person whom nobody here named. So an admin alone reads the map, and each
//! change needs the proof of the person, also one that only takes lines away.
//!
//! The version of the map and what a group gives are read in the transaction of the write. The words of the request
//! about them are what its writer saw, and a write only compares them.
//!
//! The names of the groups at the provider are texts of a stranger. No refusal and no log line repeats one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use state::{GroupMap, MAX_ISSUERS_WITH_LINES, MAX_LINES_OF_ISSUER, MapLine, MapSet, MapVersion};
use tadoru_core::UnixSeconds;
use tadoru_core::login_provider::Issuer;

use super::accounts::actor;
use super::code::{Takes, Whence};
use super::proof::{self, Person, Proof};
use super::second_factor::{begins, refused, too_late, uncertain};
use super::sign_in_settings::running_file;
use super::{Held, now_seconds};
use crate::entity_tag::nibble;
use crate::guard::{Charge, Needs};
use crate::problem::Problem;
use crate::{ApiState, RequestBound, auth};

/// The most octets of the name of a group at the provider.
const MAX_REMOTE: usize = 1024;

/// What `GET /api/sign-in-settings/groups` asks for.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ShownIssuer {
    /// An issuer to list also where it has no line and does not run, to fill its map before the change of the settings.
    #[param(example = "https://new.example.net/")]
    issuer: Option<String>,
}

/// The map of the groups, for each login provider.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMaps {
    /// Each issuer that has a line, the `issuer` of the settings that run, and the one that the request names, in the
    /// order of their texts.
    pub issuers: Vec<GroupMapOfIssuer>,
}

/// Which group of one login provider gives which group of this server.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMapOfIssuer {
    /// The issuer, as the provider writes it.
    pub issuer: String,
    /// Whether it was the `issuer` of the settings that run when the server read them, also while the login there is
    /// off. The lines of another issuer give nobody anything.
    pub in_force: bool,
    /// The version of these lines. Send it back with a change. A change of any map makes the version of each one new.
    pub version: String,
    /// The lines, in the order in which they came.
    pub lines: Vec<GroupMapLine>,
}

/// One line of the map: who is in the group `remote` of the provider gets the group `group` of this server.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMapLine {
    /// The name of the group at the provider. It is a text of the provider, so show it as text.
    pub remote: String,
    /// The identifier of the group of this server.
    pub group: String,
    /// The name of the group of this server.
    pub name: String,
    /// Whether the group makes its members administrators. A role that this build does not know counts as one.
    pub gives_admin: bool,
}

/// The body of `PUT /api/sign-in-settings/groups`: all lines of one issuer. The lines of another one stay.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGroupMap {
    /// The issuer, as `issuer` of `[oidc]` takes it. It can be one that does not run yet.
    issuer: String,
    /// The `version` that the read gave for this issuer.
    version: String,
    /// All lines of the issuer, 256 at most, in any order. A line that is left out goes, and an empty list takes
    /// each one away.
    lines: Vec<NewGroupMapLine>,
    /// Your password again, which each change of the map needs.
    #[serde(default)]
    #[schema(nullable = false)]
    proof: Option<Proof>,
}

/// One line of a new map.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGroupMapLine {
    /// The name of the group at the provider, 1 to 1,024 bytes. Each byte counts, also a space and the case.
    remote: String,
    /// The identifier of the group of this server.
    group: String,
    /// What your page showed about the group: whether it makes its members administrators. Where that is not so at the
    /// write, nothing changes.
    gives_admin: bool,
}

impl GroupMapOfIssuer {
    fn of(issuer: String, map: GroupMap, running: Option<&Issuer>) -> Self {
        Self {
            in_force: running.is_some_and(|running| running.as_str() == issuer),
            issuer,
            version: text_of(map.version),
            lines: map
                .lines
                .into_iter()
                .map(|mapped| GroupMapLine {
                    remote: mapped.line.remote,
                    group: mapped.line.group,
                    name: mapped.name,
                    gives_admin: mapped.gives_admin,
                })
                .collect(),
        }
    }
}

/// A version as 64 lower-case hexadecimal digits.
fn text_of(MapVersion(octets): MapVersion) -> String {
    octets.iter().fold(String::new(), |mut text, octet| {
        let _ = write!(text, "{octet:02x}");
        text
    })
}

/// The version of the text that [`text_of`] made.
fn version_of(text: &str) -> Option<MapVersion> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let mut octets = [0; 32];
    if pairs.len() != octets.len() {
        return None;
    }
    for (octet, [high, low]) in octets.iter_mut().zip(pairs) {
        *octet = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(MapVersion(octets))
}

/// The refusal of a value of the request at `setting`, with words that hold nothing of the value.
fn invalid(setting: impl Into<String>, words: &str) -> Problem {
    Problem {
        setting: Some(setting.into()),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-group-map",
            "That is not a map that this server takes",
            words,
        )
    }
}

fn issuer_of(text: &str) -> Result<Issuer, Problem> {
    Issuer::parse(text).map_err(|_| {
        invalid(
            "issuer",
            "is no issuer. It is an https address with no user, no query and no `#`, 2,048 characters at most, as \
             the provider writes it",
        )
    })
}

/// The lines of a new map with what the page of the caller showed about each group.
fn lines_of(asked: Vec<NewGroupMapLine>) -> Result<BTreeMap<MapLine, bool>, Problem> {
    if asked.len() > MAX_LINES_OF_ISSUER {
        return Err(too_many_lines());
    }
    let mut lines = BTreeMap::new();
    for (at, line) in asked.into_iter().enumerate() {
        if !(1..=MAX_REMOTE).contains(&line.remote.len()) {
            return Err(invalid(
                format!("lines[{at}].remote"),
                "is the name of a group at the provider, and it has 1 to 1,024 bytes",
            ));
        }
        let mapped = MapLine {
            remote: line.remote,
            group: line.group,
        };
        if lines.insert(mapped, line.gives_admin).is_some() {
            return Err(invalid(
                format!("lines[{at}]"),
                "is there before with the same two groups. A map has each line once",
            ));
        }
    }
    Ok(lines)
}

fn too_many_lines() -> Problem {
    invalid(
        "lines",
        "holds more than 256 lines, the most for one issuer",
    )
}

fn map_changed() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "map-changed",
        "The map changed while you were looking",
        "somebody changed the map of a login provider, or a group of these lines now gives something else than \
         `gives_admin` says. Nothing changed now, and a code is still good. Read the map again",
    )
}

/// The 404 of a group of the lines `at`, whose identifier is a text of the request.
fn no_such_group(at: Option<usize>) -> Problem {
    Problem {
        setting: at.map(|at| format!("lines[{at}].group")),
        ..Problem::new(
            StatusCode::NOT_FOUND,
            "no-such-group",
            "There is no such group",
            "no group of accounts on this server has this identifier, so nothing changed. Read the groups again",
        )
    }
}

fn too_many_issuers() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "too-many-issuers",
        "Too many login providers have a map",
        format!(
            "{MAX_ISSUERS_WITH_LINES} other issuers have lines, so nothing changed. Take away the lines of one that \
             you do not use any more, with an empty list"
        ),
    )
}

/// The issuer of the settings that run.
async fn running_issuer(state: &ApiState) -> Result<Option<Issuer>, Response> {
    let revision = state.live.snapshot().revision.value();
    let running = running_file(state, revision).await?;
    Ok(running.oidc().issuer().cloned())
}

/// Which groups of each login provider give which groups of this server.
///
/// The names of the groups at a provider are texts of the provider. A page shows them as text.
///
/// Role: `admin`. An API token of an administrator can read them. The local socket needs a credential too.
#[utoipa::path(
    get,
    path = "/api/sign-in-settings/groups",
    tag = "configuration",
    params(ShownIssuer),
    responses(
        (status = 200, body = GroupMaps, description = "The map of each issuer", example = json!({"issuers": [{"issuer": "https://id.example.net/", "in_force": true, "version": "3f0c9a7b5d2e4f618091a2b3c4d5e6f73f0c9a7b5d2e4f618091a2b3c4d5e6f7", "lines": [{"remote": "dns-admins", "group": "7de6046c6554b95c", "name": "admins", "gives_admin": true}]}]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The query does not read, or it names `issuer` twice"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an administrator"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The `issuer` of the query is no issuer (`invalid-group-map`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The file of the running revision or the store could not be read"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn read_sign_in_groups(
    State(state): State<ApiState>,
    asked: Result<Query<ShownIssuer>, QueryRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    match maps(&state, asked, &headers, client).await {
        Ok(maps) => Json(maps).into_response(),
        Err(refused) => refused,
    }
}

async fn maps(
    state: &ApiState,
    asked: Result<Query<ShownIssuer>, QueryRejection>,
    headers: &HeaderMap,
    client: crate::guard::Client,
) -> Result<GroupMaps, Response> {
    auth::reader(state, headers, client, Needs::Admin, now_seconds)
        .await
        .map_err(IntoResponse::into_response)?;
    // The words of the rejection can repeat the query.
    let Ok(Query(asked)) = asked else {
        return Err(
            Problem::bad_request("the query is `issuer` with one issuer, or nothing")
                .into_response(),
        );
    };
    let named = asked.issuer.as_deref().map(issuer_of).transpose();
    let named = named.map_err(IntoResponse::into_response)?;
    let running = running_issuer(state).await?;
    let also: BTreeSet<String> = named
        .iter()
        .chain(&running)
        .map(|issuer| issuer.as_str().to_owned())
        .collect();
    let maps = auth::read(state, move |store| store.group_maps(also)).await;
    let maps = maps
        .map_err(IntoResponse::into_response)?
        .map_err(|error| Problem::store("The map could not be read", &error).into_response())?;
    let issuers = maps
        .into_iter()
        .map(|(issuer, map)| GroupMapOfIssuer::of(issuer, map, running.as_ref()))
        .collect();
    Ok(GroupMaps { issuers })
}

/// Set all lines of the map of one issuer. The lines of another issuer stay.
///
/// Nobody gets a group before the next login there. A line that goes takes its group from each person at once, and no
/// session ends. The request takes no `Idempotency-Key`: after a lost answer, read the map again. The repeat
/// of a change that added or removed a line is 409 `map-changed` and uses no code.
///
/// Role: `admin`, from a session, with `proof` for each change. An API token cannot change the map.
#[utoipa::path(
    put,
    path = "/api/sign-in-settings/groups",
    tag = "configuration",
    security(("session" = [])),
    params(
        ("x-csrf-token" = String, Header, description = "The forgery token from the session, which this route always needs, because it takes a session alone"),
    ),
    request_body(content = NewGroupMap, description = "All lines of one issuer, with the version that you read and your password again", example = json!({"issuer": "https://id.example.net/", "version": "3f0c9a7b5d2e4f618091a2b3c4d5e6f73f0c9a7b5d2e4f618091a2b3c4d5e6f7", "lines": [{"remote": "dns-admins", "group": "7de6046c6554b95c", "gives_admin": true}], "proof": {"password": "a long enough passphrase", "code": "123 456"}})),
    responses(
        (status = 200, body = GroupMapOfIssuer, description = "The map of this issuer after the change, with its new version", example = json!({"issuer": "https://id.example.net/", "in_force": true, "version": "a2b3c4d5e6f73f0c9a7b5d2e4f618091a2b3c4d5e6f73f0c9a7b5d2e4f618091", "lines": [{"remote": "dns-admins", "group": "7de6046c6554b95c", "name": "admins", "gives_admin": true}]})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body that is not JSON (`unreadable-body`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "The password in `proof` is not the one of your account, which counts as a failed login. Or: your account has a second factor, and `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`). Each of these has `setting` set to `proof`. Or: your account changed during the request, or you are no administrator any more, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an administrator, or a session with no forgery token. Or (`proof-needed`): no `proof`, with `setting` set to `proof`, or an API token asked"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "A line names a group that is not there (`no-such-group`), and `setting` is its place, as `lines[3].group`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A map changed since the read of `version`, or a group gives something else than `gives_admin` says (`map-changed`). Or 16 other issuers have lines (`too-many-issuers`). Nothing changed, and the code is still good"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "An `issuer`, a `version`, a name or a number of lines that this server does not take, or a line that is there twice (`invalid-group-map`), with its place in `setting`. A `code` that is no code (`invalid-code`), a field of the wrong type or a field that the body does not have. No password was checked"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many wrong passwords from your address, for your account or for all accounts together. Or: your account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The running configuration or your account could not be read, or the write failed, and the map stays. Or: the stored password of your account is damaged"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works. Or: the request took too long before its write began, and nothing changed (`out-of-time`). Or: the write did not end in time, and the map can be the new one (`still-writing`)"),
    ),
)]
pub(super) async fn set_sign_in_groups(
    State(state): State<ApiState>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    bound: Option<axum::Extension<RequestBound>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let changed = set(state, &headers, whence, (charge, bound), &body).await;
    changed.map_or_else(|refused| refused, |map| Json(map).into_response())
}

async fn set(
    state: ApiState,
    headers: &HeaderMap,
    whence: Whence,
    (charge, bound): (
        Option<axum::Extension<Arc<Charge>>>,
        Option<axum::Extension<RequestBound>>,
    ),
    body: &[u8],
) -> Result<GroupMapOfIssuer, Response> {
    let asked = async {
        let caller =
            auth::writer(&state, headers, whence.client, Needs::Admin, now_seconds).await?;
        // The guard asked it before the body.
        proof::session_alone(&caller)?;
        let asked: NewGroupMap = crate::problem::secret_json_of(headers, body)?;
        let issuer = issuer_of(&asked.issuer)?;
        let version = version_of(&asked.version).ok_or_else(|| {
            invalid(
                "version",
                "is no version. Send the one that the read of the map gave",
            )
        })?;
        let places: Vec<String> = asked.lines.iter().map(|line| line.group.clone()).collect();
        let lines = lines_of(asked.lines)?;
        let Some(proof) = asked.proof else {
            caller.gave_no_proof(&state);
            return Err(proof::needed());
        };
        Ok((
            caller,
            issuer,
            version,
            places,
            lines,
            proof::read(proof, Takes::Either)?,
        ))
    };
    let (caller, issuer, version, places, lines, read) =
        asked.await.map_err(IntoResponse::into_response)?;
    still_stands(&state, &issuer, version)
        .await
        .map_err(IntoResponse::into_response)?;
    let running = running_issuer(&state).await?;
    let person = proof::proved_by(&state, &caller, whence, charge.clone(), read).await;
    let Person { proved, attempt } = person.map_err(IntoResponse::into_response)?;

    // One task writes, settles the try and says so, also where the request ends first.
    let work = async move {
        let auth = Arc::clone(&state.auth);
        let by = actor(&caller);
        let held = Held::of(charge);
        let bound = begins(bound, late);
        let set = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            if bound.is_some_and(|bound| bound.passed()) {
                return Ok(None);
            }
            let clock = || UnixSeconds::new(now_seconds());
            let set = auth.set_group_map(issuer.as_str(), &lines, version, &proved, &by, clock)?;
            Ok::<_, state::StoreError>(Some((set, issuer)))
        });
        let failed = "The map could not be changed";
        match set.await {
            Ok(Ok(Some((set, issuer)))) => match set {
                MapSet::Applied {
                    added,
                    removed,
                    map,
                } => {
                    attempt.succeeded();
                    tracing::info!(target: "api::routes", by = caller.name.as_str(), added, removed, "the map of the groups of a login provider changed");
                    let issuer = issuer.as_str().to_owned();
                    Ok(GroupMapOfIssuer::of(issuer, map, running.as_ref()))
                }
                MapSet::Moved => Err(map_changed()),
                MapSet::MissingGroup(group) => Err(no_such_group(
                    places.iter().position(|place| *place == group),
                )),
                MapSet::TooMany => Err(too_many_lines()),
                MapSet::TooManyIssuers => Err(too_many_issuers()),
                MapSet::Refused(why) => Err(refused(&state, attempt, why)),
            },
            Ok(Ok(None)) => Err(too_late()),
            Ok(Err(error)) => Err(Problem::store(failed, &error)),
            Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
        }
    };
    proof::ended(auth::to_its_end(work).await)
        .and_then(|done| done)
        .map_err(IntoResponse::into_response)
}

/// Refuse a change on an older map before its proof is judged. Else the repeat of a change that landed shows a used
/// code, and that counts as a guess. The write compares the version again, and its word decides.
async fn still_stands(
    state: &ApiState,
    issuer: &Issuer,
    version: MapVersion,
) -> Result<(), Problem> {
    let issuer = issuer.as_str().to_owned();
    match auth::read(state, move |store| store.group_map(&issuer)).await? {
        Ok(map) if map.version == version => Ok(()),
        Ok(_) => Err(map_changed()),
        Err(error) => Err(Problem::store("The map could not be read", &error)),
    }
}

/// The answer of a request that ended while its write ran.
fn late() -> Response {
    uncertain(
        "the write of the map did not end in time, and it can still end. Read the map again: a new `version` says that \
         it ended",
    )
}
