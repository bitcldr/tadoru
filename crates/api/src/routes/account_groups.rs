//! The groups of accounts, and the rights of an account and of a group.
//!
//! Only an admin gives or takes a right, and reads who has which. An account reads its own rights. Every
//! write is one transaction of the store with its rows of the history, and the next request of an account
//! sees it, because each request reads its rights.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dns_proto::Name;
use serde::{Deserialize, Serialize};
use state::{GrantProblem, Grants, GroupChanged, GroupMade, Holder, MemberAdded, RightsSet};
use tadoru_core::rights::{Level, Rights, Section};
use tadoru_core::{Role, UnixSeconds};

use super::accounts::actor;
use super::code::Whence;
use super::proof::{self, Proof};
use super::{AccountRole, Held, now_seconds};
use crate::guard::{Charge, Needs};
use crate::{ApiState, Problem, auth};

/// The part of the server that a right is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RightSection {
    Zones,
    Blocking,
    Clients,
    Resolver,
    Node,
    Cache,
    Queries,
    Logs,
    DnsClient,
    History,
}

impl RightSection {
    const ALL: [(Self, Section); 10] = [
        (Self::Zones, Section::Zones),
        (Self::Blocking, Section::Blocking),
        (Self::Clients, Section::Clients),
        (Self::Resolver, Section::Resolver),
        (Self::Node, Section::Node),
        (Self::Cache, Section::Cache),
        (Self::Queries, Section::Queries),
        (Self::Logs, Section::Logs),
        (Self::DnsClient, Section::DnsClient),
        (Self::History, Section::History),
    ];
}

impl From<Section> for RightSection {
    fn from(section: Section) -> Self {
        match section {
            Section::Zones => Self::Zones,
            Section::Blocking => Self::Blocking,
            Section::Clients => Self::Clients,
            Section::Resolver => Self::Resolver,
            Section::Node => Self::Node,
            Section::Cache => Self::Cache,
            Section::Queries => Self::Queries,
            Section::Logs => Self::Logs,
            Section::DnsClient => Self::DnsClient,
            Section::History => Self::History,
        }
    }
}

impl From<RightSection> for Section {
    fn from(section: RightSection) -> Self {
        let mut all = RightSection::ALL.into_iter();
        all.find(|(name, _)| *name == section)
            .map_or(Self::History, |(_, section)| section)
    }
}

/// How far a right goes. Each one holds the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RightLevel {
    View,
    Modify,
    Delete,
}

impl From<Level> for RightLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::View => Self::View,
            Level::Modify => Self::Modify,
            Level::Delete => Self::Delete,
        }
    }
}

impl From<RightLevel> for Level {
    fn from(level: RightLevel) -> Self {
        match level {
            RightLevel::View => Self::View,
            RightLevel::Modify => Self::Modify,
            RightLevel::Delete => Self::Delete,
        }
    }
}

/// A right on one section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SectionRight {
    pub section: RightSection,
    /// Every section takes `view` and `modify`, but for these: `zones` takes `delete` too, `queries` takes
    /// `view` and `delete`, `logs` takes `view` alone, and `dns_client` takes `modify` alone.
    pub level: RightLevel,
}

/// A right on one zone, and on no zone below it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneRight {
    /// The name of the zone, in lower case and with its final dot. A request can leave the dot out. The
    /// zone does not have to exist: the right stays where the zone goes and comes again.
    #[schema(example = "home.lan.")]
    pub zone: String,
    pub level: RightLevel,
}

/// A set of rights: at most one level for each section and for each zone.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RightsList {
    /// Always there, so an empty body takes no right away.
    pub sections: Vec<SectionRight>,
    /// Always there, for the same reason. At most 1,000.
    pub zones: Vec<ZoneRight>,
}

impl RightsList {
    fn of(grants: &Grants) -> Self {
        Self {
            sections: grants.sections().map(section_right).collect(),
            zones: grants
                .named_zones()
                .map(|(name, level)| ZoneRight {
                    zone: name.to_owned(),
                    level: level.into(),
                })
                .collect(),
        }
    }

    /// The set that these rights name, or the 422 with the place of the first one that is wrong.
    fn read(&self) -> Result<Grants, Problem> {
        let refused = |place: String, words: String| Problem {
            setting: Some(place),
            ..Problem::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid-rights",
                "Those are not rights that this server can give",
                words,
            )
        };
        let mut zones = Vec::with_capacity(self.zones.len().min(state::MAX_ZONES_OF_HOLDER + 1));
        for (at, right) in self.zones.iter().enumerate() {
            let Some(name) = Name::from_text(&right.zone) else {
                return Err(refused(
                    format!("zones[{at}].zone"),
                    String::from("is not the name of a zone, such as home.lan"),
                ));
            };
            zones.push((name, right.level.into()));
        }
        let sections = self
            .sections
            .iter()
            .map(|one| (one.section.into(), one.level.into()));
        Grants::new(sections, zones.iter().cloned()).map_err(|problem| {
            let second_zone = |same: &dyn Fn(&Name<'static>) -> bool| {
                let mut found = zones.iter().enumerate().filter(|(_, (name, _))| same(name));
                found.nth(1).map_or(0, |(at, _)| at)
            };
            let at_section = |section: Section, nth: usize| {
                let mut found = self
                    .sections
                    .iter()
                    .enumerate()
                    .filter(|(_, one)| Section::from(one.section) == section);
                found.nth(nth).map_or(0, |(at, _)| at)
            };
            let place = match &problem {
                GrantProblem::NoSuchLevel(section, level) => {
                    let mut found = self.sections.iter();
                    let at = found.position(|one| {
                        Section::from(one.section) == *section && Level::from(one.level) == *level
                    });
                    format!("sections[{}].level", at.unwrap_or(0))
                }
                GrantProblem::SectionTwice(section) => {
                    format!("sections[{}].section", at_section(*section, 1))
                }
                GrantProblem::ZoneTwice(text) => {
                    let first = Name::from_text(text);
                    let same = |name: &Name<'static>| first.as_ref() == Some(name);
                    format!("zones[{}].zone", second_zone(&same))
                }
                GrantProblem::TooManyZones(_) => String::from("zones"),
                GrantProblem::LongName(bytes) => {
                    let at = zones
                        .iter()
                        .position(|(name, _)| name.to_string().len() == *bytes);
                    format!("zones[{}].zone", at.unwrap_or(0))
                }
            };
            // The words of the store name a section, a level or a number. Only the second name of a zone
            // is text of the request, and the place says which one it is.
            let words = match problem {
                GrantProblem::ZoneTwice(_) => String::from("names a zone for the second time"),
                other => other.to_string(),
            };
            refused(place, words)
        })
    }
}

fn section_right((section, level): (Section, Level)) -> SectionRight {
    SectionRight {
        section: section.into(),
        level: level.into(),
    }
}

/// Everything that an account can do: its role, its own rights and those of its groups, added up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct EffectiveRights {
    /// Whether it is an admin, by its own role or by a group. An admin has each level of each section, and
    /// what an admin alone can do.
    pub admin: bool,
    /// The highest level for each section with one.
    pub sections: Vec<SectionRight>,
    /// Each zone with a right of its own. A right on the section `zones` holds for each zone beside them.
    pub zones: Vec<ZoneRight>,
}

impl EffectiveRights {
    pub(super) fn of(rights: &Rights) -> Self {
        Self {
            admin: rights.is_admin(),
            sections: rights.sections().map(section_right).collect(),
            zones: rights
                .zones()
                .map(|(name, level)| ZoneRight {
                    zone: name.to_string().to_ascii_lowercase(),
                    level: level.into(),
                })
                .collect(),
        }
    }
}

/// An account in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct GroupMember {
    pub id: String,
    pub name: String,
}

/// A group of accounts. Each member has its role and its rights, beside what the member has already.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AccountGroup {
    /// The identifier of the group, which a rename does not move.
    #[schema(example = "7de6046c6554b95c")]
    pub id: String,
    pub name: String,
    pub role: AccountRole,
    /// By name.
    pub members: Vec<GroupMember>,
    pub rights: RightsList,
    /// The entity tag of `rights`. Send it back in `If-Match` with the `PUT` of the rights.
    pub tag: String,
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
    #[schema(value_type = i64)]
    pub updated_at: UnixSeconds,
}

impl From<state::WholeGroup> for AccountGroup {
    fn from(whole: state::WholeGroup) -> Self {
        let state::WholeGroup {
            group,
            grants,
            members,
        } = whole;
        Self {
            tag: tag_of(Holder::Group(&group.id), &grants),
            rights: RightsList::of(&grants),
            role: group.role.into(),
            members: members
                .into_iter()
                .map(|member| GroupMember {
                    id: member.id,
                    name: member.name,
                })
                .collect(),
            id: group.id,
            name: group.name,
            created_at: group.created_at,
            updated_at: group.updated_at,
        }
    }
}

/// A set of rights with its tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TaggedRights {
    pub rights: RightsList,
    /// The entity tag of `rights`, for the `If-Match` of the next `PUT`.
    pub tag: String,
}

impl TaggedRights {
    fn of(holder: Holder<'_>, grants: &Grants) -> Self {
        Self {
            rights: RightsList::of(grants),
            tag: tag_of(holder, grants),
        }
    }
}

/// One group that gives an account rights.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct GivingGroup {
    pub id: String,
    pub name: String,
    pub role: AccountRole,
    pub rights: RightsList,
}

/// What an account can do, and where each right comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct AccountRights {
    /// The sum, which decides each request.
    pub effective: EffectiveRights,
    /// The role of the account itself.
    pub role: AccountRole,
    /// The rights of the account itself, with their tag.
    pub own: TaggedRights,
    /// Each group that it is in, by name.
    pub groups: Vec<GivingGroup>,
}

impl From<&state::AccountRights> for AccountRights {
    fn from(whole: &state::AccountRights) -> Self {
        Self {
            effective: EffectiveRights::of(&whole.rights()),
            role: whole.account.role.into(),
            own: TaggedRights::of(Holder::Account(&whole.account.id), &whole.own),
            groups: whole
                .groups
                .iter()
                .map(|(group, grants)| GivingGroup {
                    id: group.id.clone(),
                    name: group.name.clone(),
                    role: group.role.into(),
                    rights: RightsList::of(grants),
                })
                .collect(),
        }
    }
}

/// The strong entity tag of the set `grants` of `holder`: a digest of both, so a tag of another holder
/// never matches. The order and the case of a request do not count, because the set has one form.
fn tag_of(holder: Holder<'_>, grants: &Grants) -> String {
    use std::fmt::Write as _;
    let mut text = match holder {
        Holder::Account(id) => format!("account {id}\n"),
        Holder::Group(id) => format!("group {id}\n"),
    };
    for (section, level) in grants.sections() {
        let _ = writeln!(text, "section {} {}", section.label(), level.label());
    }
    for (zone, level) in grants.named_zones() {
        let _ = writeln!(text, "zone {zone} {}", level.label());
    }
    let digest = settings::file_set::digest_of(text.as_bytes());
    let mut tag = String::from("\"");
    for byte in &digest[..16] {
        let _ = write!(tag, "{byte:02x}");
    }
    tag.push('"');
    tag
}

/// The body of `POST /api/account-groups`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAccountGroup {
    /// By the rule of the names of accounts: lower case letters, digits, and `-` `_` `.`, at most 64
    /// characters.
    pub name: String,
    /// The role that each member has beside its own. `limited` gives nothing by itself.
    #[schema(value_type = AccountRole)]
    pub role: String,
    /// Needed where the group gets the role `admin`, because each member is an administrator then.
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

/// The body of `PATCH /api/account-groups/{group}`. A field that is left out stays.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeAccountGroup {
    #[schema(nullable = false)]
    pub name: Option<String>,
    #[schema(value_type = Option<AccountRole>, nullable = false)]
    pub role: Option<String>,
    /// Needed where the group gets the role `admin`, because each member is an administrator then.
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

/// The body of `PUT /api/account-groups/{group}/members/{account}`. A request can leave the body out.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewGroupMember {
    /// Needed where the group has the role `admin` and the account is not in it yet.
    #[schema(nullable = false)]
    pub proof: Option<Proof>,
}

fn name_of(asked: &str) -> Result<String, Problem> {
    let name = asked.trim();
    match tadoru_core::check_name(name) {
        Ok(()) => Ok(name.to_owned()),
        Err(error) => Err(cut(invalid_group("name", error.to_string()))),
    }
}

fn role_of(asked: &str) -> Result<Role, Problem> {
    Role::from_label(asked).ok_or_else(|| {
        invalid_group(
            "role",
            format!("is not a role. It is one of {}", Role::labels()),
        )
    })
}

fn invalid_group(field: &str, words: String) -> Problem {
    Problem {
        setting: Some(field.to_owned()),
        ..Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-group",
            "That is not a group that this server can make",
            words,
        )
    }
}

fn no_group() -> Problem {
    Problem::not_found("no group of accounts has this identifier")
}

fn no_account() -> Problem {
    Problem::not_found("no account has this identifier")
}

fn group_name_taken() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "name-taken",
        "That name is taken",
        "another group of accounts already has it",
    )
}

fn full(kind: &str, title: &str, words: String) -> Problem {
    Problem::new(StatusCode::CONFLICT, kind, title, words)
}

fn stale() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "stale-rights",
        "The rights changed while you were looking",
        "somebody changed these rights since the read that this change was written against, or while it \
         ran, and nothing changed now. Read them again, and send the change with their tag",
    )
}

/// `problem` with its words cut: a key that a type does not know, a name and a field of the head are text of
/// the request, and each of them can be long.
fn cut(mut problem: Problem) -> Problem {
    const MOST: usize = 300;
    if problem.detail.len() > MOST {
        let end = (0..=MOST)
            .rev()
            .find(|at| problem.detail.is_char_boundary(*at));
        problem.detail.truncate(end.unwrap_or(0));
        problem.detail.push_str(" ...");
    }
    problem
}

/// `answer` as JSON, or what went wrong, for [`json`]. The types here always serialize.
fn json_of<T: Serialize>(answer: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(answer).map_err(|error| error.to_string())
}

/// The 200 of a text that [`json_of`] made on another thread.
fn json(text: Result<Vec<u8>, String>) -> Response {
    match text {
        Ok(text) => ([(header::CONTENT_TYPE, "application/json")], text).into_response(),
        Err(error) => Problem::storage("The answer could not be made", error).into_response(),
    }
}

/// Run `write` on the store, off the request thread, as each write of the accounts runs. `failed` is the
/// title of the answer where the store fails.
async fn on_store<T: Send + 'static>(
    state: &ApiState,
    charge: Option<axum::Extension<Arc<Charge>>>,
    failed: &str,
    write: impl FnOnce(&state::AuthStore) -> Result<T, state::StoreError> + Send + 'static,
) -> Result<T, Problem> {
    let store = Arc::clone(&state.auth);
    let held = Held::of(charge);
    let ran = tokio::task::spawn_blocking(move || {
        let _held = held.begin();
        write(&store)
    });
    match ran.await {
        Ok(Ok(done)) => Ok(done),
        Ok(Err(error)) => Err(Problem::store(failed, &error)),
        Err(error) => Err(Problem::storage(failed, crate::problem::ended(&error))),
    }
}

/// The groups of accounts, with their members and their rights.
///
/// Role: `admin`.
#[utoipa::path(
    get,
    path = "/api/account-groups",
    tag = "accounts",
    responses(
        (status = 200, body = Vec<AccountGroup>, description = "The groups, by name", example = json!([{"id": "7de6046c6554b95c", "name": "dns-team", "role": "limited", "members": [{"id": "b470dfe3a6d01b92", "name": "alice"}], "rights": {"sections": [{"section": "blocking", "level": "modify"}], "zones": [{"zone": "home.lan.", "level": "modify"}]}, "tag": "\"3f0c9a7b5d2e4f618091a2b3c4d5e6f7\"", "created_at": 1789137404, "updated_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed, or one group does not read in this build. Such a group can still be deleted by its identifier, which the answer names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn read_account_groups(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    if let Err(problem) = auth::reader(&state, &headers, client, Needs::Admin, now_seconds).await {
        return problem.into_response();
    }
    // The rows, their tags and the text are made on the thread of the read, because they can be ten thousand,
    // and the thread of the request answers DNS too.
    let read = auth::read(&state, |store| {
        let groups = store.account_groups()?.into_iter().map(AccountGroup::from);
        Ok(json_of(&groups.collect::<Vec<_>>()))
    });
    match read.await {
        Ok(Ok(groups)) => json(groups),
        Ok(Err(error)) => Problem::storage("The groups could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make a group of accounts, with no member and no right.
///
/// Role: `admin`.
#[utoipa::path(
    post,
    path = "/api/account-groups",
    tag = "accounts",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewAccountGroup, example = json!({"name": "dns-team", "role": "limited"})),
    responses(
        (status = 201, body = AccountGroup, description = "The group now exists"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "Another group has the name (`name-taken`), or there are 256 groups already (`too-many-groups`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role that the server cannot use (`invalid-group`), or a body that does not read. Or: a `code` that is no code (`invalid-code`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: a read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
    ),
)]
pub(super) async fn create_account_group(
    State(state): State<ApiState>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let made = async {
        let caller =
            auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await?;
        let asked: NewAccountGroup = crate::problem::secret_json_of(&headers, &body)?;
        let (name, role) = (name_of(&asked.name)?, role_of(&asked.role)?);
        let mut shown = proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await?;
        let proved = shown.proved.take();
        // One task writes, settles the try and says so, also where the request ends first.
        let state = state.clone();
        let work = async move {
            let (by, asker) = (actor(&caller), caller.asker());
            let now = UnixSeconds::new(now_seconds());
            let made = on_store(
                &state,
                charge,
                "The group could not be made",
                move |store| {
                    let clock = || UnixSeconds::new(now_seconds());
                    let vouch = proof::vouch(proved.as_ref(), asker.as_ref(), &clock);
                    store.create_account_group(&name, role, vouch, &by, now)
                },
            );
            match made.await? {
                GroupMade::Applied(group) => {
                    shown.succeeded();
                    tracing::info!(target: "api::routes", by = caller.name.as_str(), group = group.name.as_str(), role = group.role.label(), "a group of accounts was made");
                    Ok(AccountGroup::from(state::WholeGroup {
                        group,
                        grants: Grants::default(),
                        members: Vec::new(),
                    }))
                }
                GroupMade::Unproved(unproved) => Err(shown.refused(&state, &caller, unproved)),
                GroupMade::NameTaken => Err(group_name_taken()),
                GroupMade::TooMany => Err(full(
                    "too-many-groups",
                    "There are too many groups",
                    format!(
                        "the server holds {} groups of accounts at most",
                        state::MAX_GROUPS
                    ),
                )),
            }
        };
        proof::ended(auth::to_its_end(work).await)?
    };
    match made.await {
        Ok(group) => (StatusCode::CREATED, Json(group)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Give a group of accounts another name or another role.
///
/// Role: `admin`.
#[utoipa::path(
    patch,
    path = "/api/account-groups/{group}",
    tag = "accounts",
    params(
        ("group" = String, Path, description = "The identifier of the group, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = ChangeAccountGroup, example = json!({"role": "viewer"})),
    responses(
        (status = 200, body = AccountGroup, description = "The group as it is now"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No group with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "Another group has the name (`name-taken`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role that the server cannot use (`invalid-group`), or a body that does not read. Or: a `code` that is no code (`invalid-code`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or the group does not read in this build"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: a read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
    ),
)]
pub(super) async fn patch_account_group(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let changed = async {
        let caller =
            auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await?;
        // A path that is no text names no group.
        let Ok(Path(id)) = path else {
            return Err(no_group());
        };
        let asked: ChangeAccountGroup = crate::problem::secret_json_of(&headers, &body)?;
        let name = asked.name.as_deref().map(name_of).transpose()?;
        let role = asked.role.as_deref().map(role_of).transpose()?;
        let mut shown = proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await?;
        let proved = shown.proved.take();
        // One task writes, settles the try and says so, also where the request ends first.
        let state = state.clone();
        let work = async move {
            let (by, asker) = (actor(&caller), caller.asker());
            let now = UnixSeconds::new(now_seconds());
            let changed = on_store(
                &state,
                charge,
                "The group could not be changed",
                move |store| {
                    let clock = || UnixSeconds::new(now_seconds());
                    let vouch = proof::vouch(proved.as_ref(), asker.as_ref(), &clock);
                    store.change_account_group(&id, name.as_deref(), role, vouch, &by, now)
                },
            );
            match changed.await? {
                GroupChanged::Applied(whole) => {
                    shown.succeeded();
                    tracing::info!(target: "api::routes", by = caller.name.as_str(), group = whole.group.name.as_str(), role = whole.group.role.label(), "a group of accounts changed");
                    Ok(AccountGroup::from(*whole))
                }
                GroupChanged::Missing => Err(no_group()),
                GroupChanged::Unproved(unproved) => Err(shown.refused(&state, &caller, unproved)),
                GroupChanged::NameTaken => Err(group_name_taken()),
            }
        };
        proof::ended(auth::to_its_end(work).await)?
    };
    match changed.await {
        Ok(group) => Json(group).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Delete a group of accounts, with its rights. The accounts in it stay, without what it gave them.
///
/// Role: `admin`.
#[utoipa::path(
    delete,
    path = "/api/account-groups/{group}",
    tag = "accounts",
    params(
        ("group" = String, Path, description = "The identifier of the group", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The group is gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No group with that identifier"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
    ),
)]
pub(super) async fn delete_account_group(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    let gone = async {
        let caller = auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await?;
        // A path that is no text names no group.
        let Ok(Path(id)) = path else {
            return Err(no_group());
        };
        let (by, asker) = (actor(&caller), caller.asker());
        let now = UnixSeconds::new(now_seconds());
        let gone = on_store(&state, None, "The group could not be deleted", {
            let id = id.clone();
            move |store| {
                let clock = || UnixSeconds::new(now_seconds());
                let vouch = proof::vouch(None, asker.as_ref(), &clock);
                store.remove_account_group(&id, vouch, &by, now)
            }
        });
        match gone.await? {
            Ok(true) => {
                tracing::info!(target: "api::routes", by = caller.name.as_str(), group = id.as_str(), "a group of accounts was deleted");
                Ok(())
            }
            Ok(false) => Err(no_group()),
            Err(unproved) => Err(proof::went(&state, &caller, unproved)),
        }
    };
    match gone.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Put an account into a group. The same request again changes nothing and gets the same answer.
///
/// Role: `admin`.
#[utoipa::path(
    put,
    path = "/api/account-groups/{group}/members/{account}",
    tag = "accounts",
    params(
        ("group" = String, Path, description = "The identifier of the group", example = "7de6046c6554b95c"),
        ("account" = String, Path, description = "The identifier of the account", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = Option<NewGroupMember>, example = json!({"proof": {"password": "a long enough passphrase"}})),
    responses(
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON (`unreadable-body`)"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type of the body is not `application/json` (`wrong-content-type`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A body that does not read. Or: a `code` that is no code (`invalid-code`)"),
        (status = 204, description = "The account is in the group"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written. Or: The password in `proof` is not the one of your account, which counts as a failed login, with `setting` set to `proof`. Or: your account changed during the request, and nothing was written. Or: the password is right, and the account has a second factor: `proof` has no code (`code-needed`), or a wrong or a used one (`code-wrong`), with `setting` set to `proof`"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token. Or: the change needs the proof of a person and none came, or an API token asked (`proof-needed`)"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No group or no account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The account is in 64 groups already (`too-many-groups`), or the role or the rights of the group do not read in this build (`group-unread`), so a member of it could do nothing"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait. Or: the account had 10 wrong codes in the last 24 hours, so no code of a phone is judged (`too-many-codes`). `Retry-After` has the wait, and a recovery code works"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. Or: a read of the accounts did not end within 3 seconds (`accounts-busy`). Or: the clock of the server is wrong, so no code of a phone is judged (`clock-wrong`). A recovery code works"),
    ),
)]
pub(super) async fn add_group_member(
    State(state): State<ApiState>,
    path: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    whence: Whence,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::guard::SecretBytes(body): crate::guard::SecretBytes,
) -> Response {
    let added = async {
        let caller =
            auth::writer(&state, &headers, whence.client, Needs::Admin, now_seconds).await?;
        let Ok(Path((group, account))) = path else {
            return Err(no_group());
        };
        // A request of before the proof has no body, and most of them need none.
        let asked = match body.is_empty() {
            true => NewGroupMember::default(),
            false => crate::problem::secret_json_of(&headers, &body)?,
        };
        let mut shown = proof::shown(&state, &caller, whence, charge.clone(), asked.proof).await?;
        let proved = shown.proved.take();
        // One task writes, settles the try and says so, also where the request ends first.
        let state = state.clone();
        let work = async move {
            let (by, asker) = (actor(&caller), caller.asker());
            let now = UnixSeconds::new(now_seconds());
            let added = on_store(&state, charge, "The member could not be added", {
                let (group, account) = (group.clone(), account.clone());
                move |store| {
                    let clock = || UnixSeconds::new(now_seconds());
                    let vouch = proof::vouch(proved.as_ref(), asker.as_ref(), &clock);
                    store.add_group_member(&group, &account, vouch, &by, now)
                }
            });
            match added.await? {
                MemberAdded::Applied => {
                    shown.succeeded();
                    tracing::info!(target: "api::routes", by = caller.name.as_str(), group = group.as_str(), account = account.as_str(), "an account came into a group");
                    Ok(())
                }
                MemberAdded::Already => {
                    shown.succeeded();
                    Ok(())
                }
                MemberAdded::Unproved(unproved) => Err(shown.refused(&state, &caller, unproved)),
                MemberAdded::MissingGroup => Err(no_group()),
                MemberAdded::MissingAccount => Err(no_account()),
                MemberAdded::TooMany => Err(full(
                    "too-many-groups",
                    "The account is in too many groups",
                    format!(
                        "an account is in {} groups at most, with the groups that each link to a login provider \
                         gave. The removal of an old link makes room",
                        state::MAX_GROUPS_OF_ACCOUNT
                    ),
                )),
                MemberAdded::Unread => Err(full(
                    "group-unread",
                    "The rights of the group do not read",
                    String::from(
                        "this build does not know the role or a right of the group, and each request of a \
                     member would be refused for that. A newer build wrote it, or the file is damaged. \
                     Delete the group, or use the newer build",
                    ),
                )),
            }
        };
        proof::ended(auth::to_its_end(work).await)?
    };
    match added.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Take an account out of a group.
///
/// Role: `admin`.
#[utoipa::path(
    delete,
    path = "/api/account-groups/{group}/members/{account}",
    tag = "accounts",
    params(
        ("group" = String, Path, description = "The identifier of the group", example = "7de6046c6554b95c"),
        ("account" = String, Path, description = "The identifier of the account", example = "b470dfe3a6d01b92"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The account is not in the group any more"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The account is not in the group"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
    ),
)]
pub(super) async fn remove_group_member(
    State(state): State<ApiState>,
    path: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    let gone = async {
        let caller = auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await?;
        let Ok(Path((group, account))) = path else {
            return Err(no_group());
        };
        let (by, asker) = (actor(&caller), caller.asker());
        let now = UnixSeconds::new(now_seconds());
        let gone = on_store(&state, None, "The member could not be removed", {
            let (group, account) = (group.clone(), account.clone());
            move |store| {
                let clock = || UnixSeconds::new(now_seconds());
                let vouch = proof::vouch(None, asker.as_ref(), &clock);
                store.remove_group_member(&group, &account, vouch, &by, now)
            }
        });
        match gone.await? {
            Ok(true) => {
                tracing::info!(target: "api::routes", by = caller.name.as_str(), group = group.as_str(), account = account.as_str(), "an account went out of a group");
                Ok(())
            }
            Ok(false) => Err(Problem::not_found("the account is not in the group")),
            Err(unproved) => Err(proof::went(&state, &caller, unproved)),
        }
    };
    match gone.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Set all rights of a group. The body is the whole set, so two people who save at once cannot mix two
/// halves.
///
/// Role: `admin`.
#[utoipa::path(
    put,
    path = "/api/account-groups/{group}/rights",
    tag = "accounts",
    params(
        ("group" = String, Path, description = "The identifier of the group", example = "7de6046c6554b95c"),
        ("if-match" = Option<String>, Header, description = "The `tag` of the rights that this change was written against. Where they changed since, the answer is 409. Leave it out, or send `*`, to replace whatever this request finds. A change at the same moment is a 409 then too"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = RightsList, example = json!({"sections": [{"section": "blocking", "level": "modify"}], "zones": [{"zone": "home.lan", "level": "modify"}]})),
    responses(
        (status = 200, body = TaggedRights, description = "The rights as they are now, with their new tag"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object, or `If-Match` is no list of entity tags"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No group with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The rights changed since the read of the tag, or while this request ran, also with no tag (`stale-rights`), or the server would hold more than 10,000 rights on zones (`too-many-rights`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A level that the section does not have, a section or a zone twice, a name that is no name of a zone, or more than 1,000 zones (`invalid-rights`, with the place in `setting`), or a body that does not read"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or the rights that are there do not read in this build"),
    ),
)]
pub(super) async fn set_group_rights(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> Response {
    let caller = match auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(Path(id)) = path else {
        return no_group().into_response();
    };
    set_rights(
        &state,
        &headers,
        &caller,
        (Whose::Group, id),
        (charge, &body),
    )
    .await
}

/// Set all own rights of an account. What its role and its groups give stays.
///
/// Role: `admin`.
#[utoipa::path(
    put,
    path = "/api/accounts/{account}/rights",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The identifier of the account", example = "b470dfe3a6d01b92"),
        ("if-match" = Option<String>, Header, description = "The `tag` of the own rights that this change was written against. Where they changed since, the answer is 409. Leave it out, or send `*`, to replace whatever this request finds. A change at the same moment is a 409 then too"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = RightsList, example = json!({"sections": [], "zones": [{"zone": "home.lan", "level": "modify"}]})),
    responses(
        (status = 200, body = TaggedRights, description = "The own rights as they are now, with their new tag"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object, or `If-Match` is no list of entity tags"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not `application/json` (`wrong-content-type`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows. Or: the credential ended while the request ran, and nothing was written"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to change who can do what, also where the right went while the request ran, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The rights changed since the read of the tag, or while this request ran, also with no tag (`stale-rights`), or the server would hold more than 10,000 rights on zones (`too-many-rights`)"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A level that the section does not have, a section or a zone twice, a name that is no name of a zone, or more than 1,000 zones (`invalid-rights`, with the place in `setting`), or a body that does not read"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or the rights that are there do not read in this build"),
    ),
)]
pub(super) async fn set_account_rights(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> Response {
    let caller = match auth::writer(&state, &headers, client, Needs::Admin, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(Path(id)) = path else {
        return no_account().into_response();
    };
    set_rights(
        &state,
        &headers,
        &caller,
        (Whose::Account, id),
        (charge, &body),
    )
    .await
}

/// Whether a set of rights is of an account or of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whose {
    Account,
    Group,
}

impl Whose {
    fn holder(self, id: &str) -> Holder<'_> {
        match self {
            Self::Account => Holder::Account(id),
            Self::Group => Holder::Group(id),
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Group => "group",
        }
    }
}

/// What a write of a set of rights did.
enum Written {
    Set(Box<TaggedRights>, usize),
    Missing,
    Stale,
    TooMany,
    Unproved(state::Unproved),
}

/// Both `PUT` routes: a read of the set that is there, the tag of the request against it, and the write of
/// the new set over it.
async fn set_rights(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    (whose, id): (Whose, String),
    (charge, body): (Option<axum::Extension<Arc<Charge>>>, &axum::body::Bytes),
) -> Response {
    let written = async {
        // Off the request thread too, because the body can hold a thousand names.
        let new = {
            let (headers, body) = (headers.clone(), body.clone());
            let read = tokio::task::spawn_blocking(move || {
                let asked: RightsList =
                    crate::problem::placed_json_of(&headers, &body).map_err(cut)?;
                asked.read()
            });
            let ended = |error| {
                Problem::storage(
                    "The rights could not be read",
                    crate::problem::ended(&error),
                )
            };
            read.await.map_err(ended)??
        };
        let wanted = crate::entity_tag::wanted(headers).map_err(cut)?;
        // A read as every other read of the accounts, with its bound of time and of places.
        let old = auth::read(state, {
            let id = id.clone();
            move |store| store.own_rights(whose.holder(&id))
        });
        let old = match old.await? {
            Ok(Some(old)) => old,
            Ok(None) => return Ok(Written::Missing),
            Err(error) => return Err(Problem::store("The rights could not be read", &error)),
        };
        if !wanted.takes(&tag_of(whose.holder(&id), &old)) {
            return Ok(Written::Stale);
        }
        let (by, asker) = (actor(caller), caller.asker());
        let now = UnixSeconds::new(now_seconds());
        let id = id.clone();
        on_store(
            state,
            charge,
            "The rights could not be changed",
            move |store| {
                let clock = || UnixSeconds::new(now_seconds());
                let vouch = proof::vouch(None, asker.as_ref(), &clock);
                rights_written(store, whose.holder(&id), (&new, &old), vouch, (&by, now))
            },
        )
        .await
    };
    let problem = match written.await {
        Ok(Written::Set(rights, changed)) => {
            tracing::info!(target: "api::routes", by = caller.name.as_str(), whose = whose.word(), id = id.as_str(), changed, "the rights of an account or of a group changed");
            return Json(*rights).into_response();
        }
        Ok(Written::Missing) => match whose {
            Whose::Account => no_account(),
            Whose::Group => no_group(),
        },
        Ok(Written::Stale) => stale(),
        Ok(Written::Unproved(unproved)) => proof::went(state, caller, unproved),
        Ok(Written::TooMany) => full(
            "too-many-rights",
            "The server holds too many rights on zones",
            format!(
                "all accounts and groups together have {} rights on zones at most. A right on the section \
                 `zones` holds for each zone and counts for none",
                state::MAX_ZONE_RIGHTS
            ),
        ),
        Err(problem) => problem,
    };
    problem.into_response()
}

/// Make the own rights of `holder` the set `new` over the set `old` that the request was judged against. The
/// store compares the two again inside its write.
fn rights_written(
    store: &state::AuthStore,
    holder: Holder<'_>,
    (new, old): (&Grants, &Grants),
    vouch: state::Vouch<'_>,
    (by, now): (&tadoru_core::Acting, UnixSeconds),
) -> Result<Written, state::StoreError> {
    Ok(
        match store.set_own_rights(holder, new, old, vouch, by, now)? {
            RightsSet::Applied { changed } => {
                Written::Set(Box::new(TaggedRights::of(holder, new)), changed)
            }
            RightsSet::Missing => Written::Missing,
            RightsSet::Moved => Written::Stale,
            RightsSet::TooMany => Written::TooMany,
            RightsSet::Unproved(unproved) => Written::Unproved(unproved),
        },
    )
}

/// What an account can do, and which role, right and group gives it.
///
/// Role: any role for the own account, and `admin` for each other one.
#[utoipa::path(
    get,
    path = "/api/accounts/{account}/rights",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The identifier of the account", example = "b470dfe3a6d01b92"),
    ),
    responses(
        (status = 200, body = AccountRights, description = "The sum that decides each request, and each giver", example = json!({"effective": {"admin": false, "sections": [{"section": "blocking", "level": "modify"}], "zones": [{"zone": "home.lan.", "level": "modify"}]}, "role": "limited", "own": {"rights": {"sections": [], "zones": [{"zone": "home.lan.", "level": "modify"}]}, "tag": "\"3f0c9a7b5d2e4f618091a2b3c4d5e6f7\""}, "groups": [{"id": "7de6046c6554b95c", "name": "dns-team", "role": "limited", "rights": {"sections": [{"section": "blocking", "level": "modify"}], "zones": []}}]})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Another account than the own one, for a caller who is no admin, whether that account is there or not"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier, for an admin"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed, or a role or a right of the account or of one of its groups does not read in this build"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
pub(super) async fn read_account_rights(
    State(state): State<ApiState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> Response {
    let caller = match auth::reader(&state, &headers, client, Needs::Own, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let admin = caller.rights.is_admin();
    // Before any read, so the answer is the same for an account that is there and for one that is not.
    let id = path.ok().map(|Path(id)| id);
    if !admin && id.as_ref() != Some(&caller.id) {
        caller.refused(
            &state,
            "the role `admin`, for the rights of another account",
        );
        return Problem::forbidden("only an admin reads the rights of another account")
            .into_response();
    }
    let Some(id) = id else {
        return no_account().into_response();
    };
    let read = auth::read(&state, {
        let id = id.clone();
        move |store| {
            let rights = store.account_rights(&id, UnixSeconds::new(now_seconds()))?;
            Ok(rights
                .as_ref()
                .map(|rights| json_of(&AccountRights::from(rights))))
        }
    });
    match read.await {
        Ok(Ok(Some(rights))) => json(rights),
        Ok(Ok(None)) => no_account().into_response(),
        Ok(Err(error)) if admin => {
            Problem::storage("The rights could not be read", error).into_response()
        }
        // The words of the store name a group and the text of its row.
        Ok(Err(error)) => auth::rights_unread(&state, &id, &error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A change of somebody else between the read of the rights and their write is not lost. Break: write
    /// over whatever is there, or answer it as another refusal.
    #[test]
    fn a_change_in_between_is_not_lost() {
        let (_dir, state, _, _) = crate::testing::served();
        let by = tadoru_core::Acting::cli("other", "other");
        let now = UnixSeconds::new(1);
        let id = state.auth.account_named("tester").unwrap().unwrap().id;
        let holder = Holder::Account(&id);
        let right = |level| Grants::new([(Section::Zones, level)], []).unwrap();
        let none = Grants::default();
        let theirs = right(Level::View);
        let set = rights_written(
            &state.auth,
            holder,
            (&theirs, &none),
            state::Vouch::Host,
            (&by, now),
        );
        assert!(matches!(set, Ok(Written::Set(_, 1))));
        let mine = right(Level::Modify);
        let late = rights_written(
            &state.auth,
            holder,
            (&mine, &none),
            state::Vouch::Host,
            (&by, now),
        );
        assert!(matches!(late, Ok(Written::Stale)));
        assert_eq!(state.auth.own_rights(holder).unwrap(), Some(theirs));
    }
}
