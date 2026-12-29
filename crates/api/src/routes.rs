//! The routes, grouped the way the configuration is grouped.
//!
//! One endpoint returning every setting is easy to write and bad to use: a client
//! that wants to change one thing sends back everything, including the parts it
//! did not understand, and those are the ones that get lost. So the resources
//! follow the files.
//!
//! Two ways to change one: `PATCH` with JSON changes the settings it names and
//! leaves the file's comments and layout alone, and `PUT` with the file's text
//! replaces the whole thing. There is no `PUT` of a JSON object, and that is
//! deliberate: writing every setting out actively would stop an upgrade's improved
//! default from ever reaching anybody.

use std::sync::Arc;
use tadoru_core::UnixSeconds;

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use config::{Command, CommandError, Payload};
use serde::Serialize;
use tadoru_core::Revision;

use crate::guard::{Charge, TheGuardAnswers};
use crate::list_upload::read::ListFileIsBinary;
use crate::list_upload::route::RefusalsAreEither;
use crate::problem::Problem;
use crate::setting_rules::SettingRules;
use crate::zone_consumer::release::ReleaseConflictsAreEither;
use crate::zone_local_root::LocalRootFieldIsEither;
use crate::{ApiState, WRITE_TIMEOUT, auth, setup as setup_token};

#[path = "routes/account_groups.rs"]
mod account_groups;
#[path = "routes/account_tokens.rs"]
mod account_tokens;
#[path = "routes/accounts.rs"]
mod accounts;
#[path = "routes/blocking_sources.rs"]
mod blocking_sources;
#[path = "routes/blocking_state.rs"]
mod blocking_state;
#[path = "routes/code.rs"]
mod code;
#[path = "routes/enrollment.rs"]
mod enrollment;
#[path = "routes/files.rs"]
mod files;
#[path = "routes/first_admin.rs"]
mod first_admin;
#[path = "routes/health.rs"]
mod health;
#[path = "routes/log_answers.rs"]
mod log_answers;
#[path = "routes/login.rs"]
mod login;
#[path = "routes/proof.rs"]
mod proof;
#[path = "routes/proved_change.rs"]
mod proved_change;
#[path = "routes/queries.rs"]
mod queries;
#[path = "routes/query_cursor.rs"]
mod query_cursor;
#[path = "routes/query_filter.rs"]
mod query_filter;
#[path = "routes/query_path.rs"]
mod query_path;
#[path = "routes/revisions.rs"]
pub(crate) mod revisions;
#[path = "routes/second_factor.rs"]
mod second_factor;
#[path = "routes/session.rs"]
mod session;
#[path = "routes/sessions.rs"]
mod sessions;
#[path = "routes/sign_in_groups.rs"]
mod sign_in_groups;
#[path = "routes/sign_in_settings.rs"]
mod sign_in_settings;
#[path = "routes/stats.rs"]
mod stats;
#[path = "routes/tokens.rs"]
mod tokens;
#[path = "routes/vocabulary.rs"]
mod vocabulary;
#[path = "routes/zones.rs"]
mod zones;
pub(crate) use login::ready;
use queries::NOTHING_TO_AGGREGATE;
use zones::AddZones;

pub use account_groups::{
    AccountGroup, AccountRights, ChangeAccountGroup, EffectiveRights, GivingGroup, GroupMember,
    NewAccountGroup, NewGroupMember, RightLevel, RightSection, RightsList, SectionRight,
    TaggedRights, ZoneRight,
};
pub use accounts::{
    AccountChangeRow, AccountHistoryPage, AccountRow, ChangeAccount, ChangedAccount, NewAccount,
    NewPassword, PasswordSet,
};
pub use blocking_sources::{
    Accepting, LastAttempt, Serving, SourceCounts, SourceReport, UnreachedKind, UnreadCounts,
};
pub(crate) use blocking_sources::{Sees, accept_ended, last_attempt_of, report_of};
pub use blocking_state::{BlockingState, SetBlockingState};
use files::still_carried;
pub use files::{ClientGroup, ClientPolicy, ClientRow, settings_payload};
pub(crate) use files::{ServerPatch, names_one_thing_twice, replace_payload};
// The tests of `settings_file` read these at the path that they had in this module.
pub use enrollment::{Enrollment, FactorTurnedOn, FirstCode};
#[cfg(test)]
pub(crate) use files::{
    clients_file_at, clients_file_on, file_text, file_text_at, patch_file, replace_file,
    running_bytes, running_bytes_of,
};
pub use first_admin::{Identity, LABEL_LENGTH, PASSWORD_LENGTH, Setup};
pub use health::{
    AnchorsHealth, BlockingHealth, CertificateFingerprints, CertificateHealth, ClockHealth,
    DiscoveryAnswered, DiscoveryCertificate, DiscoveryHealth, DiscoveryUpgrade, DnssecHealth,
    EmptySource, Failure, Health, Liveness, NegativeTrustAnchorHealth, PendingKeyHealth,
    QueryLogHealth, SecretHealth, SecretHealthReason, SecretName, TsigKeysReason, ZoneHealth,
    ZoneHealthState, ZoneState,
};
pub use proof::Proof;
pub(crate) use proof::session_alone;
pub use queries::{Queries, Query, QueryTransport, Range, Redact, Redacted};
pub use query_cursor::{QueryOrder, QuerySort};
pub use query_filter::{QueryPolicy, QuerySource};
pub use query_path::{QueryPath, QueryStep, QueryStepProtocol, QueryStepPurpose};
pub use revisions::{RevisionPage, RevisionRow};
pub use second_factor::{FactorOff, NewRecoveryCodes, ProofAlone};
pub use session::Login;
pub use sessions::{SessionList, SessionRow};
pub use sign_in_groups::{
    GroupMapLine, GroupMapOfIssuer, GroupMaps, NewGroupMap, NewGroupMapLine, ShownIssuer,
};
#[cfg(test)]
pub(crate) use sign_in_settings::SignInPatch;
pub use sign_in_settings::{ClientSecretState, SignInSettings};
pub use stats::{
    BlockedRank, Hour, HourTransports, Hours, Kept, Latency, LatencyBand, LatencyOf,
    MAX_HOURLY_HOURS, MAX_RANKED, Rank, TopBlocked, TopBlockedOf, TopKind, TopList, TopOf,
};
use stats::{hourly, latency, top, top_blocked};
pub use tokens::{Created, NewToken, TokenMaker, TokenRow};
pub use vocabulary::{
    AccountChangeAction, AccountRole, AttemptState, BlockedMode, BlockingSwitch,
    CertificateHealthState, ClockHealthState, DiscoveryUpgradeKind, GroupSources,
    NegativeTrustAnchorState, PrivateRelay, QueryBlockOrigin, QueryColumn, QueryKind,
    RevisionOrigin, RevisionState, SearchEffect, SourceAction, SourceReportState,
};

/// The routes under `/api` of `door`: those of every door, and on the socket the ones that it alone
/// serves.
pub(crate) fn router_of(door: crate::Door) -> Router<ApiState> {
    match door {
        crate::Door::Socket => router()
            .route("/debug-report", get(crate::debug_report::read))
            .route(
                "/zones/{id}/signing/keys/import",
                post(crate::zone_signing::import::import),
            ),
        crate::Door::Api | crate::Door::Console => router(),
    }
}

/// The routes under `/api` that every door serves.
pub fn router() -> Router<ApiState> {
    let router = Router::new()
        .route("/health", get(health::health))
        .route("/info", get(crate::info::read))
        .route("/openapi.json", get(openapi))
        .route(
            "/server",
            get(files::read_server)
                .patch(files::patch_server)
                .put(files::replace_server),
        )
        .route(
            "/node",
            get(files::read_node)
                .patch(files::patch_node)
                .put(files::replace_node),
        )
        .route(
            "/blocking",
            get(files::read_blocking)
                .patch(files::patch_blocking)
                .put(files::replace_blocking),
        )
        .route("/server/check", post(crate::dry_run::check_server))
        .route("/node/check", post(crate::dry_run::check_node))
        .route("/node/secrets", get(crate::node_secrets::read_node_secrets))
        .route("/node/pkcs12", put(crate::node_pkcs12::change_node_pkcs12))
        .route(
            "/node/transfer-identity",
            get(crate::transfer_identity::read_transfer_identity)
                .post(crate::transfer_identity::make_transfer_identity),
        )
        .route(
            "/node/secrets/{name}",
            put(crate::node_secrets::write_node_secret)
                .delete(crate::node_secrets::clear_node_secret),
        )
        .route("/secrets", get(crate::secrets::read_secrets))
        .route(
            "/secrets/{name}",
            put(crate::secrets::write_secret).delete(crate::secrets::clear_secret),
        )
        .route(
            "/tsig-keys",
            get(crate::tsig_keys::read_tsig_keys).post(crate::tsig_keys::add_tsig_key),
        )
        .route(
            "/tsig-keys/{name}",
            delete(crate::tsig_keys::remove_tsig_key),
        )
        .route("/blocking/check", post(crate::dry_run::check_blocking))
        .route("/clients/check", post(crate::dry_run::check_clients))
        .route("/revisions", get(revisions::revisions))
        .route("/audit", get(crate::audit::audit))
        .route("/audit/{ledger}/{row}", get(crate::audit::entry))
        .route("/revisions/{revision}/rollback", post(revisions::rollback))
        .route(
            "/revisions/{revision}/difference",
            get(crate::difference::difference),
        )
        .route(
            "/revisions/{revision}/changes",
            get(crate::difference::changes::changes),
        )
        .route(
            "/accounts",
            get(accounts::read_accounts).post(accounts::create_account),
        )
        .route(
            "/accounts/{account}",
            axum::routing::patch(accounts::patch_account).delete(accounts::delete_account),
        )
        .route(
            "/accounts/{account}/password",
            axum::routing::put(accounts::set_password),
        )
        .route("/accounts/history", get(accounts::account_history))
        .route(
            "/accounts/{account}/rights",
            get(account_groups::read_account_rights).put(account_groups::set_account_rights),
        )
        .route(
            "/account-groups",
            get(account_groups::read_account_groups).post(account_groups::create_account_group),
        )
        .route(
            "/account-groups/{group}",
            axum::routing::patch(account_groups::patch_account_group)
                .delete(account_groups::delete_account_group),
        )
        .route(
            "/account-groups/{group}/rights",
            axum::routing::put(account_groups::set_group_rights),
        )
        .route(
            "/account-groups/{group}/members/{account}",
            axum::routing::put(account_groups::add_group_member)
                .delete(account_groups::remove_group_member),
        )
        .route(
            "/setup",
            get(first_admin::setup_state).post(first_admin::setup),
        )
        .route(
            "/session",
            get(session::read_session)
                .post(session::log_in)
                .delete(session::log_out),
        )
        .route("/sessions", get(sessions::read_sessions))
        .route(
            "/sessions/{id}",
            axum::routing::delete(sessions::end_session),
        )
        .route(
            "/accounts/{account}/sessions",
            axum::routing::delete(sessions::end_account_sessions),
        )
        .route(
            "/accounts/{account}/tokens",
            axum::routing::post(account_tokens::create_account_token),
        )
        .route(
            "/accounts/{account}/recovery-codes",
            axum::routing::post(second_factor::renew_recovery_codes),
        )
        .route(
            "/accounts/{account}/totp",
            axum::routing::post(enrollment::begin_factor)
                .put(enrollment::confirm_factor)
                .delete(second_factor::take_factor),
        )
        .route(
            "/tokens",
            get(tokens::list_tokens).post(tokens::create_token),
        )
        .route(
            "/tokens/{token}",
            axum::routing::delete(tokens::revoke_token),
        )
        .route(
            "/sign-in-settings",
            get(sign_in_settings::read_sign_in_settings)
                .patch(sign_in_settings::patch_sign_in_settings),
        )
        .route(
            "/sign-in-settings/groups",
            get(sign_in_groups::read_sign_in_groups).put(sign_in_groups::set_sign_in_groups),
        )
        .route(
            "/clients",
            get(files::clients)
                .patch(files::patch_clients)
                .put(files::replace_clients),
        )
        .route("/queries", get(queries::queries))
        .route("/queries/redact", post(queries::redact))
        .route("/blocking/catalog", get(crate::catalog::read_catalog))
        .route(
            "/forwarders/catalog",
            get(crate::forwarder_catalog::read_forwarder_catalog),
        )
        .route("/blocking/sources", get(blocking_sources::blocking_sources))
        .route(
            "/blocking/sources/{id}/refresh",
            post(blocking_sources::refresh_blocklist_source),
        )
        .route(
            "/blocking/sources/{id}/accept",
            post(blocking_sources::accept_blocklist_source),
        )
        // One list file, which no other route of the blocking takes.
        .route(
            "/blocking/sources/{id}/list",
            put(crate::list_upload::route::upload)
                .layer(axum::extract::DefaultBodyLimit::max(
                    crate::list_upload::route::UPLOAD_BODY,
                ))
                .get(crate::list_upload::read::read_list_file)
                .delete(crate::list_upload::delete::delete_list_file),
        )
        .route(
            "/blocking/refresh",
            post(crate::blocking_refresh::refresh_all),
        )
        .route(
            "/blocking/state",
            get(blocking_state::blocking_state).put(blocking_state::set_blocking_state),
        )
        .route("/stats/hourly", get(hourly))
        .route("/stats/top", get(top))
        .route("/stats/top-blocked", get(top_blocked))
        .route("/stats/latency", get(latency))
        .route("/stats/upstreams", get(crate::upstreams::upstreams))
        .route("/logs", get(crate::logs::route::logs))
        .route("/blocking/search", get(crate::search::search))
        // The import and the export of the operator's own entries.
        .route("/blocking/import", post(crate::list_import::import_entries))
        .route(
            "/blocking/export",
            get(crate::list_import::export::export_entries),
        )
        .route("/cache", get(crate::cache::browse))
        .route("/cache/names", get(crate::cache::names::find))
        .route("/cache/flush", post(crate::cache::flush))
        .route("/dns-client", post(crate::dns_client::route::ask_server));
    let router = zones::mount(router)
        .route("/zone-clock/resume", post(crate::zone_clock_resume::resume))
        .route(
            "/zone-signing/override",
            post(crate::signing_override::decide),
        )
        .route(
            "/zone-signing/override/check",
            post(crate::signing_override::check),
        );
    // A probe that answers the door of its request, so a test of the real router can see it.
    #[cfg(test)]
    let router = router.route("/door", get(tests::the_door));
    router
}

/// The paths outside `/api/zones`.
const OTHER_PATHS: &[&str] = &[
    "/api/health",
    "/api/info",
    "/api/openapi.json",
    "/api/server",
    "/api/node",
    "/api/server/check",
    "/api/node/check",
    "/api/node/secrets",
    "/api/node/secrets/{name}",
    "/api/node/transfer-identity",
    "/api/node/pkcs12",
    "/api/secrets",
    "/api/secrets/{name}",
    "/api/tsig-keys",
    "/api/tsig-keys/{name}",
    "/api/blocking",
    "/api/blocking/check",
    "/api/accounts",
    "/api/accounts/{account}",
    "/api/accounts/{account}/password",
    "/api/accounts/history",
    "/api/accounts/{account}/rights",
    "/api/account-groups",
    "/api/account-groups/{group}",
    "/api/account-groups/{group}/rights",
    "/api/account-groups/{group}/members/{account}",
    "/api/revisions",
    "/api/audit",
    "/api/audit/{ledger}/{row}",
    "/api/revisions/{revision}/rollback",
    "/api/revisions/{revision}/difference",
    "/api/revisions/{revision}/changes",
    "/api/setup",
    "/api/session",
    "/api/sessions",
    "/api/sessions/{id}",
    "/api/accounts/{account}/sessions",
    "/api/tokens",
    "/api/accounts/{account}/recovery-codes",
    "/api/accounts/{account}/totp",
    "/api/tokens/{token}",
    "/api/accounts/{account}/tokens",
    "/api/clients",
    "/api/sign-in-settings",
    "/api/sign-in-settings/groups",
    "/api/clients/check",
    "/api/queries",
    "/api/queries/redact",
    "/api/stats/hourly",
    "/api/stats/top",
    "/api/stats/top-blocked",
    "/api/stats/latency",
    "/api/stats/upstreams",
    "/api/logs",
    crate::debug_report::PATH,
    "/api/blocking/catalog",
    "/api/forwarders/catalog",
    "/api/blocking/sources",
    "/api/blocking/sources/{id}/refresh",
    "/api/blocking/sources/{id}/accept",
    "/api/blocking/sources/{id}/list",
    "/api/blocking/refresh",
    "/api/blocking/state",
    "/api/blocking/search",
    "/api/blocking/import",
    "/api/blocking/export",
    "/api/cache",
    "/api/cache/names",
    "/api/cache/flush",
    "/api/dns-client",
    "/api/zone-clock/resume",
    crate::signing_override::PATH,
    crate::signing_override::CHECK_PATH,
];

/// What the paths are, for the test that asserts the schema covers them.
pub const PATHS: &[&str] = &ALL_PATHS;

const ALL_PATHS: [&str; OTHER_PATHS.len() + zones::PATHS.len()] = joined(OTHER_PATHS, zones::PATHS);

/// The two lists in one array, in order.
const fn joined<const N: usize>(
    first: &[&'static str],
    second: &[&'static str],
) -> [&'static str; N] {
    let mut all = [""; N];
    let mut at = 0;
    while at < first.len() {
        all[at] = first[at];
        at += 1;
    }
    let mut next = 0;
    while next < second.len() {
        all[at + next] = second[next];
        next += 1;
    }
    all
}

/// A read, with the revision it answered from and the record of that revision as its entity tag.
///
/// This is where a client gets the value it sends back in `If-Match`. Reading it
/// from somewhere else, such as a second call to `/health`, races with whatever
/// else is changing the configuration. Found by review.
///
/// Only a read whose body is the configuration carries it: the settings and the text of a file,
/// the clients, and one zone. A read of state that moves with no new revision, such as
/// `/health`, carries none, because a strong tag says that the bytes are the same. Where the
/// record of the revision does not read, the answer carries no tag, and the log says why, once
/// for each revision.
pub(crate) async fn tagged(
    state: &ApiState,
    revision: u64,
    body: impl IntoResponse,
) -> axum::response::Response {
    match crate::entity_tag::tag_of(state, revision).await {
        Some(tag) => ([(header::ETAG, crate::entity_tag::header(&tag))], body).into_response(),
        None => body.into_response(),
    }
}

/// The OpenAPI document for this API.
///
/// Open: no credentials, because it is documentation.
#[utoipa::path(
    get,
    path = "/api/openapi.json",
    tag = "health",
    security(),
    responses((
        status = 200,
        body = serde_json::Value,
        content_type = "application/json",
        description = "The OpenAPI document, as OpenAPI 3.1",
    )),
)]
async fn openapi() -> impl IntoResponse {
    use utoipa::OpenApi as _;

    (
        [(header::CONTENT_TYPE, "application/json")],
        crate::routes::ApiDoc::openapi()
            .to_json()
            .unwrap_or_else(|_| String::from("{}")),
    )
}

/// What the blocking task of a write of the accounts or the tokens holds until it ends: the charge
/// of the body that its fields are copied from. The handler awaits the task with no deadline of its
/// own, but the timeout of the request, or a client that goes away, drops the handler while the
/// task runs on. So the bytes stay counted until the task ends.
struct Held {
    _charge: Option<Arc<Charge>>,
    #[cfg(test)]
    stall: Option<crate::zone_records::Stall>,
}

#[cfg(test)]
thread_local! {
    /// A stall of the next task of a write of the accounts or the tokens on this thread, so a test
    /// holds the task past the answer of its handler.
    pub(crate) static HELD_STALL: std::cell::Cell<Option<crate::zone_records::Stall>> =
        const { std::cell::Cell::new(None) };
}

impl Held {
    /// The charge that the guard put in the request, and in a test the stall that the test set on
    /// this thread.
    fn of(charge: Option<axum::Extension<Arc<Charge>>>) -> Self {
        Self {
            _charge: charge.map(|axum::Extension(charge)| charge),
            #[cfg(test)]
            stall: HELD_STALL.with(std::cell::Cell::take),
        }
    }

    /// The first step of the task, which keeps what this returns until it ends. In a test, it says
    /// that the task started and waits until the test lets it go.
    fn begin(self) -> Self {
        #[cfg(test)]
        if let Some(stall) = &self.stall {
            let _ = stall.started.send(());
            let _ = stall.release.recv();
        }
        self
    }
}

/// What a change answers with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Applied {
    /// The revision the change became.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// The identifier it was recorded under, so a client can ask about it.
    pub command: String,
    /// What the rows already written still carry. Present for a change that turned a
    /// privacy setting off.
    ///
    /// Turning `store_names` off stops new rows carrying the name. It does not erase
    /// the ones already there, so this field names what is left.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub still_stored: Vec<StillStored>,
    /// The settings whose change waits for a restart, as they stand when the answer is made: those
    /// of `node.toml` in the order of its rules, then `retention_days`, `retention_mib` and
    /// `stats_retention_days` where the value differs from the one that the start handed the query
    /// log, also where the log did not open. Absent while none waits. Another change can land
    /// between this one and the answer, so the list is of the revision that runs then, and not of
    /// this change alone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for_restart: Vec<String>,
    /// What the revision that runs holds that an operator wants to know, though it passed, such as
    /// a rule of transfers that holds every address of IPv4, as the answer of a check lists them.
    /// It is read when the answer is made, as `waits_for_restart` is, so another change that lands
    /// first gives the list of its revision. A repeat of a change gets the list of now too. Present
    /// also where it is empty.
    pub warnings: Vec<settings::revision_warnings::RevisionWarning>,
    /// The serial of the freeze that went with a deleted zone. Present only where the zone was stopped
    /// while it was frozen, because each other frozen zone is not deleted. Each edit of its files that
    /// waited for a thaw is gone too. A repeat of the deletion does not have it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_freeze: Option<u32>,
}

/// Whether an answer [`Applied`] lists the warnings of the revision that runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Warned {
    /// The answer lists them, as every route of a save does.
    Listed,
    /// The same, for the deletion of a zone that takes the freeze at this serial with it.
    Deleted(Option<u32>),
    /// The answer leaves them out, for a route that reads the answer back and gives an answer of
    /// its own, such as a convert. A list with no cap on the exposures can pass the bound of that
    /// read, so the route would answer 500 for a change that landed.
    Unlisted,
}

impl Warned {
    /// The warnings of an answer of this kind that `caller` can read: those of the revision that runs, or
    /// none.
    pub(crate) fn warnings(
        self,
        state: &ApiState,
        caller: &auth::Caller,
    ) -> Vec<settings::revision_warnings::RevisionWarning> {
        match self {
            Self::Listed | Self::Deleted(_) => caller.warned(state, state.live.warnings()),
            Self::Unlisted => Vec::new(),
        }
    }

    const fn dropped_freeze(self) -> Option<u32> {
        match self {
            Self::Deleted(serial) => serial,
            Self::Listed | Self::Unlisted => None,
        }
    }
}

/// The settings of the running revision whose change waits for a restart, of `node.toml` and of
/// `server.toml`.
pub(crate) fn running_waits(state: &ApiState) -> Vec<String> {
    let snapshot = state.live.snapshot();
    crate::info::waits_for_restart(state, &snapshot.node, &snapshot.server)
}

/// The settings of `node` whose change waits for a restart, against what the process serves.
/// Empty where nothing handed the API what it serves, as in a state built by hand.
pub(crate) fn waits_for_restart(state: &ApiState, node: &settings::Node) -> Vec<String> {
    let Some(serving) = &state.serving else {
        return Vec::new();
    };
    node.waits_for_restart(&serving.load())
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// A value the log still holds after the setting that writes it was turned off.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StillStored {
    /// `name` or `client`. `name` covers the name asked for, the rule and the name that matched,
    /// the alias chain, the upstream that answered, and the path of the answer. `client` covers
    /// the address, the client's name, the relay and the group.
    pub column: QueryColumn,
    /// How many rows still carry it. Absent where the count is not known: the query log is
    /// still opening, it is off, or the count failed. Absent is not zero. A column nobody can count is still a column with
    /// something in it.
    // Found by review, which was right that reporting zero for "we do not know" is the
    // one answer nobody can act on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// Where true, `rows` is a lower bound: a file of the log was not counted in full. Absent
    /// where false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub at_least: bool,
    /// What to call to clear them. Keeping them is the default, and this is the
    /// other choice.
    pub clear_with: String,
}

/// Submit one payload as a command, and answer the way HTTP spells the outcome. The write keeps
/// `keep`, the charge of the body that the payload copies, until it ends.
pub(crate) async fn apply(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    apply_and_say(state, headers, payload, caller, Vec::new(), keep).await
}

/// How a route answers a refusal of the applier in its own words, where the shared answer is not
/// the one it means: `None` keeps the shared answer.
pub(crate) type Refinement = fn(&CommandError) -> Option<Problem>;

/// The shared answer of every refusal.
fn no_refinement(_: &CommandError) -> Option<Problem> {
    None
}

/// The identifier that [`apply_as`] gives the command of `identity`, where the request carries an
/// `Idempotency-Key`, and `None` where it carries none.
///
/// The caller is part of the key, so two people using one key by chance are two commands rather
/// than one answered for the other. By identifier and not by name: a rename would otherwise turn a
/// retry into a second command, and a name that comes back would collide with the account that
/// used to hold it. Found by review, twice.
pub(crate) fn keyed_id(
    headers: &HeaderMap,
    identity: &Payload,
    caller: &auth::Caller,
) -> Result<Option<config::CommandId>, Problem> {
    match headers.get("idempotency-key").map(|value| value.to_str()) {
        None => Ok(None),
        Some(Ok(key)) if key.trim().is_empty() => {
            Err(Problem::bad_request("the idempotency key is empty"))
        }
        Some(Ok(key)) => Ok(Some(config::command_id_for_key(
            "api",
            &format!("{}:{key}", caller.id),
            identity,
        ))),
        Some(Err(_)) => Err(Problem::bad_request("the idempotency key is not text")),
    }
}

/// The first answer of command `id`, where the ledger holds it, as a repeat through [`apply`]
/// gets it. `None` where the ledger holds no command of that id. For a route that checks the
/// state of the server before it submits: a repeat of a command that landed gets its first
/// answer, whatever the state is now. Review found a retry of a creation refused because the
/// defaults moved after it.
pub(crate) async fn repeat_answer(
    state: &ApiState,
    caller: &auth::Caller,
    command: Command,
    warned: Warned,
) -> Option<axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || config.early().repeat_of(&command)).await;
    match read {
        Ok(Ok(found)) => {
            settled(found).map(|error| refused(state, caller, &error, no_refinement, warned))
        }
        Ok(Err(error)) => {
            caller.heard(state, &error);
            Some(caller.told(state, &error).into_response())
        }
        Err(error) => Some(
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The change could not be read",
                crate::problem::ended(&error).to_string(),
            )
            .into_response(),
        ),
    }
}

/// The answer of a repeat that the ledger gives before the applier, or `None` where the route goes
/// on. A command that has not settled is decided under the lock of the applier, where a request
/// that races it gets its final answer. Review found the racer answered 409.
fn settled(found: Option<CommandError>) -> Option<CommandError> {
    found.filter(|error| !matches!(error, CommandError::Unfinished { .. }))
}

/// Answer `problem`, a refusal of a route by what it checked against revision `base`, under the
/// lock of the applier ([`config::ConfigManager::refuse_on`]). A malformed `If-Match` is its own
/// refusal first, and a stale one is the conflict that it always is. Without a key nothing is
/// recorded. With a key the refusal is recorded under the command of `identity`, so a retry of the
/// key gets the same refusal rather than applying: a deletion of a zone that is not there stays
/// refused after the zone is made. A repeat of a command that the ledger holds gets its first
/// answer instead, and where `base` no longer runs, the route checks again.
///
/// The record of a refusal waits for the lock of the applier, so it takes a place among the changes
/// that wait, and it waits until `deadline` at most, as a change does. Without both, a refusal that
/// a client gave up on kept its text in a blocking task that nothing counted. Found by review.
pub(crate) async fn refuse_keyed(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &Payload,
    caller: &auth::Caller,
    problem: Problem,
    base: u64,
    deadline: tokio::time::Instant,
) -> Step {
    // The callers of this pass an identity of the path or of a digest, which holds nothing of the
    // body. A route whose identity copies its body calls `refuse_keyed_as` with its charge.
    let refusal = Refused {
        identity,
        summary: None,
        caller,
        problem,
        reason: None,
        base,
        deadline,
        keep: None,
        warned: Warned::Listed,
    };
    refuse_keyed_as(state, headers, refusal).await
}

/// A refusal of a route, to answer and, with a key, to record (`refuse_keyed`).
pub(crate) struct Refused<'a> {
    /// The change that was refused, whose command a key names.
    pub(crate) identity: &'a Payload,
    /// The words of the audit row, for a change whose identity says nothing by itself.
    pub(crate) summary: Option<String>,
    pub(crate) caller: &'a auth::Caller,
    /// The answer.
    pub(crate) problem: Problem,
    /// The reason that the row keeps, where the caller cannot read all of it. `None` takes the words of
    /// the answer.
    pub(crate) reason: Option<String>,
    /// The revision that the route checked against.
    pub(crate) base: u64,
    /// When the record has to have settled.
    pub(crate) deadline: tokio::time::Instant,
    /// What the blocking task of the record holds until it ends, as [`Change::keep`]: the charge of
    /// the body where the identity is made of it.
    pub(crate) keep: Option<Arc<Charge>>,
    /// Whether the answer of a repeat of a change that landed lists the warnings.
    pub(crate) warned: Warned,
}

/// [`refuse_keyed`], with `summary` as the words of the audit row of a recorded refusal, for a
/// change whose identity is no payload that says what it was, such as a freeze.
pub(crate) async fn refuse_keyed_as(
    state: &ApiState,
    headers: &HeaderMap,
    refusal: Refused<'_>,
) -> Step {
    let Refused {
        identity,
        summary,
        caller,
        problem,
        reason,
        base,
        deadline,
        keep,
        warned,
    } = refusal;
    // A body that names a setting of transfers over TLS records its refusal in fixed words, and
    // its row names the file alone, whichever route refused it.
    let (problem, summary) = crate::pin_shape::withheld_refusal(problem, summary, identity);
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    let keyed = match keyed_id(headers, identity, caller) {
        Ok(id) => id.map(|id| caller.command(id, against.clone(), identity.clone())),
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    if tokio::time::Instant::now() >= deadline {
        return Step::Answer(out_of_time().into_response());
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Step::Answer(too_many_changes().into_response());
    };
    let config = std::sync::Arc::clone(&state.config);
    let detail = reason.unwrap_or_else(|| problem.detail.clone());
    let now = now_seconds();
    let named = keyed.as_ref().map(|command| command.id.to_string());
    let recording = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        config.refuse_on(
            keyed.as_ref(),
            summary.as_deref(),
            against.as_ref(),
            &detail,
            Revision::new(base),
            UnixSeconds::new(now),
        )
    });
    // A refusal is answered once the applier decided it, never before: a stale `If-Match` is a
    // conflict, not the refusal. Without a key nothing is recorded, so a refusal that the applier
    // has not decided by the deadline is safe to send again. Review found it answered undecided.
    let Ok(recorded) = tokio::time::timeout_at(deadline, recording).await else {
        return Step::Answer(match named {
            Some(name) => still_writing(&name).into_response(),
            None => out_of_time().into_response(),
        });
    };
    match recorded {
        Ok(Ok(())) => Step::Answer(problem.into_response()),
        Ok(Err(CommandError::Moved { .. })) => Step::Again,
        Ok(Err(error)) => {
            caller.heard(state, &error);
            Step::Answer(refused(state, caller, &error, no_refinement, warned))
        }
        Err(error) => Step::Answer(
            Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The refusal could not be recorded",
                crate::problem::ended(&error).to_string(),
            )
            .into_response(),
        ),
    }
}

/// The answer of a refusal of the applier. A repeat of a command that was applied is the answer
/// that the first attempt got, with what waits for a restart now.
fn refused(
    state: &ApiState,
    caller: &auth::Caller,
    error: &CommandError,
    refine: Refinement,
    warned: Warned,
) -> axum::response::Response {
    match error {
        CommandError::AlreadyApplied(applied) => (
            StatusCode::OK,
            Json(Applied {
                revision: applied.revision,
                command: applied.id.to_string(),
                // A retry is answered with what the first attempt got, and what the
                // log still carries is a fact about now rather than about then.
                still_stored: Vec::new(),
                // A fact about now too, as the field says of every answer.
                waits_for_restart: running_waits(state),
                warnings: warned.warnings(state, caller),
                dropped_freeze: None,
            }),
        )
            .into_response(),
        error => caller.told_in(state, error, refine).into_response(),
    }
}

/// The same, with something extra to say in the answer.
async fn apply_and_say(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &auth::Caller,
    turned_off: Vec<query_log::Column>,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    let change = Change {
        payload,
        identity: None,
        caller,
        turned_off,
        refine: no_refinement,
        base: None,
        deadline: None,
        keep,
        warned: Warned::Listed,
    };
    match change_on(state, headers, change).await {
        Step::Answer(answer) => answer,
        // Without a base nothing moves under the change.
        Step::Again => moving().into_response(),
    }
}

/// One change for [`change_on`].
pub(crate) struct Change<'a> {
    pub(crate) payload: Payload,
    /// What names the command, where it is not `payload`.
    pub(crate) identity: Option<&'a Payload>,
    pub(crate) caller: &'a auth::Caller,
    pub(crate) turned_off: Vec<query_log::Column>,
    pub(crate) refine: Refinement,
    /// The revision that the route checked the change against, where the request names none in
    /// `If-Match`: the change is applied only where it still runs ([`config::ConfigManager::submit_on`]).
    pub(crate) base: Option<u64>,
    /// When the change has to have settled, for a route that tries more than once. Every try waits
    /// until this one instant, so three tries wait `WRITE_TIMEOUT` together and not each, and the
    /// change still answers inside `REQUEST_TIMEOUT`. `None` is the wait of a change in
    /// [`crate::Waits`] from now. Found by review.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// What the blocking task of the change holds until it ends: the charge of the body whose text
    /// the payload carries, its bytes and, for a large body, its place ([`crate::guard::Charge`]).
    /// `None` only where nothing of the body reaches the payload, such as a payload of the path.
    /// Review found every settings write passing `None`, so a write held past its answer kept a
    /// copy of its body that the budget called free.
    pub(crate) keep: Option<Arc<Charge>>,
    /// Whether the answer of a change that landed lists the warnings.
    pub(crate) warned: Warned,
}

/// What a route does next with a change.
pub(crate) enum Step {
    /// The answer of the request.
    Answer(axum::response::Response),
    /// The revision that the route checked against moved, and nothing was recorded: the route reads
    /// the configuration again and checks again.
    Again,
}

/// The answer of a change that found every place among the changes that wait taken.
pub(crate) fn too_many_changes() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "too-many-changes",
        "Too many changes are waiting",
        format!(
            "{} changes are already waiting for the write path. Try again in a moment",
            crate::WRITING_AT_ONCE
        ),
    )
}

/// The answer of command `name`, which has not settled by its deadline.
///
/// The answer carries the command's identifier, which is what makes the uncertainty resolvable. A
/// client that sent a key retries with it and gets the first attempt's outcome. A client that sent
/// none cannot: a retry derives a new identifier once the revision moves. So it is given the
/// identifier to look for in the history instead. Found by review, twice: the layer's bare 503 said
/// nothing, and the first fix told a keyless client to do something it had no way to do.
pub(crate) fn still_writing(name: &str) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        format!(
            "the write path has held this for {} seconds, so this change is neither applied nor \
             refused yet. It is command {name}. Send it again with the same Idempotency-Key to get \
             its outcome, or read /api/revisions and look for that identifier, or for it with \
             `#` and a revision after it, the name of a later attempt of a change sent with no key",
            WRITE_TIMEOUT.as_secs(),
        ),
    )
}

/// The answer of a request whose deadline passed before anything of it was recorded: a try that
/// would start with no time left, a read of the ledger that did not finish, or a refusal with no
/// key that the applier had not decided. It is safe to send again.
pub(crate) fn out_of_time() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "out-of-time",
        "The request ran out of time",
        format!(
            "the write path held this request for {} seconds, and nothing of this request is \
             recorded. Send it again in a moment, with the same Idempotency-Key where it had one",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// The answer of a read of the ledger, for a key, that did not finish by the deadline. An earlier
/// try of the key may have landed, so the answer claims nothing about it and asks for the same key
/// again. Found by review: the answer of no record told such a client that nothing landed.
pub(crate) fn ledger_unread() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "ledger-unread",
        "The outcome of this key could not be read in time",
        format!(
            "the ledger did not answer for this Idempotency-Key within {} seconds, so an earlier \
             try of it may have landed. Send it again with the same Idempotency-Key to get its \
             outcome",
            WRITE_TIMEOUT.as_secs()
        ),
    )
}

/// The answer of a route whose checks met another revision each time it tried.
pub(crate) fn moving() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "configuration-moving",
        "The configuration kept changing",
        "other changes landed each time this change was checked, so it was not applied. Send it \
         again in a moment",
    )
}

/// What the task of a change did: the outcome of the save, or the grants that a caller below admin
/// cannot give, where nothing was saved.
enum Written {
    Done(Result<config::Applied, CommandError>),
    Needs(settings::grants::Grants),
}

/// The 403 of a change that gives what an admin alone gives: it names each
/// source and why, and no address.
pub(crate) fn needs_admin(
    state: &ApiState,
    caller: &auth::Caller,
    grants: &settings::grants::Grants,
) -> Problem {
    use crate::problem::{Grant, GrantedSource};
    let named = |ids: &[blocklist::SourceId]| {
        ids.iter()
            .map(|id| format!("`{}`", id.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // The log has the account and no source, because an id is the text of a request.
    caller.refused(state, "the role `admin`, for a grant of a list");
    if !caller.covers(crate::guard::Needs::Right(
        tadoru_core::rights::Section::Blocking,
        tadoru_core::rights::Level::View,
    )) {
        return Problem::new(
            StatusCode::FORBIDDEN,
            "needs-admin",
            "This change needs an admin",
            format!(
                "{} is not an admin, and an admin alone makes this change: it decides where the \
                 lists of this server are fetched. An admin makes it, or take that out of the \
                 change",
                caller.name
            ),
        );
    }
    let mut why = Vec::new();
    if !grants.private().is_empty() {
        why.push(format!(
            "private = true on {} lets this server reach the network inside the house",
            named(grants.private())
        ));
    }
    if !grants.proxied().is_empty() {
        why.push(format!(
            "{} names a url outside the catalog of known lists through the outbound proxy, where \
             this server cannot check where the proxy connects",
            named(grants.proxied())
        ));
    }
    if !grants.proxy().is_empty() {
        why.push(format!(
            "another outbound proxy under {} is where the fetch connects first, and an address of \
             the house there would be knocked on",
            named(grants.proxy())
        ));
    }
    // The ids by grant, in the order of the reasons, so a client reads them without the words.
    let sources = [
        (Grant::Private, grants.private()),
        (Grant::Proxied, grants.proxied()),
        (Grant::Proxy, grants.proxy()),
    ]
    .into_iter()
    .flat_map(|(grant, ids)| {
        ids.iter().map(move |id| GrantedSource {
            id: String::from(id.as_str()),
            grant,
        })
    })
    .collect();
    Problem {
        sources: Some(sources),
        ..Problem::new(
            StatusCode::FORBIDDEN,
            "needs-admin",
            "This change needs an admin",
            format!(
                "{} is not an admin, and an admin alone makes this change: {}. An admin makes it, \
                 or take that out of the change",
                caller.name,
                why.join("; and ")
            ),
        )
    }
}

/// The identifier of the command that this request makes of `identity`. `base` is the revision that the route
/// checked the change against, where the request names none.
fn id_of(
    state: &ApiState,
    headers: &HeaderMap,
    identity: &Payload,
    caller: &auth::Caller,
    against: Option<&config::Against>,
    base: Option<u64>,
) -> Result<config::CommandId, Problem> {
    // The client's key, or one derived from what is being applied. A client that
    // retries after a timeout gets the first attempt's answer, and the header is
    // how it asks for that.
    //
    // A key is hashed **with** the change rather than used as the identifier, so
    // one key cannot answer for two different changes. Without a key, the
    // identifier carries the revision that is running: A, then B, then A again is
    // three changes, and a bare retry of A is one. Deriving it from revision zero
    // instead made the third one look like a repeat of the first, and it silently
    // did not happen. Both found by review.
    Ok(match keyed_id(headers, identity, caller)? {
        Some(id) => id,
        None => match against {
            Some(against) => config::command_id_against("api", identity, against),
            None => config::command_id(
                "api",
                identity,
                Revision::new(base.unwrap_or(state.live.revision().value())),
            ),
        },
    })
}

/// Submit `change` as a command, and say what the route does next.
pub(crate) async fn change_on(state: &ApiState, headers: &HeaderMap, change: Change<'_>) -> Step {
    change_with(state, headers, change, None).await
}

/// [`change_on`], on the word of a proof that was used up for this change where `proved` has one.
async fn change_with(
    state: &ApiState,
    headers: &HeaderMap,
    change: Change<'_>,
    proved: Option<proved_change::Proved>,
) -> Step {
    let Change {
        payload,
        identity,
        caller,
        turned_off,
        refine,
        base,
        deadline,
        keep,
        warned,
    } = change;
    let until = deadline.unwrap_or_else(|| tokio::time::Instant::now() + state.waits.change());
    // A try that starts with no time left would only report that it has not settled, so it is
    // not started, and nothing is recorded.
    if tokio::time::Instant::now() >= until {
        return Step::Answer(out_of_time().into_response());
    }
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(problem) => return Step::Answer(problem.into_response()),
    };
    // A caller that chose a key promises itself exact replay, and that promise needs
    // every attempt in the ledger. A caller that chose none gets the other rule: writing
    // what is already there is not a change and spends no revision number.
    // Found by review.
    let keyed = headers.contains_key("idempotency-key");
    let identity = identity.unwrap_or(&payload);
    let id = match id_of(state, headers, identity, caller, against.as_ref(), base) {
        Ok(id) => id,
        Err(problem) => return Step::Answer(problem.into_response()),
    };
    let mut command = caller.command(id, against, payload);
    let running = proved.and_then(|proved| {
        command.authority = proved.authority;
        proved.place
    });

    // A place in the queue, taken before the task is started. A client that gives up
    // leaves its task waiting for the write lock, and without this a caller can fill
    // the blocking pool with work nobody is waiting for. Found by review.
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Step::Answer(too_many_changes().into_response());
    };

    let config = std::sync::Arc::clone(&state.config);
    let now = now_seconds();
    let id_for_answer = command.id.to_string();
    // A base of the route counts beside the revision that the request names in `If-Match`: the
    // applier checks both under its lock. The base moved is a check again, and a stale `If-Match`
    // is the conflict that it always was. Review found `If-Match` dropping the base, so a request
    // that named the newest revision acted on a view of an older one.
    // A caller below admin gives nothing that an admin alone gives: the manager judges the grants of
    // the change under its lock, and the save is pinned to the revision it judged.
    let limited = Sees::of(caller) == Sees::Coarse;
    // A body that names a setting of transfers over TLS: the rows that the applier writes for it
    // name the file alone, on the thread that judges it.
    let withheld = crate::pin_shape::withheld_now();
    let writing = tokio::task::spawn_blocking(move || {
        let _place = place;
        // Until the applier is done, also past the answer of this request.
        let _running = running;
        let _keep = keep;
        let _withheld = withheld.then(config::WithheldRows::enter);
        // Without a key, a repeat of a refused change is judged again as a new attempt, and a
        // repeat of one that landed or has not settled gets its first answer.
        let save = |command: Command, base: Option<u64>| match (keyed, base) {
            (true, Some(base)) => {
                config.submit_on(command, Revision::new(base), false, UnixSeconds::new(now))
            }
            (true, None) => config.submit(command, UnixSeconds::new(now)),
            (false, base) => {
                config.submit_without_key(command, base.map(Revision::new), UnixSeconds::new(now))
            }
        };
        if !limited {
            return Written::Done(save(command, base));
        }
        // Where the route names no base, a revision that lands between the judge and the save is
        // judged again, twice at most.
        for _ in 0..3 {
            let granting = match config.grants_of(&command, keyed, UnixSeconds::new(now)) {
                Ok(granting) => granting,
                Err(error) => return Written::Done(Err(error)),
            };
            if !granting.grants.is_empty() {
                return Written::Needs(granting.grants);
            }
            // Nothing that can give a grant, or no revision to pin to: the save of before.
            if granting.revision.is_none() {
                return Written::Done(save(command, base));
            }
            let pinned = match (base, granting.revision) {
                (Some(base), Some(judged)) if base != judged => {
                    return Written::Done(Err(CommandError::Moved {
                        base: Revision::new(base),
                    }));
                }
                (Some(base), _) => Some(base),
                (None, judged) => judged.map(Revision::value),
            };
            match save(command.clone(), pinned) {
                Err(CommandError::Moved { .. }) if base.is_none() => continue,
                done => return Written::Done(done),
            }
        }
        Written::Done(Err(CommandError::Moved {
            base: Revision::new(base.unwrap_or_default()),
        }))
    });

    // A change takes milliseconds and waits for one lock. Past this, something is
    // holding the write path, and the honest answer says the outcome is unknown:
    // giving up on the wait does not cancel the work, so it can still land.
    //
    // The answer carries the command's identifier, which is what makes the
    // uncertainty resolvable. A client that sent a key retries with it and gets
    // the first attempt's outcome. A client that sent none cannot: a retry
    // derives a new identifier once the revision moves. So it is given the
    // identifier to look for in the history instead. Found by review, twice: the
    // layer's bare 503 said nothing, and the first fix told a keyless client to
    // do something it had no way to do.
    let submitted = match tokio::time::timeout_at(until, writing).await {
        Ok(submitted) => submitted,
        Err(_) => return Step::Answer(still_writing(&id_for_answer).into_response()),
    };

    let submitted = match submitted {
        Ok(Written::Needs(grants)) => {
            return Step::Answer(needs_admin(state, caller, &grants).into_response());
        }
        Ok(Written::Done(done)) => Ok(done),
        Err(error) => Err(error),
    };
    Step::Answer(match submitted {
        Ok(Err(CommandError::Moved { .. })) => return Step::Again,
        Ok(Ok(applied)) => (
            StatusCode::OK,
            Json(Applied {
                revision: applied.revision,
                command: applied.id.to_string(),
                // After the change, so a row written between the request and the
                // change is counted.
                still_stored: still_carried(state, turned_off).await,
                // The running revision is the one of the change, published before the submit
                // returned, unless a later change landed in between. Then the list is of that one.
                waits_for_restart: running_waits(state),
                // The same, of the revision that runs.
                warnings: warned.warnings(state, caller),
                dropped_freeze: warned.dropped_freeze(),
            }),
        )
            .into_response(),
        // Already applied is the answer the first attempt got, which is what a
        // retry is asking for.
        Ok(Err(error)) => {
            caller.heard(state, &error);
            refused(state, caller, &error, refine, warned)
        }
        Err(error) => Problem::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "The change could not be applied",
            crate::problem::ended(&error).to_string(),
        )
        .into_response(),
    })
}

pub(crate) fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The OpenAPI document, derived from the handlers' own types.
///
/// Derived rather than written, so the document cannot drift from the code. A
/// route missing from it is a route nobody outside can discover, and the test
/// below is what catches one.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        health::health,
        crate::catalog::read_catalog,
        crate::forwarder_catalog::read_forwarder_catalog,
        blocking_sources::blocking_sources,
        blocking_sources::refresh_blocklist_source,
        crate::blocking_refresh::refresh_all,
        blocking_sources::accept_blocklist_source,
        crate::list_upload::route::upload,
        crate::list_upload::read::read_list_file,
        crate::list_upload::delete::delete_list_file,
        crate::list_import::import_entries,
        crate::list_import::export::export_entries,
        blocking_state::blocking_state,
        blocking_state::set_blocking_state,
        openapi,
        files::read_server,
        files::patch_server,
        files::replace_server,
        files::read_node,
        files::patch_node,
        files::replace_node,
        files::read_blocking,
        files::patch_blocking,
        files::replace_blocking,
        files::patch_clients,
        files::replace_clients,
        sign_in_settings::read_sign_in_settings,
        sign_in_settings::patch_sign_in_settings,
        sign_in_groups::read_sign_in_groups,
        sign_in_groups::set_sign_in_groups,
        crate::dry_run::check_server,
        crate::dry_run::check_node,
        crate::dry_run::check_blocking,
        crate::dry_run::check_clients,
        accounts::read_accounts,
        accounts::create_account,
        accounts::patch_account,
        accounts::delete_account,
        accounts::account_history,
        account_groups::read_account_groups,
        account_groups::create_account_group,
        account_groups::patch_account_group,
        account_groups::delete_account_group,
        account_groups::add_group_member,
        account_groups::remove_group_member,
        account_groups::set_group_rights,
        account_groups::set_account_rights,
        account_groups::read_account_rights,
        revisions::revisions,
        revisions::rollback,
        crate::audit::audit,
        crate::audit::entry,
        crate::difference::difference,
        crate::difference::changes::changes,
        first_admin::setup_state,
        first_admin::setup,
        session::log_in,
        session::read_session,
        session::log_out,
        tokens::list_tokens,
        tokens::create_token,
        tokens::revoke_token,
        sessions::read_sessions,
        sessions::end_session,
        sessions::end_account_sessions,
        account_tokens::create_account_token,
        second_factor::renew_recovery_codes,
        enrollment::begin_factor,
        enrollment::confirm_factor,
        second_factor::take_factor,
        accounts::set_password,
        files::clients,
        queries::queries,
        queries::redact,
        stats::hourly,
        stats::top,
        stats::top_blocked,
        stats::latency,
        crate::upstreams::upstreams,
        crate::logs::route::logs,
        crate::debug_report::read,
        crate::info::read,
        crate::search::search,
        crate::cache::browse,
        crate::cache::names::find,
        crate::cache::flush,
        crate::dns_client::route::ask_server,
        crate::zone_clock_resume::resume,
        crate::signing_override::check,
        crate::signing_override::decide,
        crate::node_secrets::read_node_secrets,
        crate::node_secrets::write_node_secret,
        crate::node_secrets::clear_node_secret,
        crate::secrets::read_secrets,
        crate::secrets::write_secret,
        crate::secrets::clear_secret,
        crate::transfer_identity::read_transfer_identity,
        crate::transfer_identity::make_transfer_identity,
        crate::node_pkcs12::change_node_pkcs12,
        crate::tsig_keys::read_tsig_keys,
        crate::tsig_keys::add_tsig_key,
        crate::tsig_keys::remove_tsig_key,
    ),
    components(schemas(
        crate::node_secrets::NodeSecrets,
        crate::node_secrets::NodeSecretEntry,
        crate::node_secrets::SecretValue,
        crate::node_secrets::SecretChanged,
        crate::node_secrets::SecretReload,
        crate::secrets::SecretList,
        crate::secrets::ListedEntry,
        crate::secrets::ListedSecret,
        crate::secrets::SecretScope,
        crate::secrets::ListedReason,
        crate::secrets::SharedSecretName,
        crate::secrets::SharedSecretValue,
        crate::node_pkcs12::Pkcs12Change,
        crate::node_pkcs12::Pkcs12Changed,
        crate::node_pkcs12::Pkcs12Reload,
        crate::node_secrets::SecretReloadReason,
        crate::transfer_identity::TransferIdentity,
        crate::transfer_identity::MadeTransferIdentity,
        crate::transfer_identity::TransferIdentityAsk,
        crate::tsig_keys::TsigKeyList,
        crate::tsig_keys::TsigKeyEntry,
        crate::tsig_keys::TsigKeyUse,
        crate::tsig_keys::TsigAlgorithmName,
        crate::tsig_keys::NewTsigKey,
        crate::tsig_keys::TsigKeyAdded,
        crate::tsig_keys::TsigKeyRemoved,
        crate::tsig_keys::TsigKeyInUse,
        settings::raw::Server,
        ServerPatch,
        settings::raw::ZoneDefaults,
        settings::raw::Node,
        crate::setting_rules::NodePatch,
        crate::setting_rules::BlockingRead,
        crate::setting_rules::BlockingPatch,
        Health,
        Liveness,
        Failure,
        BlockingHealth,
        EmptySource,
        SourceReport,
        crate::blocking_refresh::RefreshAll,
        crate::blocking_refresh::SourceRun,
        crate::blocking_refresh::SourceRunOutcome,
        SourceCounts,
        Serving,
        LastAttempt,
        Accepting,
        BlockingState,
        SetBlockingState,
        ClientPolicy,
        ClientRow,
        ClientGroup,
        settings::raw::Clients,
        crate::setting_rules::ClientsPatch,
        SignInSettings,
        ClientSecretState,
        settings::raw::SignIn,
        settings::raw::Oidc,
        sign_in_settings::SignInPatch,
        GroupMaps,
        GroupMapOfIssuer,
        GroupMapLine,
        NewGroupMap,
        NewGroupMapLine,
        RevisionRow,
        crate::audit::AuditList,
        crate::audit::AuditEntry,
        crate::audit::AuditRow,
        crate::audit::AuditLedger,
        crate::audit::AuditOutcome,
        crate::difference::Difference,
        crate::difference::FileDifference,
        crate::difference::SettingDifference,
        crate::difference::changes::MadeChange,
        crate::difference::changes::ChangedFile,
        crate::difference::changes::ChangedSetting,
        Applied,
        crate::dry_run::CheckedChange,
        Problem,
        setup_token::SetupState,
        Setup,
        Identity,
        Login,
        TokenRow,
        SessionList,
        SessionRow,
        TokenMaker,
        NewToken,
        Created,
        ProofAlone,
        NewRecoveryCodes,
        FactorOff,
        Enrollment,
        FirstCode,
        FactorTurnedOn,
        Proof,
        ChangedAccount,
        NewGroupMember,
        NewPassword,
        PasswordSet,
        TopKind,
        QuerySource,
        QueryPolicy,
        QuerySort,
        QueryOrder,
        QueryTransport,
        QueryPath,
        QueryStep,
        QueryStepProtocol,
        QueryStepPurpose,
        crate::info::Info,
        crate::catalog::CatalogEntry,
        crate::list_upload::route::ListUploaded,
        crate::list_upload::route::UploadAction,
        crate::list_import::ListImported,
        crate::list_import::ImportInto,
        crate::list_import::export::ExportList,
        crate::list_upload::problem::ListUnusable,
        crate::list_upload::problem::ListShrinks,
        crate::list_upload::problem::UnusableGate,
        crate::list_upload::problem::ListCounts,
        crate::catalog::CatalogTopic,
        crate::catalog::CatalogFormat,
        crate::forwarder_catalog::ForwarderCatalogEntry,
        crate::forwarder_catalog::ForwarderTransportEntries,
        crate::forwarder_catalog::ForwarderTransport,
        crate::forwarder_catalog::ForwarderFilter,
        crate::forwarder_catalog::ForwarderStated,
        crate::search::Search,
        crate::search::SearchRule,
        crate::search::SearchMatch,
        crate::search::SearchBypass,
        crate::search::SearchDecision,
        crate::dns_client::DnsClientQuery,
        crate::dns_client::DnsClientReply,
        crate::dns_client::DnsClientServer,
        crate::dns_client::DnsClientOutcome,
        crate::dns_client::DnsClientAttempt,
        crate::dns_client::DnsClientAttemptOutcome,
        crate::dns_client::DnsClientTransport,
        crate::dns_client::DnsClientMessage,
        crate::dns_client::DnsClientFlags,
        crate::dns_client::DnsClientQuestion,
        crate::dns_client::DnsClientRecord,
        crate::dns_client::DnsClientEdns,
        crate::dns_client::DnsClientExtendedError,
        crate::dns_client::DnsClientOption,
        crate::dns_client::DnsClientCounts,
        crate::dns_client::NotAddableReason,
        crate::cache::CacheView,
        crate::cache::CacheEntry,
        crate::cache::EntryKind,
        crate::cache::ValidationState,
        crate::cache::NameDenied,
        crate::cache::TailoredEntry,
        crate::cache::CutEntry,
        crate::cache::CutServer,
        crate::cache::BelowEntry,
        crate::cache::LabelOrder,
        crate::cache::names::CachedNames,
        crate::cache::names::CachedName,
        crate::cache::names::TypeState,
        crate::cache::names::NameState,
        crate::cache::names::TroubleState,
        crate::cache::CacheTotals,
        crate::cache::AnswerTotals,
        crate::cache::TailoredTotals,
        crate::cache::CutTotals,
        crate::cache::SpanTotals,
        crate::cache::FlushCache,
        crate::cache::CacheFlushed,
        crate::cache::FlushCounts,
        crate::expiry::ZoneExpiryRow,
        crate::expiry::BlockedReason,
        crate::expiry::PassedState,
        crate::expiry::ExpiryHealth,
        crate::expiry::GateWord,
        crate::expiry::ZoneClockHealth,
        crate::expiry::ZoneClockState,
        crate::expiry::HoldEndWord,
        crate::expiry::UnwrittenStep,
        crate::expiry::ExpiryZoneHealth,
        crate::zone_clock_resume::ZoneClockResumed,
        crate::signing_override::OverrideCheckAsked,
        crate::signing_override::OverrideAsked,
        crate::signing_override::OverrideAction,
        crate::signing_override::OverrideShown,
        crate::signing_override::OverrideWayShown,
        crate::signing_override::OverrideDone,
        ZoneState,
        ZoneHealthState,
        crate::signing_health::WithheldName,
        crate::signing_health::SigningClockHealth,
        crate::signing_health::SigningClockState,
        crate::signing_health::KeyChangeCode,
        crate::zone_local_root::LocalRootHealth,
        crate::zone_local_root::NotInUse,
        QueryLogHealth,
        crate::telemetry_health::TelemetryStorage,
        crate::telemetry_health::OffReason,
        crate::telemetry_health::FullReason,
        crate::telemetry_health::EmptiedReason,
        crate::telemetry_health::OldCopyState,
        crate::listener_device_health::ListenSetting,
        crate::listener_device_health::ListenerDeviceState,
        crate::zone_consumer::CatalogHealth,
        crate::zone_consumer::CatalogHealthState,
        crate::zone_consumer::HeldCounts,
        DiscoveryUpgradeKind,
        CertificateHealthState,
        ClockHealthState,
        NegativeTrustAnchorState,
        AttemptState,
        SourceReportState,
        SourceAction,
        BlockingSwitch,
        RevisionOrigin,
        RevisionState,
        AccountRole,
        GroupSources,
        BlockedMode,
        PrivateRelay,
        QueryBlockOrigin,
        QueryKind,
        QueryColumn,
    )),
    info(
        title = "Tadoru",
        version = CONTRACT_VERSION,
        description = "The management API. Every change is a command and every read is what the server is running.",
    ),
    modifiers(
        &AddZones,
        &HowToAuthenticate,
        &TheGuardAnswers,
        &HealthIsEither,
        &RefusalsAreEither,
        &LocalRootFieldIsEither,
        &ReleaseConflictsAreEither,
        &ListFileIsBinary,
        &SettingRules
    ),
    security(("bearer" = []), ("session" = [])),
)]
pub struct ApiDoc;

/// What the document says about credentials, which the derive cannot say by itself.
///
/// Two ways in, and they are not interchangeable: a program sends a bearer token, and a
/// browser sends the session cookie plus the forgery header on every change.
/// A document that names neither describes an API that looks
/// unauthenticated, so a client generator produces calls that cannot work and a reader
/// cannot tell which routes need what. Found by review.
pub struct HowToAuthenticate;

impl utoipa::Modify for HowToAuthenticate {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{
            ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme,
        };

        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "An API token, as `<id>.<secret>`. Shown once, when it is made.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                crate::auth::TCP_COOKIE,
                "A session from `POST /api/session`, as `__Host-tadoru_session` on a TCP door. \
                 The socket names it `tadoru_session`. A request that carries the cookie of its \
                 door more than once gets 400 `two-session-cookies`. Every change also needs \
                 the `x-csrf-token` header, because a browser sends a cookie whether or not \
                 the page meant to.",
            ))),
        );
    }
}

/// The 200 of `/api/health` is the whole `Health` report or `Liveness` alone, which the derive
/// cannot say. `anyOf`, not `oneOf`: a whole report holds `live` too, so it matches both, and
/// `oneOf` would refuse every whole report.
pub struct HealthIsEither;

impl utoipa::Modify for HealthIsEither {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::schema::{AnyOfBuilder, Schema};
        use utoipa::openapi::{Ref, RefOr};
        let Some(RefOr::T(answer)) = openapi
            .paths
            .paths
            .get_mut("/api/health")
            .and_then(|item| item.get.as_mut())
            .and_then(|operation| operation.responses.responses.get_mut("200"))
        else {
            return;
        };
        if let Some(RefOr::T(content)) = answer.content.get_mut("application/json") {
            content.schema = Some(RefOr::T(Schema::AnyOf(
                AnyOfBuilder::new()
                    .item(Ref::from_schema_name("Health"))
                    .item(Ref::from_schema_name("Liveness"))
                    .build(),
            )));
        }
    }
}

/// The number a client checks to know what shape it is talking to.
///
/// The path carries no version, so this field is the whole discriminator. It goes up on a change
/// that breaks a client, and never for a release that does not. The crate version cannot do this
/// job: it moves for every release and it does not move during development, so a client watching it
/// learns both too much and nothing.
///
/// - 2: the entity tag of a read names the revision and its record, `If-Match` takes a list of
///   such tags and a bare revision matches nothing, only the reads of the configuration carry a
///   tag, and a row of `/api/revisions` carries the tag of its revision.
/// - 3: `GET /api/stats/top` answers an object, with the list in `ranks`, where it answered the
///   list alone, and both top lists carry `names_since`.
/// - 4: `POST /api/tokens` needs `password`, the current password of the account, and
///   `PUT /api/accounts/{account}/password` answers 200 with `tokens_ended` in place of 204.
/// - 5: the query log runs on a log of segments. The routes of the log and of the stats answer
///   503 `still-clearing` while a redaction runs and 429 `busy` past their bounds, `behind` is
///   always false, `GET /api/stats/hourly` gains `estimated`, both top lists gain
///   `rounded_to_days`, and `telemetry` of the health gains the health of the flow of the log.
/// - 6: `POST /api/tokens` takes a session alone. A bearer token gets 403 `proof-needed`, even with the
///   right password.
/// - 7: a change that can make somebody an administrator needs a session and the object `proof` with the
///   current password of the caller, or it answers 403 `proof-needed`. `POST /api/tokens` takes the same
///   object in place of `password`. `POST /api/accounts` takes a first password, `PATCH
///   /api/accounts/{account}` takes `disabled`, and an account that is off has `disabled_at`.
///   `POST /api/accounts/{account}/tokens` is new and takes the same object.
/// - 8: a person can turn a second factor on. From then on, `POST /api/session` with the right password and
///   no code answers 401 `code-needed`, and each `proof` of that account needs a `code` too.
pub const CONTRACT_VERSION: &str = "8";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/write_charge_tests.rs"]
mod write_charge_tests;

#[cfg(test)]
#[path = "routes/target_tests.rs"]
mod target_tests;

#[cfg(test)]
#[path = "routes/secret_bodies_tests.rs"]
mod secret_bodies_tests;

#[cfg(all(test, debug_assertions))]
#[path = "routes/shape_tests.rs"]
mod shape_tests;

#[cfg(test)]
pub(crate) mod tests;
