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

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use config::{Command, CommandError, Payload};
use serde::Serialize;
use tadoru_core::{Revision, Role, UnixSeconds};

use crate::guard::{Charge, TheGuardAnswers};
use crate::list_upload::read::ListFileIsBinary;
use crate::list_upload::route::RefusalsAreEither;
use crate::problem::Problem;
use crate::setting_rules::SettingRules;
use crate::settings_file::SettingsFile;
use crate::{ApiState, Blocking, WRITE_TIMEOUT, auth, setup as setup_token};

#[path = "routes/login.rs"]
mod login;
#[path = "routes/query_cursor.rs"]
mod query_cursor;
#[path = "routes/query_filter.rs"]
mod query_filter;
#[path = "routes/query_path.rs"]
mod query_path;
#[path = "routes/vocabulary.rs"]
mod vocabulary;
use login::{ABSENT_VERIFIER, Changed, busy_hashing, failed_login, waiting_to_hash};

pub use query_cursor::{QueryOrder, QuerySort};
pub use query_filter::{QueryPolicy, QuerySource};
pub use query_path::{QueryPath, QueryStep, QueryStepProtocol, QueryStepPurpose};
pub use vocabulary::{
    AccountRole, AttemptState, BlockedMode, BlockingSwitch, CertificateHealthState,
    ClockHealthState, DiscoveryUpgradeKind, GroupSources, NegativeTrustAnchorState, PrivateRelay,
    QueryBlockOrigin, QueryColumn, QueryKind, RevisionOrigin, RevisionState, SourceAction,
    SourceReportState,
};

/// Every route under `/api`.
pub fn router() -> Router<ApiState> {
    let router = Router::new()
        .route("/health", get(health))
        .route("/info", get(crate::info::read))
        .route("/openapi.json", get(openapi))
        .route(
            "/server",
            get(read_server).patch(patch_server).put(replace_server),
        )
        .route("/node", get(read_node).patch(patch_node).put(replace_node))
        .route(
            "/blocking",
            get(read_blocking)
                .patch(patch_blocking)
                .put(replace_blocking),
        )
        .route("/server/check", post(crate::dry_run::check_server))
        .route("/node/check", post(crate::dry_run::check_node))
        .route("/node/secrets", get(crate::node_secrets::read_node_secrets))
        .route(
            "/node/secrets/{name}",
            put(crate::node_secrets::write_node_secret)
                .delete(crate::node_secrets::clear_node_secret),
        )
        .route("/blocking/check", post(crate::dry_run::check_blocking))
        .route("/clients/check", post(crate::dry_run::check_clients))
        .route("/revisions", get(revisions))
        .route("/revisions/{revision}/rollback", post(rollback))
        .route(
            "/revisions/{revision}/difference",
            get(crate::difference::difference),
        )
        .route("/accounts", get(read_accounts).post(create_account))
        .route(
            "/accounts/{account}",
            axum::routing::patch(patch_account).delete(delete_account),
        )
        .route(
            "/accounts/{account}/password",
            axum::routing::put(set_password),
        )
        .route("/accounts/history", get(account_history))
        .route("/setup", get(setup_state).post(setup))
        .route("/session", get(read_session).post(log_in).delete(log_out))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{token}", axum::routing::delete(revoke_token))
        .route(
            "/clients",
            get(clients).patch(patch_clients).put(replace_clients),
        )
        .route("/queries", get(queries))
        .route("/queries/redact", post(redact))
        .route("/blocking/catalog", get(crate::catalog::read_catalog))
        .route(
            "/forwarders/catalog",
            get(crate::forwarder_catalog::read_forwarder_catalog),
        )
        .route("/blocking/sources", get(blocking_sources))
        .route(
            "/blocking/sources/{id}/refresh",
            post(refresh_blocklist_source),
        )
        .route(
            "/blocking/sources/{id}/accept",
            post(accept_blocklist_source),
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
            get(blocking_state).put(set_blocking_state),
        )
        .route("/stats/hourly", get(hourly))
        .route("/stats/top", get(top))
        .route("/stats/top-blocked", get(top_blocked))
        .route("/stats/latency", get(latency))
        .route("/logs", get(crate::logs::route::logs))
        .route("/blocking/search", get(crate::search::search))
        // The import and the export of the operator's own entries.
        .route("/blocking/import", post(crate::list_import::import_entries))
        .route(
            "/blocking/export",
            get(crate::list_import::export::export_entries),
        )
        .route("/cache", get(crate::cache::browse))
        .route("/cache/flush", post(crate::cache::flush))
        .route("/dns-client", post(crate::dns_client::route::ask_server))
        .route(
            "/zones",
            get(crate::zones::list).post(crate::zone_changes::create),
        )
        .route(
            "/zones/{id}",
            get(crate::zones::one)
                .patch(crate::zone_changes::patch)
                .delete(crate::zone_changes::delete),
        )
        .route(
            "/zones/{id}/records",
            get(crate::zones::records).post(crate::zone_records::change),
        )
        .route(
            "/zones/{id}/records/import",
            post(crate::zone_records::import::merge),
        )
        .route("/zones/{id}/export", get(crate::zones::export))
        // One master file, which no other route takes.
        .route(
            "/zones/{id}/import",
            put(crate::zone_import::import)
                .layer(axum::extract::DefaultBodyLimit::max(crate::IMPORT_BODY)),
        )
        .route("/zones/{id}/freeze", post(crate::zone_freeze::freeze))
        .route("/zones/{id}/thaw", post(crate::zone_freeze::thaw))
        .route(
            "/zones/{id}/checkpoint",
            post(crate::zone_checkpoint::checkpoint),
        )
        .route("/zone-clock/resume", post(crate::zone_clock_resume::resume));
    // A probe that answers the door of its request, so a test of the real router can see it.
    #[cfg(test)]
    let router = router.route("/door", get(tests::the_door));
    router
}

/// What the paths are, for the test that asserts the schema covers them.
pub const PATHS: &[&str] = &[
    "/api/health",
    "/api/info",
    "/api/openapi.json",
    "/api/server",
    "/api/node",
    "/api/server/check",
    "/api/node/check",
    "/api/node/secrets",
    "/api/node/secrets/{name}",
    "/api/blocking",
    "/api/blocking/check",
    "/api/accounts",
    "/api/accounts/{account}",
    "/api/accounts/{account}/password",
    "/api/accounts/history",
    "/api/revisions",
    "/api/revisions/{revision}/rollback",
    "/api/revisions/{revision}/difference",
    "/api/setup",
    "/api/session",
    "/api/tokens",
    "/api/tokens/{token}",
    "/api/clients",
    "/api/clients/check",
    "/api/queries",
    "/api/queries/redact",
    "/api/stats/hourly",
    "/api/stats/top",
    "/api/stats/top-blocked",
    "/api/stats/latency",
    "/api/logs",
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
    "/api/cache/flush",
    "/api/dns-client",
    "/api/zones",
    "/api/zones/{id}",
    "/api/zones/{id}/records",
    "/api/zones/{id}/records/import",
    "/api/zones/{id}/export",
    "/api/zones/{id}/import",
    "/api/zones/{id}/freeze",
    "/api/zones/{id}/thaw",
    "/api/zones/{id}/checkpoint",
    "/api/zone-clock/resume",
];

/// Whether the server is answering, and what it is answering with.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Health {
    /// Always `true` in a response: a server that cannot answer this does not
    /// answer at all, which is the only honest liveness check.
    pub live: bool,
    /// The generation the query path is using.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// Each entry of `listen`, as `node.toml` writes it back: the address with its port, and `@`
    /// with the device after them for an entry that names one, such as `"192.0.2.1:53@eth0"`.
    pub listen: Vec<String>,
    /// How many upstreams are configured.
    pub upstreams: usize,
    /// The newest change that was refused, when there is one.
    ///
    /// A monitoring system asks this: something tried to change the
    /// configuration and the server would not have it. Without it, a refusal
    /// lives only in a log line nobody is reading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failure: Option<Failure>,
    /// What the lists are doing, where this build keeps them current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking: Option<BlockingHealth>,
    /// The switch and the setting `enabled` of `blocking.toml`, while blocking is not in force,
    /// and absent while it is. Blocking is not in force while the switch is off or the setting is
    /// false, and `state` and `enabled` say which.
    ///
    /// The same reason as `last_failure`: a dashboard alerts on this appearing rather than on
    /// reading its value, so the common case, blocking in force, says nothing about it at all.
    /// It does not depend on `blocking`, which is absent where no task keeps the lists current.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_disabled: Option<BlockingState>,
    /// What DNSSEC validation is doing, where it is on.
    /// Absent where no route validates, and before
    /// the first probe of a start finishes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<DnssecHealth>,
    /// How far the server trusts the wall clock for DNSSEC.
    /// Present on every running server, in
    /// every state, whether or not anything validates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clock: Option<ClockHealth>,
    /// Each certificate that the encrypted listeners serve, or wait for.
    /// Absent where `node.toml` names no
    /// certificate files and no ACME names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertificateHealth>,
    /// The encrypted endpoints this node names to a client that asks plain DNS for
    /// `_dns.resolver.arpa`, and why it names none where it does not.
    /// Absent where
    /// `node.toml` names no `tls_server_name`, turns `advertise_encrypted` off, or names no
    /// address in `tls_listen`, `https_listen`, `quic_listen` or `http3_listen`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DiscoveryHealth>,
    /// Each zone that takes no dynamic update as its journal says, with the reason, and each zone
    /// turned off. A zone turned off answers no name, a stopped zone answers SERVFAIL for every
    /// name in it, a zone at its files answers from its files, and the answers of an unsettled zone
    /// can hold an update that did not finish. A frozen zone answers as before until its thaw, and
    /// carries a note where it has been frozen for more than a day. None of them takes a dynamic
    /// update. Absent where every zone takes updates.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ZoneHealth>,
    /// What blocks the removal of records at their expiry times: the zone clock and the clock
    /// gate once, and each zone whose last sweep a check refused or that failed. Absent where
    /// nothing blocks, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub expiry: Option<crate::expiry::ExpiryHealth>,
    /// Each secret of the node that is unreadable, not absent, with the word of why. No setting reads
    /// a secret of the node yet. Fix the owner or the mode of the file, or remove it. Absent where
    /// every secret is set or not set, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretHealth>,
    /// Each served listener with a device whose sockets do not all hold the index of the device
    /// of the name of its entry, as the server last read them, every 10 seconds.
    /// It lists the faults that a read saw, not
    /// every listener. A socket on an index that no device has takes no query. A restart binds the
    /// device of the name, once a device has it.
    /// It gives the kernel index of the device of the sockets, the index of the device that has
    /// the name now, and the new name of a renamed device. Absent where every socket holds the
    /// device of its name, on a system that is not Linux, and on the answer that needs no
    /// credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub listener_devices: Vec<crate::listener_device_health::ListenerDeviceHealth>,
    /// The state of the query log: `opening` while the database opens, `ready` once it is open,
    /// and `off` when it did not open or this build has no query log.
    /// The server answers DNS in all three. A write that
    /// fails after `ready` shows as lost rows in the server log, not in this field.
    pub query_log: QueryLogHealth,
    /// Where the query log is asked to run and where it runs, and why it is off, full,
    /// unmeasured, started empty or beside an old copy.
    /// Absent on the answer that needs no credential, and where this build has no query log.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub telemetry: Option<crate::telemetry_health::TelemetryHealth>,
}

/// A secret of the node that is unreadable. It holds a name and a word of closed sets, and nothing
/// of the file: no value, path, mode or user.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SecretHealth {
    /// The name of the secret.
    pub name: SecretName,
    /// Why it is unreadable.
    pub reason: SecretHealthReason,
}

/// A secret of the node, by its name. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretName {
    /// The password of the PKCS #12 file that `tls_pkcs12_file` names.
    TlsPkcs12Password,
    /// The password of the user of the outbound proxy.
    OutboundProxyPassword,
}

impl From<tadoru_core::NodeSecret> for SecretName {
    fn from(secret: tadoru_core::NodeSecret) -> Self {
        match secret {
            tadoru_core::NodeSecret::TlsPkcs12Password => Self::TlsPkcs12Password,
            tadoru_core::NodeSecret::OutboundProxyPassword => Self::OutboundProxyPassword,
        }
    }
}

/// Why a secret of the node is unreadable. The words that start with `directory_` are about
/// `secrets/` or `secrets/node/` under the state root, and then every secret has the same word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretHealthReason {
    /// The file is a symbolic link.
    Link,
    /// The file is not a regular file.
    NotAFile,
    /// Another user than the one that runs the server owns the file.
    WrongOwner,
    /// The mode of the file is not 0600.
    WrongMode,
    /// The file is empty.
    Empty,
    /// The file is larger than 1024 bytes.
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The file holds a NUL or a line break.
    BadCharacter,
    /// The file does not open or read.
    Unread,
    /// A directory of the secrets is a symbolic link.
    DirectoryLink,
    /// A directory of the secrets is not a directory.
    DirectoryNotADirectory,
    /// Another user than the one that runs the server owns a directory of the secrets.
    DirectoryWrongOwner,
    /// The mode of a directory of the secrets is not 0700.
    DirectoryWrongMode,
    /// A directory of the secrets does not open.
    DirectoryUnread,
    /// The last change of the secret did not end in a known state. The next change reads the disk
    /// again.
    Unsettled,
}

impl From<tadoru_core::SecretFault> for SecretHealthReason {
    fn from(fault: tadoru_core::SecretFault) -> Self {
        use tadoru_core::SecretFault;
        match fault {
            SecretFault::Link => Self::Link,
            SecretFault::NotAFile => Self::NotAFile,
            SecretFault::WrongOwner => Self::WrongOwner,
            SecretFault::WrongMode => Self::WrongMode,
            SecretFault::Empty => Self::Empty,
            SecretFault::TooLarge => Self::TooLarge,
            SecretFault::NotUtf8 => Self::NotUtf8,
            SecretFault::BadCharacter => Self::BadCharacter,
            SecretFault::Unread => Self::Unread,
            SecretFault::DirectoryLink => Self::DirectoryLink,
            SecretFault::DirectoryNotADirectory => Self::DirectoryNotADirectory,
            SecretFault::DirectoryWrongOwner => Self::DirectoryWrongOwner,
            SecretFault::DirectoryWrongMode => Self::DirectoryWrongMode,
            SecretFault::DirectoryUnread => Self::DirectoryUnread,
            SecretFault::Unsettled => Self::Unsettled,
        }
    }
}

/// Where the query log is, as the health report says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryLogHealth {
    /// The writer opens the database or brings it up to date. Rows wait in memory, and the
    /// routes of the log answer 503 `query-log-starting`.
    Opening,
    /// The database is open and the routes of the log answer. A later write that fails does not
    /// change this.
    Ready,
    /// No row is written and the routes of the log answer 503 `unavailable`: the database did not
    /// open, or this build has no query log.
    Off,
}

impl QueryLogHealth {
    /// The state of a store, where there is one. `Failed` and no store are both `off`.
    fn of(lifecycle: Option<query_log::Lifecycle>) -> Self {
        match lifecycle {
            Some(query_log::Lifecycle::Opening) => Self::Opening,
            Some(query_log::Lifecycle::Ready) => Self::Ready,
            Some(query_log::Lifecycle::Failed) | None => Self::Off,
        }
    }
}

/// A zone that takes no dynamic update as its journal says, or a zone that `zone.toml` turns off.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneHealth {
    /// The id of the zone, the name of its directory under `zones/`.
    pub zone: String,
    /// What the zone answers, and why it takes no update: its journal, `zone.toml` that turns it
    /// off, or a freeze.
    pub state: ZoneHealthState,
    /// Why, in plain words.
    pub reason: String,
    /// What to look at, for a zone frozen for more than a day: a freeze that was forgotten refuses
    /// every dynamic update of the zone, such as those of a DHCP server, with no other sign. A zone
    /// in another state that is frozen too carries it in that entry. The time of the freeze is on
    /// `GET /api/zones`, which needs a credential, as `frozen_since`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a zone that takes no dynamic update as its journal says answers, and why, or a zone that
/// `zone.toml` turns off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneState {
    /// No name: `zone.toml` turns the zone off, and a name of it goes to the zone above it, a
    /// forward, a zone that this server holds itself, or the upstream.
    Off,
    /// SERVFAIL for every name in the zone: its files are known to be behind its journal.
    Stopped,
    /// Its files, as they are: nothing says which updates of its journal they hold, or a change of
    /// the configuration served the files after an update.
    AtFiles,
    /// An append to its journal, or the publish after it, did not finish. The answers can hold that
    /// update or not, and come from the files once a later change of the configuration served the
    /// files.
    Unsettled,
}

/// What a zone of the health report answers, and why it takes no update: the states that
/// `serving` of a zone row gives, and a freeze. It is a type of its own, because `serving` never
/// says `frozen`: a zone row says that in its `state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ZoneHealthState {
    /// No name: `zone.toml` turns the zone off, and a name of it goes to the zone above it, a
    /// forward, a zone that this server holds itself, or the upstream.
    Off,
    /// SERVFAIL for every name in the zone: its files are known to be behind its journal.
    Stopped,
    /// Its files, as they are: nothing says which updates of its journal they hold, or a change of
    /// the configuration served the files after an update.
    AtFiles,
    /// An append to its journal, or the publish after it, did not finish. The answers can hold that
    /// update or not, and come from the files once a later change of the configuration served the
    /// files.
    Unsettled,
    /// As before: a freeze stands, so the operator can edit its files, and it takes no update
    /// until its thaw.
    Frozen,
}

/// The `zones` list of the health answer, in the order given.
fn zone_health<I: ToString>(
    statuses: Vec<(I, config::ZoneState, std::sync::Arc<str>)>,
) -> Vec<ZoneHealth> {
    statuses
        .into_iter()
        .map(|(zone, status, reason)| ZoneHealth {
            zone: zone.to_string(),
            state: match status {
                config::ZoneState::Off => ZoneHealthState::Off,
                config::ZoneState::Stopped => ZoneHealthState::Stopped,
                config::ZoneState::AtFiles => ZoneHealthState::AtFiles,
                config::ZoneState::Unsettled => ZoneHealthState::Unsettled,
            },
            reason: reason.to_string(),
            note: None,
        })
        .collect()
}

/// How long a zone can stay frozen before the health report notes it.
const FROZEN_LONG: u64 = 24 * 60 * 60;

/// `listed` with each zone of an operator in `zones` that a freeze holds: an entry `frozen` of its
/// own, after those of `listed`, in the order of the zones, or the entry that `listed` gives it in
/// another state. Either carries a note where the zone has been frozen for more than
/// [`FROZEN_LONG`] at the time `now`, in seconds since the Unix epoch. A freeze whose time is
/// before `floor`, the time that the build of this server cannot come before, was written under a
/// clock that was wrong, so its age says nothing and it carries no note. The entry names no serial
/// and no time, because this route needs no credential.
fn with_frozen(
    zones: &zone::Zones,
    mut listed: Vec<ZoneHealth>,
    now: u64,
    floor: Option<u64>,
) -> Vec<ZoneHealth> {
    let note = |since: u64| {
        (floor.is_none_or(|floor| since >= floor) && now.saturating_sub(since) > FROZEN_LONG).then(
            || {
                String::from(
                    "frozen for more than a day: a freeze that was forgotten refuses every dynamic \
                     update of the zone, such as those of a DHCP server. Thaw it",
                )
            },
        )
    };
    let mut frozen = Vec::new();
    for zone in zones.iter() {
        if zone.origin() != zone::Origin::Operator {
            continue;
        }
        let Some(freeze) = zone.frozen() else {
            continue;
        };
        match listed
            .iter_mut()
            .find(|entry| entry.zone == zone.id().as_str())
        {
            Some(entry) => entry.note = note(freeze.since),
            None => frozen.push(ZoneHealth {
                zone: zone.id().to_string(),
                state: ZoneHealthState::Frozen,
                reason: String::from("frozen, so it takes no update until its thaw"),
                note: note(freeze.since),
            }),
        }
    }
    listed.extend(frozen);
    listed
}

/// What a client that asks for the encrypted endpoints of this node is told.
///
/// The answer names the encrypted listeners on one plain address: the one address that the local
/// zones of the node give `tls_server_name`. A dashboard alerts on `ok` going false.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DiscoveryHealth {
    /// Whether `problems` is empty and a certificate serves. The answer names no listener while
    /// no certificate serves, such as before the first ACME order finishes.
    pub ok: bool,
    /// `tls_server_name`.
    pub name: String,
    /// The addresses that the local zones of this node give the name.
    pub local_answer: Vec<String>,
    /// The plain address whose encrypted listeners the answer names. Empty where the answer names
    /// none.
    pub sets: Vec<String>,
    /// Why an address, a listener or the whole answer is not named, one sentence each. Absent
    /// where every encrypted listener on a plain address is named.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
    /// What the certificate that serves gives a client that moves. Absent while no certificate
    /// serves. None of it changes `ok`: a certificate that holds the address and not the name is
    /// correct for a client that found the server by its address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<DiscoveryCertificate>,
}

/// The three parts of the certificate report of discovery.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DiscoveryCertificate {
    /// Whether the certificate holds `name`, which a client set up with the name by hand checks.
    pub valid_for_name: bool,
    /// Each plain address with encrypted listeners beside it, and whether the local zones give
    /// `name` that address.
    pub answered: Vec<DiscoveryAnswered>,
    /// Each plain address, and what a client that asks there can do: `verified` where the answer
    /// names the encrypted listeners at the address and the certificate holds the address,
    /// `opportunistic` where the answer names a DoT or DoQ listener there and the certificate does
    /// not hold the address, and `none` otherwise. DoH has no opportunistic profile. A public certificate
    /// on a private address reads `opportunistic`, which is the common case at home.
    pub addresses: Vec<DiscoveryUpgrade>,
}

/// One plain address with encrypted listeners, and whether the local zones give the name it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DiscoveryAnswered {
    pub address: String,
    pub answers: bool,
}

/// One plain address, and what a client that found the server by it can do.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DiscoveryUpgrade {
    pub address: String,
    /// `verified`, `opportunistic` or `none`.
    pub upgrade: DiscoveryUpgradeKind,
}

/// One certificate that the encrypted listeners serve, or wait for.
///
/// The server looks at the metadata of the files every 30 seconds and reads them where it moved, so
/// a certificate that certbot renews reaches the listeners within about a minute, without a
/// revision. A certificate from ACME is ordered and renewed by the server, and so is one that the
/// server makes with `tls_self_signed`, which carries its fingerprints. A dashboard alerts on `ok`
/// going false.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CertificateHealth {
    /// Whether `state` is `ok`.
    pub ok: bool,
    /// `ok`; `expires_soon`, inside 14 days for files and for a certificate that the server made,
    /// and inside a sixth of the lifetime for ACME;
    /// `reload_failed` where the last read of the files was refused; `renewal_failing`
    /// where the last ACME order failed, or where the server could not make, store or serve the
    /// certificate of `tls_self_signed`, or cannot renew it before the clock is trusted, before or
    /// after its first certificate; `waiting_for_acme` before the first ACME certificate;
    /// `waiting_for_files` before the first read of a PKCS #12 file, where no read was refused
    /// yet, a problem like `waiting_for_acme`, because every handshake fails until then; or
    /// `expired`. Where two hold, the word is the first of `expired`, `reload_failed` or
    /// `renewal_failing`, and `expires_soon`. Before the first certificate, a refusal reads
    /// `reload_failed` and a failed order `renewal_failing`, with no `expires_at`.
    pub state: CertificateHealthState,
    /// The certificate file that `node.toml` names, `pki/acme/current` for ACME, or
    /// `pki/self-signed/current` for the certificate that the server makes.
    pub file: String,
    /// When the certificate that serves now expires, in seconds since the Unix epoch. Absent
    /// while the server waits for its first certificate, from ACME or from a PKCS #12 file.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub expires_at: Option<UnixSeconds>,
    /// Why the last read of the files was refused, or why the last ACME order failed. A
    /// refusal of the authority names the step and a category: the problem type where RFC 8555
    /// names it, the HTTP status where the answer held no problem document, or "a problem that
    /// this server does not know". It never holds the detail text of the authority. A failure on
    /// the way, such as an authority that does not answer, names that. The certificate before it
    /// keeps serving, where one served. Absent where the last attempt worked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The fingerprints of the certificate that the server makes with `tls_self_signed`, once one
    /// serves. Absent for the other sources. Compare them with what a browser or a client shows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprints: Option<CertificateFingerprints>,
}

/// The two SHA-256 fingerprints of a certificate that the server made. A renewal keeps the key, so
/// `public_key_sha256` stays and `certificate_sha256` changes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CertificateFingerprints {
    /// SHA-256 over the DER of the leaf, as pairs of uppercase hexadecimal digits split by colons,
    /// the form in which a browser shows it.
    pub certificate_sha256: String,
    /// SHA-256 over the `SubjectPublicKeyInfo` of the leaf, in padded standard base64, the form of
    /// a pin of the key (RFC 7469 section 2.4).
    pub public_key_sha256: String,
}

impl From<&tadoru_core::Fingerprints> for CertificateFingerprints {
    fn from(fingerprints: &tadoru_core::Fingerprints) -> Self {
        use base64::Engine as _;
        Self {
            certificate_sha256: fingerprints
                .certificate
                .iter()
                .map(|octet| format!("{octet:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
            public_key_sha256: base64::engine::general_purpose::STANDARD
                .encode(fingerprints.public_key),
        }
    }
}

/// How far the server trusts the wall clock.
///
/// A signature is judged against the time, and a board with no clock battery starts in 1970. So
/// until a time client sets the clock, the names of the time servers answer without validation, and
/// the other signed names can fail on their times. This object says which of those holds.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClockHealth {
    /// `wrong`, `unconfirmed`, `synchronized` or `assumed`. `wrong` is a clock earlier than this
    /// build. `unconfirmed` is a start with no time client yet, inside the grace window.
    /// `synchronized` is a time client that set the clock. `assumed` is a window that ended with
    /// no time client, where the clock is used as it reads.
    pub state: ClockHealthState,
    /// Whether the grace names answer without validation, which is `wrong` and `unconfirmed`.
    pub grace: bool,
    /// Whether the file that says a time client set the clock was seen. `true` beside `wrong` says
    /// that a time client and this build disagree about the time.
    pub witnessed: bool,
    /// The clock this server reads, in seconds since the Unix epoch.
    #[schema(value_type = u64)]
    pub now: UnixSeconds,
    /// The time this build cannot come before, in seconds since the Unix epoch.
    #[schema(value_type = u64)]
    pub floor: UnixSeconds,
    /// The seconds left in the grace window. Present only under `unconfirmed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grace_left: Option<u64>,
    /// The answers a grace name got without validation, since the start.
    pub graced: u64,
    /// The SERVFAILs the clock caused, since the start. Under `assumed` this counts the answers
    /// whose signatures failed on their times, so a count that grows says the clock is wrong.
    pub refused: u64,
}

/// What DNSSEC validation is doing.
///
/// A dashboard alerts on `ok` going false. One route that strips the signatures breaks every signed
/// name under it, and this server does not turn validation off by itself.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DnssecHealth {
    /// Whether every route that validates answered the probe with the signatures, and the root
    /// keys are ok where `anchors` is present.
    pub ok: bool,
    /// The routes that answered the root's keys with no signature over them, by the suffix of a
    /// `[[forward]]` or `upstreams` for the ordinary route. Absent where no route did.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signatures_stripped: Vec<String>,
    /// The routes that brought no key back, named the same way. Nothing is known about these, and a
    /// route that drops the probe is not a route that passed it. Absent where every route answered.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub no_answer: Vec<String>,
    /// Each `[[negative_trust_anchor]]` of the running configuration, in the order of the file, and
    /// where it stands. Absent where the file holds none. An entry does not change `ok`, because an
    /// operator wrote it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub negative_trust_anchors: Vec<NegativeTrustAnchorHealth>,
    /// The root keys that validation starts from, and how their refresh goes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchors: Option<AnchorsHealth>,
}

/// The root keys this server trusts, and the refresh that keeps them current (RFC 5011).
///
/// The server asks the root for its keys about once a day, and takes a new key only after it has
/// seen the key for 30 days.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AnchorsHealth {
    /// Whether validation has a root key to start from. A key is trusted, the time is not past
    /// `stale_at`, and the clock is not `wrong`. The server does not refresh the keys under a wrong
    /// clock, and that clock cannot tell that they are stale. `false` makes every signed name fail,
    /// now or soon.
    pub ok: bool,
    /// The key tags of the root keys this server trusts. Empty where it trusts none.
    pub trusted: Vec<u16>,
    /// Each new root key that waits out its 30 days. Absent where none waits.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingKeyHealth>,
    /// Whether the last trusted root key revoked itself. Only a new build or a deleted
    /// `trust-anchors.toml` then gives the server a key again. Absent where it did not.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
    /// When the last refresh that worked ended, in seconds since the Unix epoch. Absent before
    /// the first.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub last_success: Option<UnixSeconds>,
    /// When `ok` goes false if no refresh works before it, in seconds since the Unix epoch. It is
    /// three refresh intervals after `last_success`, or after the start where there is no success
    /// yet. A new install is then not red before its first refresh.
    #[schema(value_type = u64)]
    pub stale_at: UnixSeconds,
    /// Why the last refresh failed. Absent where it worked, and before the first. The server
    /// tries again later, and keeps the keys it trusts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Whether the start found `trust-anchors.toml` damaged. It renamed the file to
    /// `trust-anchors.toml.damaged` and started from the keys built into the server. Absent where
    /// the file was sound. It stays until the next start.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub damaged: bool,
}

/// One new root key that waits out its 30 days.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PendingKeyHealth {
    /// The key tag.
    pub tag: u16,
    /// The earliest time the key becomes trusted, in seconds since the Unix epoch. The first
    /// refresh that works after it makes the key trusted. A stop of the server longer than one
    /// refresh interval moves it later, because the server counts one interval of a stop at the
    /// most.
    #[schema(value_type = u64)]
    pub trusted_from: UnixSeconds,
}

/// One negative trust anchor: a suffix taken out of DNSSEC validation until a time.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NegativeTrustAnchorHealth {
    /// The suffix, as a name that ends in a dot.
    pub suffix: String,
    /// When the entry ends, in seconds since the Unix epoch.
    #[schema(value_type = u64)]
    pub until: UnixSeconds,
    /// `waiting`, `active`, `lifted` or `expired`. `active` is an entry that takes its suffix out
    /// of validation now. `waiting` is an entry before its `until` that no probe lifted, while the
    /// clock is not trusted, so it does not act yet. `lifted` is an entry that a probe ended before
    /// its `until`, because its names validate again. A lift stays while the clock is not trusted.
    /// `expired` is an entry past its `until`, which does nothing.
    pub state: NegativeTrustAnchorState,
    /// The reason the file gives. Absent where it gives none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Whether every list this server was told to block from is blocking.
///
/// A dashboard showing green while nothing is blocked is a dashboard hiding a failure of blocking,
/// so a source serving no rules makes this not ok.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BlockingHealth {
    /// Whether every configured source is serving rules.
    pub ok: bool,
    /// How many sources the running configuration names.
    pub sources: usize,
    /// How many of them are serving rules right now.
    pub serving: usize,
    /// The sources that are serving nothing, with what the last pass over each of them said.
    ///
    /// Empty where every source is serving. A start that has not finished its first pass has every
    /// source in here, which is the honest answer for those few seconds.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub empty: Vec<EmptySource>,
}

/// One source that is serving nothing, and why.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmptySource {
    /// The id the configuration gave it.
    pub id: String,
    /// What the last pass over it ended as: `read`, `unchanged`, `recompiled`, `refused`,
    /// `unreachable` or `failed`. Absent where no pass has run under the settings this source names
    /// now, which is a source somebody just added and one whose settings just changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub state: Option<AttemptState>,
    /// Why: a gate's refusal with its numbers, or what could not be reached. What could not be
    /// reached is the text, with addresses and ports, for an admin and for a caller on the socket
    /// with no credential, and the words of its kind, with no address, for every other caller.
    /// Absent where the last pass worked, which is a source that holds nothing to serve.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Why the last pass reached no body, by kind, for every role, as `LastAttempt.unreached` of
    /// `GET /api/blocking/sources` gives it: the same 11 words. Absent where the list has no failed
    /// attempt with a kind, which is a list the last pass read, one a gate refused, a list nobody has
    /// read yet, and a record of a build before the kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub unreached: Option<UnreachedKind>,
}

/// A change the server refused.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Failure {
    /// The revision the refused change asked for. The number is spent: a refusal is
    /// in the history like anything else.
    #[schema(value_type = u64)]
    pub revision: Revision,
    /// Why it was refused, in the words the caller was given.
    pub problem: String,
    /// When it was refused, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
}

/// The open answer of `/api/health` on a TCP door, to a caller with no credential.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Liveness {
    /// Always `true`: a server that cannot answer this does not answer at all.
    pub live: bool,
}

/// Liveness, and what is running.
///
/// Open: no credentials, because a monitoring system has to be able to ask whether the
/// server is up. On a TCP door, a caller with no credential gets `Liveness` alone, and the
/// whole report needs a credential of any role. A credential that proves nobody is 401 there,
/// and a dead session cookie is cleared, so a monitor with a revoked token fails loudly. The
/// socket answers the whole report to every caller.
#[utoipa::path(
    get,
    path = "/api/health",
    tag = "health",
    security(),
    responses(
        (status = 401, body = Problem, content_type = "application/problem+json", description = "On a TCP door, a credential that proves no caller. A dead session cookie is cleared with `Max-Age=0`"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "On a TCP door, too many failed attempts with this credential, or too many attempts at once"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "On a TCP door, a credential whose read of the accounts did not end within 3 seconds (`accounts-busy`). The cookie is not cleared"),
        (status = 200, body = Health, description = "The server is answering: the whole report, or `Liveness` alone on a TCP door with no credential", example = json!({"live": true, "revision": 4, "listen": ["127.0.0.1:5300"], "upstreams": 2, "last_failure": {"revision": 3, "problem": "server.toml, setting max_retries: 20 is outside 0 to 10", "at": 1789137416}, "blocking": {"ok": false, "sources": 2, "serving": 1, "empty": [{"id": "hagezi-pro", "state": "refused", "problem": "it holds 3 block rules, and the fewest this source is allowed is 100"}]}, "dnssec": {"ok": true, "negative_trust_anchors": [{"suffix": "broken.example.", "until": 1789223816, "state": "active", "note": "ticket 7"}], "anchors": {"ok": true, "trusted": [20326, 38696], "last_success": 1789130000, "stale_at": 1789389200}}, "clock": {"state": "unconfirmed", "grace": true, "witnessed": false, "now": 1789137416, "floor": 1788998400, "grace_left": 540, "graced": 3, "refused": 0}, "certificates": [{"ok": false, "state": "expires_soon", "file": "/etc/letsencrypt/live/dns.example.net/fullchain.pem", "expires_at": 1789900000}]}))),
)]
async fn health(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    crate::guard::Client(address): crate::guard::Client,
    local: auth::FromSocket,
    headers: HeaderMap,
) -> axum::response::Response {
    // What the caller reads of a failure of a list: on the
    // socket the whole report goes to every caller, and the text of a failure to a caller that sent
    // no credential and whom the kernel names, or to an admin that a credential proves.
    let mut sees = Sees::Coarse;
    if door == crate::Door::Socket {
        sees = match auth::presented(&headers) {
            false if local.0.is_some() => Sees::Full,
            false => Sees::Coarse,
            true => auth::prove(&state, &headers, address, now_seconds, auth::Changes::No)
                .await
                .map_or(Sees::Coarse, |(caller, _)| Sees::of(&caller)),
        };
    }
    if door != crate::Door::Socket {
        if !auth::presented(&headers) {
            return Json(Liveness { live: true }).into_response();
        }
        // The failures of a credential that health reads count under the client of the door too.
        let read = auth::prove(&state, &headers, address, now_seconds, auth::Changes::No)
            .await
            .map(|(caller, _)| caller);
        if let Ok(caller) = &read {
            sees = Sees::of(caller);
        }
        if let Err(problem) = read {
            let status = problem.status;
            let mut answer = problem.into_response();
            // The cookie goes only where it is what proved nobody: a 401, and no bearer token in
            // front of it. A live session beside a wrong token, a 429 or an error of the store
            // proves nothing about the session. Found by review.
            if status == StatusCode::UNAUTHORIZED.as_u16()
                && auth::judged_by_session(&headers)
                && let Ok(cleared) =
                    axum::http::HeaderValue::from_str(&auth::session_cookie(door, "", 0))
            {
                answer.headers_mut().insert(header::SET_COOKIE, cleared);
            }
            return answer;
        }
    }
    let snapshot = state.live.snapshot();

    // On a blocking thread, because SQLite is synchronous. One row, found by an
    // index, so a monitoring system polling this costs almost nothing.
    let config = std::sync::Arc::clone(&state.config);
    let refused = tokio::task::spawn_blocking(move || config.last_failure()).await;
    let last_failure = match refused {
        Ok(Ok(Some(row))) => row
            .problem
            .zip(row.revision)
            .map(|(problem, revision)| Failure {
                revision: Revision::new(revision),
                problem,
                at: UnixSeconds::new(row.finished_at.unwrap_or(row.received_at)),
            }),
        Ok(Ok(None)) => None,
        // A history that cannot be read is not a server that cannot answer. The
        // liveness answer is the point of this endpoint, so it still answers,
        // and the log carries the reason.
        Ok(Err(error)) => {
            tracing::warn!(%error, "could not read the last refusal for /health");
            None
        }
        Err(error) => {
            tracing::warn!(error = %crate::problem::ended(&error), "the read of the last refusal did not finish");
            None
        }
    };

    // On a blocking thread too: the zones read the record of the revision from the disk.
    let config = std::sync::Arc::clone(&state.config);
    let served = std::sync::Arc::clone(&snapshot);
    let zones = match tokio::task::spawn_blocking(move || config.zone_states(&served)).await {
        Ok(states) => zone_health(states),
        Err(error) => {
            tracing::warn!(error = %crate::problem::ended(&error), "the read of the zones for /health did not finish");
            Vec::new()
        }
    };

    // One reading of each clock for the whole answer, so the state of an entry and the `clock`
    // object never disagree about the time.
    let (wall, instant) = (std::time::SystemTime::now(), std::time::Instant::now());
    let seconds = |at: std::time::SystemTime| {
        at.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs())
    };
    let floor = state
        .clock
        .as_ref()
        .map(|gate| seconds(gate.report(wall, instant).floor));
    let zones = with_frozen(&snapshot.zones, zones, seconds(wall), floor);
    // The state of the query log and its reports in one read, so `query_log` and `telemetry`
    // never disagree.
    let reports = state
        .queries
        .as_deref()
        .map(query_log::TelemetryStore::reports);
    Json(Health {
        live: true,
        revision: Revision::new(snapshot.revision),
        listen: snapshot
            .node
            .listen()
            .iter()
            .map(ToString::to_string)
            .collect(),
        upstreams: snapshot.server.forwarders().len(),
        query_log: QueryLogHealth::of(reports.as_ref().map(|reports| reports.lifecycle)),
        telemetry: reports
            .as_ref()
            .map(|reports| crate::telemetry_health::TelemetryHealth::of(&snapshot.node, reports)),
        last_failure,
        blocking: state
            .blocking
            .as_ref()
            .map(|blocking| blocking_health(blocking, snapshot.blocking.sources(), sees)),
        dnssec: state
            .signatures
            .as_ref()
            .and_then(|found| found.report())
            .map(|report| {
                let clock = state
                    .clock
                    .as_ref()
                    .map_or(tadoru_core::Clock::Assumed, |gate| {
                        gate.clock(wall, instant)
                    });
                let anchors = state
                    .anchors
                    .as_ref()
                    .map(|published| anchors_health(&published.load(), wall, clock));
                DnssecHealth {
                    ok: report.ok() && anchors.as_ref().is_none_or(|anchors| anchors.ok),
                    signatures_stripped: report.stripping,
                    no_answer: report.no_answer,
                    negative_trust_anchors: negative_health(
                        snapshot.server.negative_anchors(),
                        wall,
                        clock,
                        &state.lifted.load(),
                    ),
                    anchors,
                }
            }),
        clock: state
            .clock
            .as_ref()
            .map(|gate| clock_health(&gate.report(wall, instant))),
        certificates: state
            .certificates
            .as_ref()
            .map_or_else(Vec::new, |reports| {
                reports
                    .load()
                    .iter()
                    .map(|report| certificate_health(report, wall))
                    .collect()
            }),
        discovery: state
            .discovery
            .as_ref()
            .and_then(|report| discovery_health(&report.load())),
        zones,
        expiry: crate::expiry::health_of(
            state
                .expiry
                .as_ref()
                .map(crate::Published::load)
                .as_deref()
                .map(std::convert::AsRef::as_ref),
            state
                .zone_clock
                .as_ref()
                .map(|clock| clock.snapshot())
                .as_deref(),
            crate::expiry::timed_zones(snapshot.zones.iter()),
        ),
        secrets: state.secrets.as_ref().map_or_else(Vec::new, |published| {
            published
                .load()
                .iter()
                .map(|problem| SecretHealth {
                    name: problem.name.into(),
                    reason: problem.fault.into(),
                })
                .collect()
        }),
        listener_devices: state
            .listener_devices
            .as_ref()
            .map_or_else(Vec::new, |published| {
                crate::listener_device_health::ListenerDeviceHealth::of(&published.load())
            }),
        blocking_disabled: blocking_disabled_of(
            **state.switch.load(),
            snapshot.blocking.enabled(),
            std::time::Instant::now(),
        ),
    })
    .into_response()
}

/// The `discovery` object, or `None` where the report names no host.
fn discovery_health(report: &tadoru_core::DiscoveryReport) -> Option<DiscoveryHealth> {
    let strings = |addresses: &[std::net::IpAddr]| {
        addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    Some(DiscoveryHealth {
        ok: report.problems.is_empty() && report.certificate.is_some(),
        name: report.name.clone()?,
        local_answer: strings(&report.local_answer),
        sets: strings(&report.sets),
        problems: report.problems.clone(),
        certificate: report.certificate.as_ref().map(|fit| DiscoveryCertificate {
            valid_for_name: fit.for_name,
            answered: fit
                .answered
                .iter()
                .map(|(address, answers)| DiscoveryAnswered {
                    address: address.to_string(),
                    answers: *answers,
                })
                .collect(),
            addresses: fit
                .upgrades
                .iter()
                .map(|(address, upgrade)| DiscoveryUpgrade {
                    address: address.to_string(),
                    upgrade: DiscoveryUpgradeKind::from(*upgrade),
                })
                .collect(),
        }),
    })
}

/// One entry of the `certificates` list, judged at `now`.
fn certificate_health(
    report: &tadoru_core::CertificateReport,
    now: std::time::SystemTime,
) -> CertificateHealth {
    let state = report.state(now);
    CertificateHealth {
        ok: state == tadoru_core::CertificateState::Ok,
        state: CertificateHealthState::from(state),
        file: report.file.display().to_string(),
        expires_at: report
            .validity
            .map(|validity| UnixSeconds::of(validity.expires)),
        problem: report.problem.clone(),
        fingerprints: report
            .fingerprints
            .as_ref()
            .map(CertificateFingerprints::from),
    }
}

/// The `anchors` object, from what the anchor task published, judged at `now` under `clock`. A
/// server with no clock gate reads its clock as it is, as [`negative_health`] does.
fn anchors_health(
    report: &tadoru_core::AnchorReport,
    now: std::time::SystemTime,
    clock: tadoru_core::Clock,
) -> AnchorsHealth {
    AnchorsHealth {
        ok: report.ok(now) && clock != tadoru_core::Clock::Wrong,
        trusted: report.trusted.clone(),
        pending: report
            .pending
            .iter()
            .map(|key| PendingKeyHealth {
                tag: key.tag,
                trusted_from: UnixSeconds::of(key.trusted_from),
            })
            .collect(),
        deleted: report.deleted,
        last_success: report.last_success.map(UnixSeconds::of),
        stale_at: UnixSeconds::of(report.stale_at),
        problem: report.problem.map(|problem| String::from(problem.text())),
        damaged: report.damaged,
    }
}

/// The `negative_trust_anchors` list, from the file of the running revision. A server with no clock
/// gate reads its clock as it is, which is the state the gate ends in with no time client.
fn negative_health(
    file: &tadoru_core::NegativeAnchors,
    now: std::time::SystemTime,
    clock: tadoru_core::Clock,
    lifted: &std::collections::HashSet<tadoru_core::NegativeAnchor>,
) -> Vec<NegativeTrustAnchorHealth> {
    file.iter()
        .map(|entry| NegativeTrustAnchorHealth {
            suffix: entry.suffix().to_string(),
            until: UnixSeconds::of(entry.until()),
            state: NegativeTrustAnchorState::from(entry.state_at(now, clock, lifted)),
            note: entry.note().map(String::from),
        })
        .collect()
}

/// The `clock` object, from one report of the gate.
///
/// A time before 1970 reads as zero here. The gate reads that clock as `wrong`, because it comes
/// before the floor.
fn clock_health(report: &tadoru_core::ClockReport) -> ClockHealth {
    ClockHealth {
        state: ClockHealthState::from(report.clock),
        grace: report.clock.grace(),
        witnessed: report.witnessed,
        now: UnixSeconds::of(report.wall),
        floor: UnixSeconds::of(report.floor),
        grace_left: (report.clock == tadoru_core::Clock::Unconfirmed)
            .then_some(report.grace_left.as_secs()),
        graced: report.graced,
        refused: report.refused,
    }
}

/// Whether every source is serving, from what the refresh task published.
///
/// A source serves where its set holds a rule of its action: a block rule for a block source, and
/// an allow rule for an allow source. A block source of `@@` lines alone blocks nothing, so it
/// serves nothing, as before.
///
/// Two reads of a pointer and a walk of at most 64 sources, so an endpoint anybody can call costs
/// nothing. The key carries the compile settings, so a set compiled under settings this revision
/// moved away from counts as nothing serving, which is what a request finds as well.
///
/// The two pointers are read a moment apart, so a source that publishes in that moment can read as
/// serving nothing beside a record that says its pass worked. The query path is what answers a
/// query, and this is a report: one sweep later it agrees again. Making the pair atomic would mean
/// one pointer for the sets and the records together, and the sets are read on every query by a path
/// that must not wait for a report. Raised by review, and this is the answer.
///
/// A record is used only where it belongs to the settings this source names now. An operator who
/// changes `subtree` leaves a set that no longer answers and a record about the pass before the
/// change, and reporting that as "the last pass worked" beside "serving nothing" is two true
/// sentences that read as a contradiction. Found by review.
fn blocking_health(
    blocking: &Blocking,
    sources: &[config::blocking::Source],
    sees: Sees,
) -> BlockingHealth {
    let held = blocking.held.load();
    let records = blocking.records.load();
    let mut empty = Vec::new();
    for source in sources {
        let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
        let serving = held
            .get(&key)
            .is_some_and(|compiled| compiled.rules.rules_of(source.action()) > 0);
        if serving {
            continue;
        }
        let last = records
            .get(source.id())
            .filter(|attempt| attempt.inputs == Some(source.inputs()));
        empty.push(EmptySource {
            id: String::from(source.id().as_str()),
            state: last.map(|attempt| AttemptState::from(attempt.state)),
            problem: last.and_then(|attempt| problem_of(attempt, sees)),
            unreached: last.and_then(|attempt| attempt.unreached.map(UnreachedKind::from)),
        });
    }
    BlockingHealth {
        ok: empty.is_empty(),
        sources: sources.len(),
        serving: sources.len() - empty.len(),
        empty,
    }
}

/// One blocklist source, as an operator reads it.
///
/// Three groups, because the fields answer three different questions and a flat row made them look
/// like one. What is serving, what the last pass did, and when the next one is. A row that mixed
/// them said "224,572 rules" beside "the publisher declares 480 minutes" for two different bodies.
//
// The line above this one used to end "Found by review", and `manual/server/api.md` printed it. A page
// for whoever runs the server carries the reason and not where the reason came from.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SourceReport {
    /// The id the configuration gave it, which is the `block_list` column of a blocked query's row.
    pub id: String,
    /// Where it reads from now: the URL, or the path inside the config root.
    pub origin: String,
    /// What its rules do: `block` blocks their names, and `allow` answers them normally whatever
    /// a block rule says. `serving.rules` counts the rules of this action.
    pub action: SourceAction,
    /// Whether it reads `blocklists/<id>.txt`, the place where an upload writes the list of the
    /// source `<id>`. So it is true for a source written by hand at that place too, and the upload
    /// of a new version and the delete of the list are for such a source alone.
    pub uploaded: bool,
    /// What this source is serving: `ok`, `refused` or `empty`.
    ///
    /// `ok` means a set of its rules is answering queries. `refused` means it is serving nothing and
    /// a gate refused the body it read, which is the case an operator can decide about. `empty` is
    /// every other way of serving nothing: a source nothing has read yet, one whose host did not
    /// answer, and one whose body this build could not read. `last_attempt` says which.
    pub state: SourceReportState,
    /// What is answering queries for this source, where anything is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serving: Option<Serving>,
    /// What the last pass over it did, where one has run under the settings it names now.
    ///
    /// Absent for a source somebody just added and for one whose settings just changed: the pass
    /// this server remembers was about the list as it used to be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<LastAttempt>,
    /// How often this source is read, in minutes.
    ///
    /// The interval the last pass decided on, which is the source's own number, or the file's
    /// shortened by what the publisher declares. Not the time left before the next read, which
    /// `next_at` gives, and not the half minute a source that did not answer is tried again on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interval_minutes: Option<u32>,
    /// When the timer reads this source next, in seconds since the epoch. An estimate.
    ///
    /// The interval, a tenth longer at most by the jitter, or the half minute after a host that did
    /// not answer. Absent until the timer first reads the source after a start, while the source is
    /// due now, and at once after a change of its address, its list file, its compile settings or
    /// the limits of its gate. A change of `refresh_hours` or `min_refresh_minutes` leaves it, and
    /// the new interval counts from the read after it. A refresh that somebody asks for does not
    /// move it. It is the clock of this server when the answer is made, plus the time left before
    /// the read, so it follows a step of the clock and is never in the past while the read is
    /// ahead.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub next_at: Option<UnixSeconds>,
}

/// The set of one source that is answering queries.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Serving {
    /// Rules of the action of the source in it: block rules for a block source, and allow rules
    /// for an allow source.
    pub rules: u32,
    /// What it costs to hold, in bytes.
    ///
    /// The sum over the sources is what an operator on a small machine reads before adding another
    /// list.
    pub bytes: usize,
    /// When the body it was compiled from arrived, in seconds since the epoch.
    ///
    /// The body's own age. An origin that answers "your copy is current" for a year is checked every
    /// hour and its body is a year old, so this and `last_attempt.succeeded_at` are two numbers.
    ///
    /// Absent where this server cannot say which body is serving, which is a restart after a pass
    /// whose write to disk failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub fetched_at: Option<UnixSeconds>,
    /// What the reader made of that body.
    pub counts: SourceCounts,
}

/// What the last pass over one source did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LastAttempt {
    /// What it ended as: `read`, `unchanged`, `recompiled`, `refused`, `unreachable` or `failed`.
    pub state: AttemptState,
    /// When that pass ran, in seconds since the epoch. A recompile of the stored body is a pass, and
    /// nothing was asked of the source in it.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// When the source itself last answered, in seconds since the epoch.
    ///
    /// A 304 counts, because the origin answered. A recompile of the stored body does not: nothing
    /// was asked of the source, and counting it would report a host that has been down for a week as
    /// fresh.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub succeeded_at: Option<UnixSeconds>,
    /// Why that pass kept nothing, where it kept nothing. A gate's own numbers, or what could not be
    /// reached. What could not be reached is the text, with addresses and ports, for an admin and for
    /// the server's own uid or root on the socket with no credential. Every other role reads the
    /// words of `unreached`, which name no address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Why that pass reached no body, by kind, for every role: `inside` (an address inside this
    /// network, which a source reaches only with `private = true`), `redirected_inside`, `forbidden`
    /// (an address no source reaches), `unresolved`, `unconnected`, `proxy`, `status`, `redirects`,
    /// `answer`, `file` or `defect`. Absent where the pass kept a body, where a gate refused it, and
    /// for a record of a build before the kinds. The set of words is closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreached: Option<UnreachedKind>,
    /// The body that pass refused, hashed, where this server read the whole of it.
    ///
    /// What `POST /api/blocking/sources/{id}/accept` names. A read that stopped at the size limit has
    /// none, because half a body has no checksum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Another source that held the same body in that pass.
    ///
    /// One list under two names counts its names twice in every report. It is what that pass saw
    /// rather than a statement about now: two sources read in different passes are not compared.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_body_as: Option<String>,
    /// The expiry the publisher declared in the body that pass read, in minutes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_expiry: Option<u32>,
    /// Whether the content that pass made current also reached the disk.
    ///
    /// False is a full disk or a permission: the set is serving and a restart will not have it.
    #[serde(skip_serializing_if = "is_true")]
    pub stored: bool,
}

/// Whether to leave the ordinary case out of the answer.
fn is_true(value: &bool) -> bool {
    *value
}

/// What the reader made of one body.
///
/// The same six numbers the log line for that source carries, so a report and a log line say the
/// same thing. `rules` is beside them in `serving`, because it is the count after the repeats are
/// dropped rather than something the reader counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SourceCounts {
    /// Lines in the body, which is what `wc -l` says.
    pub lines: u32,
    /// Lines the reader was meant to make a rule of.
    pub candidates: u32,
    /// Lines whose name was already there.
    pub duplicates: u32,
    /// Comments, blank lines and real hosts mappings.
    pub ignored: u32,
    /// Lines in a syntax this build does not read.
    pub unsupported: u32,
    /// Lines that look like a rule and hold no usable name.
    pub invalid: u32,
    /// Rules a `$badfilter` line in the same list took out.
    pub cancelled: u32,
    /// Cancellations that matched no rule in this list.
    pub cancels_unmatched: u32,
    /// Which shapes the unsupported lines were.
    pub unread: UnreadCounts,
}

/// How many lines of each shape a body held that this build does not read.
///
/// One number called `unsupported` cannot answer "nine modifier rules and 22 regular expressions",
/// and those are two different lists: the first is a DNS list with a few rules this build skips, and
/// the second wants patterns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct UnreadCounts {
    /// Rules carrying a modifier this build does not read, such as `$important` or `$dnstype`.
    pub modifier: u32,
    /// Regular expressions.
    pub regex: u32,
    /// Patterns with a wildcard in them.
    pub wildcard: u32,
    /// Patterns that start with a dot, which mean the names under a name and not the name.
    pub leading_dot: u32,
    /// Rules about an element on a page, which a name lookup cannot honor.
    pub cosmetic: u32,
    /// Rules about a URL: a path, a scheme or a port. The same.
    pub url: u32,
    /// Shapes this build has no name for, which includes the dnsmasq form.
    pub other: u32,
}

impl SourceCounts {
    /// What the reader counted in a published body, as the report of a source gives it.
    pub(crate) fn of(counts: &blocklist::Counts) -> Self {
        Self {
            lines: counts.lines,
            candidates: counts.candidates,
            duplicates: counts.duplicates,
            ignored: counts.ignored,
            unsupported: counts.unsupported,
            invalid: counts.invalid,
            cancelled: counts.cancelled,
            cancels_unmatched: counts.cancels_unmatched,
            unread: UnreadCounts::of(&counts.unread),
        }
    }
}

impl UnreadCounts {
    /// The shapes that the reader did not read, as an answer gives them: the report of a source and
    /// the refusal of an upload.
    pub(crate) fn of(unread: &blocklist::UnreadCounts) -> Self {
        Self {
            modifier: unread.modifier,
            regex: unread.regex,
            wildcard: unread.wildcard,
            leading_dot: unread.leading_dot,
            cosmetic: unread.cosmetic,
            url: unread.url,
            other: unread.other,
        }
    }
}

/// What every blocklist source is doing.
///
/// The answer to "why is this list not blocking", in one read. It comes from the two pointers the
/// refresh task publishes and the running configuration, so the report itself reads no file: the
/// credential a caller sends is read from `auth.sqlite` the same as on every other route.
#[utoipa::path(
    get,
    path = "/api/blocking/sources",
    tag = "blocking",
    responses(
        (status = 200, body = Vec<SourceReport>, description = "Every source the configuration names", example = json!([{"id": "hagezi-pro", "origin": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "action": "block", "uploaded": false, "state": "ok", "interval_minutes": 480, "next_at": 1789166216, "serving": {"rules": 224572, "bytes": 5187248, "fetched_at": 1789137416, "counts": {"lines": 224585, "candidates": 224572, "duplicates": 0, "ignored": 13, "unsupported": 0, "invalid": 0}}, "last_attempt": {"state": "read", "at": 1789137416, "succeeded_at": 1789137416, "declared_expiry": 480}}])),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to report"),
    ),
)]
async fn blocking_sources(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let sees = match auth::reader_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => Sees::of(&caller),
        Err(problem) => return problem.into_response(),
    };
    let running = match state.blocking.as_ref() {
        // A task that ended is not a task that was never wired. Both leave this answer with nothing
        // true to say, and a 200 with numbers nobody is keeping current is the worse of the two.
        // Found by review.
        Some(blocking) if blocking.refreshing() => blocking,
        _ => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "blocking-not-running",
                "nothing keeps the blocklists current",
                "no task is fetching the sources, so what this would report is not being kept up to \
                 date",
            )
            .into_response();
        }
    };

    let snapshot = state.live.snapshot();
    let held = running.held.load();
    let records = running.records.load();
    let next = running.next_reads();
    let reports: Vec<SourceReport> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| {
            let next_at = next.next_at(source, &snapshot.blocking);
            report_of(source, &held, &records, next_at, sees)
        })
        .collect();
    drop(records);
    drop(held);
    drop(snapshot);

    // No entity tag: the reports move with each pass and with no new revision, and a strong tag
    // says that the bytes stay the same. A tag carried the revision here before.
    Json(reports).into_response()
}

/// One source's row, from what is serving, what the last pass did, and `next_at`, the next read
/// that the caller took from `NextReads::next_at` under the same snapshot as `source`.
///
/// Every route that answers a row uses this, so a refresh and the list cannot drift about what a
/// field means.
pub(crate) fn report_of(
    source: &config::blocking::Source,
    held: &blocklist::Sources,
    records: &blocklist::record::Records,
    next_at: Option<tadoru_core::UnixSeconds>,
    sees: Sees,
) -> SourceReport {
    let key = blocklist::SourceKey::new(source.id().clone(), source.inputs());
    let serving = held.get(&key);
    // A record about this source as it is configured now. The fingerprint covers the settings the
    // compiled bytes depend on, and the origin covers the address, which the fingerprint leaves out
    // on purpose. A record from before either changed is a record about another list. Found by review.
    let origin = match source.origin() {
        config::blocking::Origin::Url(url) => url.clone(),
        config::blocking::Origin::Path(path) => path.display().to_string(),
    };
    let last = records.get(source.id()).filter(|attempt| {
        attempt.inputs == Some(source.inputs()) && attempt.origin.as_ref() == Some(&origin)
    });
    let state = match (serving.is_some(), last.map(|attempt| attempt.state)) {
        (true, _) => SourceReportState::Ok,
        // A gate refused the body, which is the one an operator can look at and accept. A host that
        // did not answer is not a refusal: nothing was read to refuse.
        (false, Some(blocklist::record::State::Refused)) => SourceReportState::Refused,
        (false, _) => SourceReportState::Empty,
    };
    SourceReport {
        id: String::from(source.id().as_str()),
        origin,
        action: SourceAction::from(source.action()),
        uploaded: source.list_path() == Some(crate::list_upload::identity::place_of(source.id())),
        state,
        serving: serving.map(|compiled| Serving {
            rules: u32::try_from(compiled.rules.rules_of(source.action())).unwrap_or(u32::MAX),
            bytes: compiled.rules.bytes(),
            fetched_at: last
                .and_then(|attempt| attempt.content_at)
                .map(UnixSeconds::new),
            counts: SourceCounts::of(&compiled.counts),
        }),
        last_attempt: last.map(|attempt| last_attempt_of(attempt, sees)),
        interval_minutes: last.and_then(|attempt| attempt.interval_minutes),
        next_at,
    }
}

/// The row of one record, for the list of the sources and for the answer of a refresh of every
/// source, so the two cannot drift about what a field means.
pub(crate) fn last_attempt_of(attempt: &blocklist::record::Attempt, sees: Sees) -> LastAttempt {
    LastAttempt {
        state: AttemptState::from(attempt.state),
        at: UnixSeconds::new(attempt.checked_at),
        succeeded_at: attempt.succeeded_at.map(UnixSeconds::new),
        problem: problem_of(attempt, sees),
        unreached: attempt.unreached.map(UnreachedKind::from),
        refused: attempt.refused.map(|body| body.to_string()),
        same_body_as: attempt
            .duplicate_of
            .as_ref()
            .map(|id| String::from(id.as_str())),
        declared_expiry: attempt.declared_expiry,
        stored: attempt.stored,
    }
}

/// What a caller reads of why a pass kept nothing.
///
/// The text of a failure can name addresses, hosts and ports of the house, so a role below admin
/// reads the words of its kind instead ([`blocklist::record::Unreached::coarse`]). The view comes
/// from the caller that the request proved: an admin by a token or a session, or a caller on the
/// socket who sent no credential and whom the kernel names as the server's own uid or root. A
/// credential sent on the socket is judged by its own role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sees {
    /// The text, with its addresses.
    Full,
    /// The words of the kind alone.
    Coarse,
}

impl Sees {
    /// The view of `caller`.
    pub(crate) fn of(caller: &auth::Caller) -> Self {
        match caller.role.may_manage_accounts() || caller.how == auth::How::Local {
            true => Self::Full,
            false => Self::Coarse,
        }
    }
}

/// Why `attempt` kept nothing, as `sees` reads it: the numbers of a gate for every caller, and the
/// text of a failure to reach the source for a full view alone, else the words of its kind, or the
/// words of a record that names none.
fn problem_of(attempt: &blocklist::record::Attempt, sees: Sees) -> Option<String> {
    if let Some(refusal) = &attempt.problem {
        return Some(refusal.to_string());
    }
    let text = attempt.unreachable.as_ref()?;
    Some(match sees {
        Sees::Full => text.clone(),
        Sees::Coarse => String::from(
            attempt
                .unreached
                .map_or(blocklist::record::Unreached::FALLBACK, |kind| kind.coarse()),
        ),
    })
}

/// Why a pass reached no body, by kind, as `LastAttempt.unreached` gives it.
///
/// The set is closed: these 11 words and no other. A record of a build before the kinds gives no
/// `unreached` at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnreachedKind {
    Inside,
    RedirectedInside,
    Forbidden,
    Unresolved,
    Unconnected,
    Proxy,
    Status,
    Redirects,
    Answer,
    File,
    Defect,
}

impl From<blocklist::record::Unreached> for UnreachedKind {
    fn from(kind: blocklist::record::Unreached) -> Self {
        use blocklist::record::Unreached;
        match kind {
            Unreached::Inside => Self::Inside,
            Unreached::RedirectedInside => Self::RedirectedInside,
            Unreached::Forbidden => Self::Forbidden,
            Unreached::Unresolved => Self::Unresolved,
            Unreached::Unconnected => Self::Unconnected,
            Unreached::Proxy => Self::Proxy,
            Unreached::Status => Self::Status,
            Unreached::Redirects => Self::Redirects,
            Unreached::Answer => Self::Answer,
            Unreached::File => Self::File,
            Unreached::Defect => Self::Defect,
        }
    }
}

/// Read one source now, whatever its interval says.
///
/// One pass at a time, so a refresh asked for while a sweep runs is refused rather than queued: a
/// caller who waited would hold this request open for as long as a sweep takes, and the pass that is
/// running is doing what they asked.
///
/// The answer is the row this source has afterwards, which is the same shape `GET
/// /api/blocking/sources` gives. A caller that asked for a refresh wants to know what it did.
#[utoipa::path(
    post,
    path = "/api/blocking/sources/{id}/refresh",
    tag = "blocking",
    params(("id" = String, Path, description = "The id the configuration gave the source")),
    responses(
        (status = 200, body = SourceReport, description = "The pass ran, and this is the source afterwards"),
        (status = 202, body = Problem, description = "The pass is taking longer than this request waits, and carries on"),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, description = "A caller whose role does not include this"),
        (status = 404, body = Problem, description = "The running configuration names no such source"),
        (status = 409, body = Problem, description = "A pass is already running, or the configuration moved while it ran"),
        (status = 500, body = Problem, description = "The pass ended without an answer"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to refresh"),
    ),
)]
async fn refresh_blocklist_source(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    pass_over_one(state, id, headers, local, client, Asked::Refresh).await
}

/// The body an operator accepted, named by its checksum.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Accepting {
    /// The checksum the record shows for the refused body, as 64 hexadecimal characters.
    ///
    /// Required rather than convenient. It names one body rather than "whatever arrives next", so an
    /// accept cannot become a habit that turns the gate off, and a sweep that refused a different
    /// body in the meantime is a refusal rather than a body nobody looked at.
    pub checksum: String,
}

/// Serve the body a gate refused, because an operator looked at it and decided.
///
/// The body is the one the record named, by its checksum. A publisher who changed their file between
/// the operator reading that number and this fetch gets the ordinary gates instead: what was accepted
/// was that body and not that address (`blocklist::gate::Refusal::Changed`).
///
/// The four gates about content are not asked again, because the operator answered them. The two
/// about bytes stay: they are what this machine can hold and read back.
#[utoipa::path(
    post,
    path = "/api/blocking/sources/{id}/accept",
    tag = "blocking",
    params(("id" = String, Path, description = "The id the configuration gave the source")),
    request_body(content = Accepting, description = "The checksum of the body to accept"),
    responses(
        (status = 200, body = SourceReport, description = "The pass ran, and this is the source afterwards"),
        (status = 202, body = Problem, description = "The pass is taking longer than this request waits, and carries on"),
        (status = 400, body = Problem, description = "No checksum, or text that is not one"),
        (status = 401, body = Problem, description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, description = "A caller whose role does not include this"),
        (status = 404, body = Problem, description = "The running configuration names no such source"),
        (status = 409, body = Problem, description = "A pass is running, nothing was refused, the refused body is another one, or the configuration moved"),
        (status = 500, body = Problem, description = "The pass ended without an answer"),
        (status = 503, body = Problem, description = "Nothing keeps the lists current, so there is nothing to accept"),
    ),
)]
async fn accept_blocklist_source(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    pass_over_one(
        state,
        id,
        headers.clone(),
        local,
        client,
        Asked::Accept(headers, body),
    )
    .await
}

/// Which of the two routes is asking, and what it carries.
///
/// The body travels unread, because the credential is what decides first: a caller with no rights
/// gets one answer about their rights rather than one about their JSON. Found by review of a version
/// that read the body first.
enum Asked {
    /// Read the source now.
    Refresh,
    /// Accept the body the bytes name, once the caller is allowed to.
    ///
    /// The bytes rather than a parsed body, because the framework's own refusal for a body it cannot
    /// read arrives before any handler and says nothing about credentials. A route that needs one
    /// answers about that first (`crate::problem::json_of`). Found by review.
    Accept(HeaderMap, axum::body::Bytes),
}

/// One pass over one source, for either of the two routes above.
///
/// They differ in one argument, so they are one function with a flag rather than two copies of the
/// same refusals.
async fn pass_over_one(
    state: ApiState,
    id: String,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Asked,
) -> axum::response::Response {
    // A change rather than a read: it fetches, it publishes, and it writes a record. So the role has
    // to be one that may write, and the kernel's word on the socket counts for that here.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(named) = blocklist::SourceId::new(&id) else {
        return Problem::not_found(format!("{id} is not an id a source can have")).into_response();
    };
    // And then the body, for an accept. It names one body by the checksum the record shows.
    let accept = match asked {
        Asked::Refresh => None,
        Asked::Accept(headers, body) => {
            if body.is_empty() {
                return Problem::new(
                    StatusCode::BAD_REQUEST,
                    "checksum-needed",
                    "an accept names the body it accepts",
                    "send {\"checksum\": \"...\"} with the checksum the record shows for the \
                     refused body",
                )
                .into_response();
            }
            let accepting: Accepting = match crate::problem::json_of(&headers, &body) {
                Ok(accepting) => accepting,
                Err(problem) => return problem.into_response(),
            };
            let Some(checksum) = blocklist::Checksum::parse(&accepting.checksum) else {
                return Problem::new(
                    StatusCode::BAD_REQUEST,
                    "checksum-needed",
                    "that is not a checksum this server wrote",
                    "a checksum is 64 hexadecimal characters, as the record shows it",
                )
                .into_response();
            };
            Some(checksum)
        }
    };
    let running = match (
        state.blocking.as_ref(),
        state
            .blocking
            .as_ref()
            .and_then(|blocking| blocking.refresher.as_ref()),
    ) {
        (Some(blocking), Some(refresher)) if blocking.refreshing() => (blocking, refresher),
        _ => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "blocking-not-running",
                "nothing keeps the blocklists current",
                "no task is fetching the sources, so a refresh here would be the only one that ever \
                 ran",
            )
            .into_response();
        }
    };
    let (blocking, refresher) = running;

    // Who asked, in the log. An accept publishes a body no gate approved, so the line that says it
    // happened says who wanted it. The audit trail is for configuration commands, and a
    // refresh is not one: it changes no file an operator wrote.
    match &accept {
        Some(body) => tracing::info!(
            actor = caller.id.as_str(),
            source = named.as_str(),
            checksum = %body,
            "an operator accepted a blocklist body a gate refused"
        ),
        None => tracing::info!(
            actor = caller.id.as_str(),
            source = named.as_str(),
            "an operator asked for a blocklist source to be read now"
        ),
    }

    // Bounded, because a fetch may take a minute and this request may not: the layer above answers
    // its own 503 with an empty body at thirty seconds, and an operator reading that learns nothing.
    // Past the bound the pass carries on in its own task and the answer says so. Found by review.
    let ran = tokio::time::timeout(crate::WRITE_TIMEOUT, refresher.one(&named, accept)).await;
    let Ok(ran) = ran else {
        return Problem::new(
            StatusCode::ACCEPTED,
            "pass-running",
            "the pass is still running",
            format!(
                "the pass over {id} is taking longer than this request waits. It carries on, and \
                 GET /api/blocking/sources says what it did."
            ),
        )
        .into_response();
    };
    match ran {
        blocklist_sources::Refreshed::Ran(_) => {}
        blocklist_sources::Refreshed::Unknown => {
            return Problem::not_found(format!(
                "the running configuration names no source called {id}"
            ))
            .into_response();
        }
        blocklist_sources::Refreshed::Busy => {
            return Problem::new(
                StatusCode::CONFLICT,
                "pass-running",
                "a pass over the sources is running",
                "one pass runs at a time. The one running may not be reading this source, so ask \
                 again when it is done.",
            )
            .into_response();
        }
        blocklist_sources::Refreshed::NothingRefused => {
            // The source is there and its state is wrong for this, which is a conflict rather than a
            // missing thing. Found by review.
            return Problem::new(
                StatusCode::CONFLICT,
                "nothing-refused",
                "nothing was refused for that source",
                format!("{id} is serving what it read, so there is no refused body to accept"),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::NotThatBody { refused } => {
            return Problem::new(
                StatusCode::CONFLICT,
                "another-body",
                "that is not the body this source has refused",
                format!(
                    "the body refused for {id} now is {refused}. Read the source again and accept \
                     that one if it is what you meant."
                ),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::Superseded => {
            return Problem::new(
                StatusCode::CONFLICT,
                "revision-moved",
                "the configuration changed while that pass ran",
                format!(
                    "{id} finished under a revision that is over, so nothing was kept for it. The \
                     pass on the timer will read it under the configuration that is running."
                ),
            )
            .into_response();
        }
        blocklist_sources::Refreshed::Failed => {
            return Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "pass-failed",
                "the pass over that source ended without an answer",
                "something inside it panicked, and the log says what. Nothing was published.",
            )
            .into_response();
        }
    }

    // The row this source has now, which is what the caller asked about. Built from the same reads as
    // the list, so the two answers agree about what a field means.
    let snapshot = state.live.snapshot();
    let Some(source) = snapshot
        .blocking
        .sources()
        .iter()
        .find(|source| source.id() == &named)
    else {
        // The configuration moved while the pass ran. The pass published nothing for that reason, and
        // there is no row to give.
        return Problem::not_found(format!(
            "the running configuration names no source called {id}"
        ))
        .into_response();
    };
    let next_at = blocking.next_reads().next_at(source, &snapshot.blocking);
    let report = report_of(
        source,
        &blocking.held.load(),
        &blocking.records.load(),
        next_at,
        Sees::of(&caller),
    );
    drop(snapshot);
    // No entity tag, as for the list of the sources.
    Json(report).into_response()
}

/// The switch, the setting `enabled` of `blocking.toml`, and whether blocking is in force.
///
/// Not tagged with a revision: the switch is runtime state a restart forgets, not a generation, so it has no entity tag to send back in `If-Match`. The setting is part of the running revision, and `GET /api/blocking` carries its tag.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BlockingState {
    /// The switch in memory of `tadoru blocking disable`: `on` or `off`.
    pub state: BlockingSwitch,
    /// Seconds left on a timed disable of the switch. Absent for `on` and for an untimed one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_seconds: Option<u64>,
    /// The setting `enabled` of `blocking.toml` in the running revision. `false` turns blocking
    /// off for every client, whatever the switch says.
    pub enabled: bool,
    /// Whether blocking is in force: `on` where the switch is on and `enabled` is `true`, and
    /// `off` otherwise.
    pub in_force: BlockingSwitch,
}

/// The switch, as of one reading of the clock.
///
/// `now` is the caller's, rather than one this function takes, so a caller that has already
/// tested `is_off` describes the same instant it tested. `/health` read the clock twice, and a
/// switch that expired between the two reads put `state: "on"` inside a field that promises to
/// be absent while blocking is on. Found by review.
///
/// A timed disable past its deadline reads as `on` here. Nothing owns a timer, so this read
/// finds what the query path's own read finds, and writing the pointer back is not this
/// route's work.
///
/// `enabled` is the setting of the running revision. `in_force` is the two together, as the
/// query path reads them.
fn blocking_state_of(
    switch: tadoru_core::Switch,
    enabled: bool,
    now: std::time::Instant,
) -> BlockingState {
    let (state, remaining_seconds) = match switch.is_off(now) {
        false => (BlockingSwitch::On, None),
        true => (
            BlockingSwitch::Off,
            switch.remaining(now).map(|left| left.as_secs()),
        ),
    };
    let in_force = match (state, enabled) {
        (BlockingSwitch::On, true) => BlockingSwitch::On,
        _ => BlockingSwitch::Off,
    };
    BlockingState {
        state,
        remaining_seconds,
        enabled,
        in_force,
    }
}

/// The field `blocking_disabled` of `/api/health`: the state while blocking is not in force, and
/// `None` while it is.
///
/// One reading of the clock for the test and for the body. Two readings let a disable expire
/// between them, which put an answer of blocking in force inside a field that is absent while
/// blocking is in force. Found by review.
fn blocking_disabled_of(
    switch: tadoru_core::Switch,
    enabled: bool,
    now: std::time::Instant,
) -> Option<BlockingState> {
    let reported = blocking_state_of(switch, enabled, now);
    (reported.in_force == BlockingSwitch::Off).then_some(reported)
}

/// The switch and until when it is off, the setting `enabled` of `blocking.toml`, and whether
/// blocking is in force.
///
/// A reader's credentials, the same as the blocklist reads beside it. The switch is not a
/// secret: `/api/health` carries it too, and that route is open. What this rule buys is one
/// answer to "who reads this API", rather than a route with its own.
#[utoipa::path(
    get,
    path = "/api/blocking/state",
    tag = "blocking",
    responses(
        (status = 200, body = BlockingState, description = "The switch, the setting and blocking in force, right now", example = json!({"state": "off", "remaining_seconds": 542, "enabled": true, "in_force": "off"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
    ),
)]
async fn blocking_state(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    let enabled = state.live.snapshot().blocking.enabled();
    Json(blocking_state_of(
        **state.switch.load(),
        enabled,
        std::time::Instant::now(),
    ))
    .into_response()
}

/// What `PUT /api/blocking/state` asks for.
///
/// Unknown fields are refused, which no other body on this API does. The reason is what a
/// typo costs here: `{"disabled": true, "seonds": 600}` read leniently leaves `seconds` unset,
/// and unset means off until an `enable`. A misspelling that turns a ten-minute disable into an
/// unbounded one is worse than a refusal naming the field.
//
// This doc comment reaches `manual/server/api.md`, so it says why rather than where the rule came
// from. Review found the typo case, and the manual is not the place for that.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetBlockingState {
    /// `true` to turn blocking off, `false` to turn it back on.
    pub disabled: bool,
    /// How long to stay off, from 1 to 86400 seconds. Absent means until an `enable`. Refused
    /// together with `disabled: false`, because there is no length to turn blocking on for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seconds: Option<u64>,
}

/// The most a timed disable can ask for.
const MAX_DISABLE_SECONDS: u64 = 86400;

/// Turn the switch off for a while, or on again.
///
/// This changes the switch alone. The setting `enabled` of `blocking.toml` is a revision, and
/// while it is `false`, blocking stays off after an enable: the answer says `in_force: off`.
///
/// Runtime state rather than configuration: it lives in memory, and a restart brings the switch
/// back on whatever this asked for. What makes an untimed disable safe is that it is loud, and this
/// route is one of the four places that say so.
/// The audit trail for a disable is the log line with the caller's id and the length asked for.
/// The switch is not a revision, so it has no audit row of its own.
#[utoipa::path(
    put,
    path = "/api/blocking/state",
    tag = "blocking",
    request_body(content = SetBlockingState, description = "Turn it off, for a while or until an enable, or turn it on", example = json!({"disabled": true, "seconds": 600})),
    responses(
        (status = 200, body = BlockingState, description = "The switch after this request, the setting and blocking in force. An enable while `enabled` is `false` turns the switch on and answers `in_force: off`", example = json!({"state": "off", "remaining_seconds": 600, "enabled": true, "in_force": "off"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "No body, or a body that is not JSON"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller whose role does not include this"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A field missing, a field this body does not take, `seconds` outside 1 to 86400, or `seconds` together with `disabled: false`"),
    ),
)]
async fn set_blocking_state(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    // Read after the credential is checked below, so a stranger learns about their rights
    // rather than about their JSON (the same order `set_password` and `create_account` use).
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let asked: SetBlockingState = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    // One reading of the clock for the deadline this sets and for the answer that describes it,
    // so a caller asking for 600 seconds is told 600 rather than 599.
    let now = std::time::Instant::now();
    let new = match (asked.disabled, asked.seconds) {
        (true, None) => tadoru_core::Switch::OffUntilRestart,
        (true, Some(seconds)) if (1..=MAX_DISABLE_SECONDS).contains(&seconds) => {
            tadoru_core::Switch::OffUntil(now + std::time::Duration::from_secs(seconds))
        }
        (true, Some(seconds)) => {
            return unusable_switch(format!(
                "seconds: {seconds} is outside 1 to {MAX_DISABLE_SECONDS}"
            ))
            .into_response();
        }
        (false, None) => tadoru_core::Switch::On,
        // Refused rather than ignored. A caller who sent both asked for two different things,
        // and answering "blocking is on" to a body that also names a length is an answer they
        // did not ask about. Found by review.
        (false, Some(_)) => {
            return unusable_switch(
                "seconds: turning blocking on takes no length. Send `disabled: true` with \
                 `seconds`, or `disabled: false` on its own",
            )
            .into_response();
        }
    };
    state.switch.store(std::sync::Arc::new(new));

    // Both ends at the same level, because half a trail is not one: an operator reading `warn`
    // has to see the enable that ended the disable above it. The length is on the line as well,
    // so the record says what was asked for rather than only that something was. Found by
    // review.
    match asked.seconds {
        Some(seconds) if asked.disabled => {
            tracing::warn!(caller = %caller.id, seconds, "the switch turned blocking off for a while");
        }
        _ if asked.disabled => {
            tracing::warn!(caller = %caller.id, "the switch turned blocking off until an enable");
        }
        _ => tracing::warn!(caller = %caller.id, "the switch is on again"),
    }

    let enabled = state.live.snapshot().blocking.enabled();
    Json(blocking_state_of(new, enabled, now)).into_response()
}

/// A body this route read but cannot use.
///
/// 422 rather than 400, the same as an account this server cannot carry: the JSON parsed, and
/// what is wrong is the value in it.
fn unusable_switch(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "unusable-switch",
        "That is not a switch this server can set",
        detail,
    )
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

/// Whether this caller asked for the file's own text rather than its settings.
///
/// `Accept: text/plain`, and nothing cleverer. A reader that wants the settings gets
/// JSON, and one that means to edit the file wants the bytes it would send back to
/// `PUT`: the comments, the order, and the parts a JSON object does not carry.
///
/// The command line is the caller this exists for. `tadoru config edit` against a
/// running server has to start from what is running, and the generation is where that
/// lives.
fn wants_text(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/plain"))
}

/// One configuration file, as the text of the generation that is running.
///
/// From the generation and not from the config root. The config root is an editable
/// checkout, so it can hold an edit nobody adopted; the generation is what the server
/// runs.
///
/// The one file, read alone and held to the manifest recorded for the revision
/// (`ConfigManager::file_of`). Reading the whole generation for it held up to
/// `MAX_TOTAL_BYTES` for each request, and served a damaged file as if it were what
/// runs. Review found the first.
///
/// A generation without `blocking.toml` or `clients.toml` answers empty text, because an absent
/// file of either name is the empty file. So `tadoru config edit` starts from it, with the tag to
/// send back. Every other file keeps the 404, and a file that does not read keeps the 500.
///
/// The text and the tag are of one revision: the number is read once, and [`file_text_at`] uses it
/// for both.
pub(crate) async fn file_text(state: &ApiState, file: SettingsFile) -> axum::response::Response {
    file_text_at(state, file, state.live.snapshot().revision).await
}

/// [`file_text`] of `revision`, which the text and the tag both name.
pub(crate) async fn file_text_at(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> axum::response::Response {
    match running_bytes(state, file, revision).await {
        // The same entity tag a JSON read carries, so a caller that edits this text can
        // send it back as `If-Match` and have the write refused when the revision moved.
        Ok(contents) => {
            tagged(
                state,
                revision,
                (
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    text_of(contents),
                ),
            )
            .await
        }
        Err(problem) => problem,
    }
}

/// The bytes of a file of the running configuration as text.
///
/// Lossy, as every text read here is: a byte that is not UTF-8 reads as U+FFFD rather than
/// failing the read. A generation holds a file that was checked as TOML, which is UTF-8, and
/// [`running_bytes`] holds it to its record, so such a byte is damage that the record already
/// refuses. The text then shows what is there.
fn text_of(contents: Vec<u8>) -> String {
    match String::from_utf8(contents) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// `file` in the generation of `revision`, read alone and held to what was recorded for it, or the
/// answer that says why it cannot be read.
///
/// An absent `blocking.toml` or `clients.toml` in a generation that is there is the empty file.
/// Every other absent file is 404, and a file that does not read is a 500 with the way out.
///
/// The read of the file and of its record is blocking work, so it runs on a blocking thread and
/// does not hold a worker of the runtime.
pub(crate) async fn running_bytes(
    state: &ApiState,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || running_bytes_of(&config, file, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`running_bytes`] on the thread that calls it.
pub(crate) fn running_bytes_of(
    config: &config::ConfigManager,
    file: SettingsFile,
    revision: u64,
) -> Result<Vec<u8>, axum::response::Response> {
    let name = file.path();
    let read = match config.file_of(revision, std::path::Path::new(name)) {
        // An absent file is empty only in a generation that is there. Without its directory, the
        // file is gone with the rest of the revision, and that is damage. Review found the empty
        // answer hiding it.
        Ok(None) if file.optional() => {
            let directory = config.generations().directory(revision);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.is_dir() => Ok(Some(Vec::new())),
                Ok(_) => Err(String::from(": its generation is not a directory.")),
                Err(_) => Err(String::from(": its generation is gone.")),
            }
        }
        Ok(read) => Ok(read),
        Err(error) => {
            // The summary of the error goes to the log, which the console shows, and the answer
            // names the file and the way out, and no path of the state root, which is not the
            // caller's to know. Review found the path in the answer and no way out.
            tracing::error!(
                error = %error.logged(),
                file = name,
                revision,
                "a running file could not be read"
            );
            Err(match &error {
                config::CommandError::Invalid(invalid) => format!(": {}.", invalid.problem),
                _ => String::from(": could not be read."),
            })
        }
    };
    match read {
        Ok(Some(contents)) => Ok(contents),
        Ok(None) => {
            Err(Problem::not_found(format!("revision {revision} has no {name}")).into_response())
        }
        Err(problem) => Err(unreadable(name, revision, &problem)),
    }
}

/// The 500 of a running file that cannot be read: the file, the revision, what is wrong with it,
/// and the way out. No path of the state root, which is not the caller's to know.
fn unreadable(name: &str, revision: u64, problem: &str) -> axum::response::Response {
    Problem::storage(
        "The configuration could not be read",
        format!(
            "{name} of revision {revision}{problem} Roll back to a revision that verifies, or \
             restore from a backup"
        ),
    )
    .into_response()
}

/// `clients.toml` of `revision` as the file wrote it, or the 500 that says it cannot be read.
///
/// An absent file is the empty file, with no key. A file that does not read as `raw::Clients` is
/// damage, as one that does not match its record is: the generation was checked as that type.
///
/// The read and the parse run on a blocking thread, as the read of [`running_bytes`] does.
pub(crate) async fn clients_file_at(
    state: &ApiState,
    revision: u64,
) -> Result<config::raw::Clients, axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    match tokio::task::spawn_blocking(move || clients_file_on(&config, revision)).await {
        Ok(read) => read,
        Err(error) => Err(Problem::storage(
            "The configuration could not be read",
            crate::problem::ended(&error),
        )
        .into_response()),
    }
}

/// [`clients_file_at`] on the thread that calls it.
pub(crate) fn clients_file_on(
    config: &config::ConfigManager,
    revision: u64,
) -> Result<config::raw::Clients, axum::response::Response> {
    let contents = running_bytes_of(config, SettingsFile::Clients, revision)?;
    clients_file_of(&contents).map_err(|error| {
        tracing::error!(%error, file = config::clients::FILE, revision, "a running file does not read");
        unreadable(
            config::clients::FILE,
            revision,
            ": does not read as the file it was checked as.",
        )
    })
}

/// The bytes of `clients.toml` as its raw type. Strict UTF-8, unlike [`text_of`], because a value
/// with a replacement character in it is not what the file says.
fn clients_file_of(contents: &[u8]) -> Result<config::raw::Clients, String> {
    let text = std::str::from_utf8(contents).map_err(|error| error.to_string())?;
    // Its line alone, as a log line shows it: the message of the parser can quote a value of the
    // file.
    toml::from_str(text).map_err(|error| file_io::toml_line::unread_at(text, &error))
}

/// How this server resolves.
///
/// Two answers, and `Accept` picks one. The settings as JSON is what a dashboard reads.
/// The file's own text is what an editor needs. `PUT` takes the text, and a JSON object
/// carries no comments.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/server",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Server,
            description = "The resolver settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"forwarders": ["1.1.1.1", "9.9.9.9"], "resolution_deadline_ms": 3000, "upstream_timeout_ms": 2000, "max_retries": 2, "latency_alpha": 20, "cache_bytes": 67108864, "minimum_ttl": 0, "maximum_ttl": 86400, "failure_ttl": 60, "rebind_protection": true, "rebind_allow": ["nas.example.com"], "rebind_inside": ["2001:db8:1234::/56"], "rebind_nat64": ["64:ff9b::/96"], "local_zones": true, "store_names": true, "store_clients": true, "retention_days": 30, "forward": []}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    // From the snapshot, so this answers what the server is using rather than what
    // is on disk. The two differ for the moment between a write and its
    // activation, which is exactly when somebody is watching.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Server).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Server::from(&snapshot.server)),
    )
    .await
}

/// What this machine does.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/node",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Node,
            description = "The node settings that are running. Every field is present in an answer: the shape is the file's, where a key can be absent and the default applies. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"listen": ["127.0.0.1:5300"], "metrics_listen": "127.0.0.1:9153", "api_listen": [], "udp_workers": 0, "allow_recursion": ["127.0.0.0/8", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7"]}),
        ),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and the running generation has no such file"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text(&state, SettingsFile::Node).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Node::from(&snapshot.node)),
    )
    .await
}

/// What this server blocks: `blocking.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. A generation without the file
/// runs every default, so the JSON is the defaults and the text is empty.
///
/// Role: any role. On the socket, the server's own uid or root needs no credential.
#[utoipa::path(
    get,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the settings as JSON"),
    ),
    responses(
        (
            status = 200,
            body = config::raw::Blocking,
            description = "The blocking settings and lists that are running. Every setting is present in an answer, with `null` where no one value applies: the addresses of the `address` mode, and the numbers that each source takes from the gate. The `action` of a source is `allow` for a source that allows, and `null` for one that blocks, so a source written back keeps no key that an older build refuses. `enabled` is `true` or `false`, and a whole read sent back with `PATCH` writes it, so a build older than the key refuses the file. An allow source takes no `exceptions`, so its `exceptions` is `null`. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `blocking.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"enabled": true, "refresh_hours": 24, "min_refresh_minutes": 60, "mode": "zero", "block_v4": null, "block_v6": null, "answer_ttl_seconds": 2, "block_report": true, "cname_blocking": true, "canary": true, "private_relay": "allow", "bypass": [], "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null, "source": [{"id": "hagezi-pro", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "path": null, "action": null, "subtree": true, "exceptions": "source", "format": "auto", "refresh_hours": null, "max_source_bytes": null, "max_invalid_percent": null, "min_rules": null, "min_share_percent": null, "max_compiled_bytes": null, "max_count_drift_percent": null}], "block": [{"name": "ads.example.com", "note": "the banner of the news site"}], "allow": [], "regex": []}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Asked for the text, and reading the generation failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn read_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
    // One snapshot, so the JSON, the text and the tag all name its revision. The JSON is the
    // checked value that runs, so a copy of the file that is damaged on disk fails the text alone,
    // as for `/api/server`.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Blocking, snapshot.revision).await;
    }
    tagged(
        &state,
        snapshot.revision,
        Json(config::raw::Blocking::from(&snapshot.blocking)),
    )
    .await
}

/// Change the settings and the lists of `blocking.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::BlockingPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A list of tables, `source`, `block`, `allow` or `regex`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused. A server that has no `blocking.toml` gets one with the first change that writes into it, and a change that leaves it empty adds none and spends no revision. A whole read sent back writes every setting it holds into the file, so send the settings that change alone",
        example = json!({"mode": "nxdomain", "block": [{"name": "ads.example.com", "note": "the banner of the news site"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:3e5a91c07bd24f68a1c9e0d2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting or a list the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/node`.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone, and reads no state. Whether the
    // generation holds the file is the applier's to decide, under its lock.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `blocking.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/blocking",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. A server that has no `blocking.toml` gets one, and an empty body writes an empty file, so every setting is at its default and every list is empty",
        example = "# what this house blocks\nmode = \"nxdomain\"\n\n[[block]]\nname = \"ads.example.com\"\nnote = \"the banner\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9d04e7b3c15a28f6e0b1c4a7"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, or a key that `blocking.toml` does not take"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_blocking(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/server`. Whether the generation holds the
    // file is the applier's to decide, under its lock.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Blocking,
        &body,
        &caller,
        keep,
    )
    .await
}

/// Who has an account, and what each of them is allowed to do.
///
/// Role: `admin`, because who exists is not part of what a reader reads.
#[utoipa::path(
    get,
    path = "/api/accounts",
    tag = "accounts",
    responses(
        (status = 200, body = Vec<AccountRow>, description = "The accounts, by name", example = json!([{"id": "b470dfe3a6d01b92", "name": "alice", "role": "admin", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137404}, {"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": false, "created_at": 1789137404, "updated_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn read_accounts(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Never a verifier. The rows carry who exists and what they may do, and nothing
    // that proves an identity: no endpoint reads a verifier out.
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    match auth::read(&state, |store| store.accounts()).await {
        Ok(Ok(accounts)) => {
            Json(accounts.iter().map(AccountRow::from).collect::<Vec<_>>()).into_response()
        }
        Ok(Err(error)) => Problem::storage("The accounts could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make an account.
///
/// Role: `admin`.
#[utoipa::path(
    post,
    path = "/api/accounts",
    tag = "accounts",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewAccount, example = json!({"name": "bob", "role": "operator", "display": "Bob Smith"})),
    responses(
        (status = 201, body = AccountRow, description = "The account now exists, and has no password", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "operator", "display": "Bob Smith", "can_log_in": false, "created_at": 1789137404, "updated_at": 1789137404})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "That name is taken"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role the server cannot use"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn create_account(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    // Optional, so the caller is authenticated before the body is read. A stranger
    // told that their content type is wrong has learned that the endpoint exists and
    // that nothing checked who they are first.
    body: axum::body::Bytes,
) -> axum::response::Response {
    // Changing who exists is more than changing a setting, so it takes the role that
    // says so. An operator can point this server somewhere else; only an
    // administrator can decide who is allowed to.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }
    // Read after the caller is known, and refused with a problem document that says
    // which part of the body is wrong. It used to be an optional extractor, so every
    // reason read as "this needs a JSON body". Found by review.
    let asked: NewAccount = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let name = asked.name.trim().to_string();
    if let Err(error) = tadoru_core::check_name(&name) {
        return Problem::invalid_account(error.to_string()).into_response();
    }
    let Some(role) = Role::from_label(&asked.role) else {
        return Problem::invalid_account(format!(
            "{:?} is not a role. It is one of {}",
            asked.role,
            Role::labels()
        ))
        .into_response();
    };
    if let Some(display) = asked.display.as_deref()
        && let Err(error) = tadoru_core::check_display(display)
    {
        return Problem::invalid_account(error.to_string()).into_response();
    }

    let now = now_seconds();
    // Off the request thread, like every write to this store. A write takes the
    // database's write lock and waits for another writer up to
    // `state::open::BUSY_TIMEOUT`, and the command line is a second writer now.
    // A wait that long on a worker thread is a worker thread nobody else can
    // use. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let made = {
        let name = name.clone();
        let display = asked.display.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            auth.create_account(&name, role, display.as_deref(), None, &by, now)
        })
        .await
    };
    match made {
        Ok(Ok(account)) => {
            tracing::info!(by = %caller.name, user = %name, role = %role.label(), "an account was made");
            (StatusCode::CREATED, Json(AccountRow::from(&account))).into_response()
        }
        // A name another account holds arrives as a refusal from the store, which
        // `Problem::store` answers as a conflict. This used to match on the text of the
        // SQLite error here, and that branch is unreachable now. Found by review.
        Ok(Err(error)) => Problem::store("The account could not be made", &error).into_response(),
        Err(error) => Problem::storage(
            "The account could not be made",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// Change an account's role, its name, or the name shown for it.
///
/// Role: `admin`.
#[utoipa::path(
    patch,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = ChangeAccount, example = json!({"role": "viewer", "display": "Bob"})),
    responses(
        (status = 200, body = AccountRow, description = "The account as it is now", example = json!({"id": "7de6046c6554b95c", "name": "bob", "role": "viewer", "display": "Bob", "can_log_in": true, "created_at": 1789137404, "updated_at": 1789137416})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The new name is taken, or this is the last administrator"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name or a role the server cannot use"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The body is not JSON, or not an object"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn patch_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }
    let asked: ChangeAccount = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    // Every field checked before anything is written, and then one call that writes
    // all of them. A field at a time left a `PATCH` half applied when a later field
    // was refused. Found by review.
    let mut change = state::Change::default();
    if let Some(label) = &asked.role {
        let Some(role) = Role::from_label(label) else {
            return Problem::invalid_account(format!(
                "{label:?} is not a role. It is one of {}",
                Role::labels()
            ))
            .into_response();
        };
        change.role = Some(role);
    }
    if let Some(display) = &asked.display {
        if let Err(error) = tadoru_core::check_display(display) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.display = Some((!display.is_empty()).then(|| display.clone()));
    }
    if let Some(renamed) = &asked.name {
        let renamed = renamed.trim();
        if let Err(error) = tadoru_core::check_name(renamed) {
            return Problem::invalid_account(error.to_string()).into_response();
        }
        change.name = Some(renamed.to_string());
    }

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    let now = now_seconds();
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let changed = {
        let id = account.id.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let changed = auth.change_account(&id, &change, &by, now);
            if matches!(changed, Ok(state::Changed::Applied(_))) {
                settle_setup_token(&root, &auth);
            }
            changed
        })
        .await
    };
    match changed {
        // The account the store read inside the transaction that changed it, rather
        // than a second read afterwards. The second read answered 404 for a change
        // that had happened, whenever somebody removed the account in between, and it
        // could answer with another request's state. Found by review.
        Ok(Ok(state::Changed::Applied(changed))) => {
            tracing::info!(by = %caller.name, user = %changed.name, "an account changed");
            Json(AccountRow::from(&changed)).into_response()
        }
        Ok(Ok(state::Changed::Missing)) => no_such_account(&account.name).into_response(),
        Ok(Ok(state::Changed::LastAdministrator)) => {
            last_administrator(&account.name).into_response()
        }
        Ok(Ok(state::Changed::NameTaken)) => name_taken().into_response(),
        Ok(Err(error)) => {
            Problem::store("The account could not be changed", &error).into_response()
        }
        Err(error) => Problem::storage(
            "The account could not be changed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// Remove an account, and everything that proves it.
///
/// Role: `admin`.
#[utoipa::path(
    delete,
    path = "/api/accounts/{account}",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "The account's identifier, which a rename does not move", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "The account, its tokens and its sessions are gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change who exists, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The last administrator who can log in"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn delete_account(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };

    // One transaction: the guard, the delete, and the audit row. The verifier, the
    // tokens and the sessions go with the row by the cascade. The earlier design
    // removed a name from a configuration file and a credential from the store in two
    // writes that could not share a transaction, and a failure between them left a
    // credential that came back to life when the name was reused.
    let now = now_seconds();
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let removed = {
        let id = account.id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || {
            let removed = auth.remove_account(&id, &by, now);
            if matches!(removed, Ok(state::Removed::Applied(_))) {
                settle_setup_token(&root, &auth);
            }
            removed
        })
        .await
    };
    match removed {
        Ok(Ok(state::Removed::Applied(_))) => {
            tracing::info!(by = %caller.name, user = %account.name, "an account was removed");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(state::Removed::Missing)) => no_such_account(&account.name).into_response(),
        Ok(Ok(state::Removed::LastAdministrator)) => {
            last_administrator(&account.name).into_response()
        }
        Ok(Err(error)) => {
            Problem::store("The account could not be removed", &error).into_response()
        }
        Err(error) => Problem::storage(
            "The account could not be removed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// End one session, off the request thread.
///
/// A write, so it waits for another writer like every other write to this store.
/// The answer is the store's, and a blocking task that did not run is a
/// failure to end the session rather than a session that ended.
async fn forgetting(state: &ApiState, id: &str) -> Result<bool, state::StoreError> {
    let auth = std::sync::Arc::clone(&state.auth);
    let id = id.to_string();
    match tokio::task::spawn_blocking(move || auth.forget_session(&id)).await {
        Ok(answer) => answer,
        Err(error) => Err(state::StoreError::Failed {
            operation: "ending a session",
            problem: crate::problem::ended(&error).to_string(),
        }),
    }
}

/// What was done to the accounts, and by whom.
///
/// Role: `admin`.
#[utoipa::path(
    get,
    path = "/api/accounts/history",
    tag = "accounts",
    params(AccountHistoryPage),
    responses(
        (status = 200, body = Vec<AccountChangeRow>, description = "One page of the changes, newest first, in the order of the writes. An empty array is the end of the history", example = json!([{"seq": 42, "at": 1789137416, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "password", "account": "7de6046c6554b95c", "name": "bob"}, {"seq": 41, "at": 1789137404, "actor": "b470dfe3a6d01b92", "actor_name": "alice", "action": "create", "account": "7de6046c6554b95c", "name": "bob", "detail": "operator"}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`before` is not a `seq`, or `limit` is not a number from 1 to 1000"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to read this"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn account_history(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<
        axum::extract::Query<AccountHistoryPage>,
        axum::extract::rejection::QueryRejection,
    >,
) -> axum::response::Response {
    // An account is not configuration, so its history is not in the revisions.
    // It is here instead, beside the object it describes.
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_manage_accounts() {
        return problem.into_response();
    }

    // A page that does not read is a problem document too, and it comes after the credentials,
    // as it does for `GET /api/revisions`.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "the page is asked with `before`, a seq, and `limit`, a number, each once",
        )
        .into_response();
    };
    let (before, limit) = match asked.read() {
        Ok(page) => page,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, move |store| {
        store.account_changes_page(before, limit)
    })
    .await
    {
        Ok(Ok(changes)) => Json(
            changes
                .iter()
                .map(|(seq, change)| AccountChangeRow::new(*seq, change))
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Ok(Err(error)) => {
            Problem::storage("The account history could not be read", error).into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

/// What `GET /api/accounts/history` asks for: one page of the history.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AccountHistoryPage {
    /// List the changes with a smaller `seq` than this one. The next page takes the smallest `seq`
    /// of the page before. Absent, the page starts at the newest change.
    #[param(value_type = Option<u64>, example = 38)]
    pub before: Option<String>,
    /// The most rows the page holds, from 1 to 1000, and 200 by default.
    #[param(value_type = Option<u32>, example = 200)]
    pub limit: Option<String>,
}

impl AccountHistoryPage {
    /// The page as numbers, or the problem that a parameter which does not read answers. The
    /// rules are those of [`RevisionPage`].
    fn read(&self) -> Result<(Option<u64>, usize), Problem> {
        let before = match self.before.as_deref() {
            None => None,
            Some(text) => Some(
                text.parse::<u64>()
                    .map_err(|_| Problem::bad_request(format!("before: {text:?} is not a seq")))?,
            ),
        };
        let limit = match self.limit.as_deref() {
            None => RevisionPage::DEFAULT,
            Some(text) => text
                .parse::<usize>()
                .map_err(|_| Problem::bad_request(format!("limit: {text:?} is not a number")))?,
        };
        if !(1..=RevisionPage::MOST).contains(&limit) {
            return Err(Problem::bad_request(format!(
                "limit: {limit} is outside 1 to {}",
                RevisionPage::MOST
            )));
        }
        Ok((before, limit))
    }
}

/// The account a request names, by identifier.
///
/// The identifier and not the name. A name moves: a rename plus a name that comes back
/// means a request written against the old name reaches whoever holds it now, and a
/// client that read a list and then acted on a row would act on a different account.
/// The identifier never moves and is never reused. Found by review.
async fn found(state: &ApiState, id: &str) -> Result<state::Account, Problem> {
    let asked = id.to_string();
    match auth::read(state, move |store| store.account(&asked)).await? {
        Ok(Some(account)) => Ok(account),
        Ok(None) => Err(Problem::not_found(format!(
            "no account has the identifier {id}"
        ))),
        Err(error) => Err(Problem::store("The account could not be read", &error)),
    }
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

/// Who the audit row says made the change.
fn actor(caller: &auth::Caller) -> state::Actor {
    state::Actor {
        id: caller.id.clone(),
        name: caller.name.clone(),
    }
}

/// The answer for a change to an account the store refused.
///
/// One function per outcome rather than one per operation. Each operation has its own
/// outcome type now, so what is shared is the wording for a refusal and not a
/// list of everything that can go wrong. Found by review.
fn no_such_account(name: &str) -> Problem {
    Problem::not_found(format!("{name} has no account"))
}

fn last_administrator(name: &str) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "last-administrator",
        "That is the last administrator who can log in",
        format!(
            "{name} is the only account that can change who exists and has a \
             password. Give somebody else that role and a password first"
        ),
    )
}

fn name_taken() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "name-taken",
        "That name is taken",
        String::from("another account already has it"),
    )
}

fn not_the_password_being_replaced() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "That is not the password being replaced",
        "changing your own password needs the current one",
    )
}

/// Write a setup token when nobody who can administer can log in any more.
///
/// After an account change rather than only at a start and a configuration change. An
/// account change is now the way a server loses its last administrator, so this is
/// where the way back in has to be written. Found by review.
///
/// On the blocking thread of the change, after it committed, so the answer comes after it and a
/// client that goes away while the change runs does not skip it. It never fails
/// the change.
fn settle_setup_token(state_root: &std::path::Path, auth: &state::AuthStore) {
    setup_token::after_a_change(state_root, auth, UnixSeconds::new(now_seconds()));
}

/// One account, as a read answers it. Never a verifier.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountRow {
    /// Immutable. What a change is recorded against, and what a rename does not
    /// move.
    pub id: String,
    /// What somebody types to log in: lower case letters, digits, and `-` `_` `.`.
    pub name: String,
    /// `admin`, `operator` or `viewer`.
    pub role: AccountRole,
    /// The name to show a person instead of the login name. Absent for an account
    /// without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// Whether this account has a password. An account can exist without one.
    pub can_log_in: bool,
    /// When the account was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
    /// When it last changed, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub updated_at: UnixSeconds,
}

impl From<&state::Account> for AccountRow {
    fn from(account: &state::Account) -> Self {
        Self {
            id: account.id.clone(),
            name: account.name.clone(),
            role: AccountRole::from(account.role),
            display: account.display.clone(),
            can_log_in: account.can_log_in(),
            created_at: UnixSeconds::new(account.created_at),
            updated_at: UnixSeconds::new(account.updated_at),
        }
    }
}

/// One account change, as a read answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountChangeRow {
    /// The place of the change in the order of the writes: it grows with each change and does
    /// not move. The next page takes the smallest `seq` of a page as `before`.
    #[schema(example = 42)]
    pub seq: u64,
    /// When it happened, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub at: UnixSeconds,
    /// Who did it, by identifier, or `setup` or `cli` for the ones nobody was logged
    /// in for.
    pub actor: String,
    /// The name that actor had at the time, so a reader recognises who it was without
    /// looking up a row that can be gone.
    // Here as well as the identifier because the store records both, and the first
    // version of this answer dropped this one. Found by review.
    pub actor_name: String,
    /// What was done: `create`, `rename`, `role`, `display`, `password`, `delete`,
    /// `token` or `revoke-token`.
    pub action: String,
    /// Which account it was done to, by identifier.
    pub account: String,
    /// The name that account had at the time.
    pub name: String,
    /// What changed, in a few words: the new role, the new name, or a token's label.
    /// Never a secret.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AccountChangeRow {
    fn new(seq: u64, change: &state::AccountChange) -> Self {
        Self {
            seq,
            at: UnixSeconds::new(change.at),
            actor: change.actor.clone(),
            actor_name: change.actor_name.clone(),
            action: change.action.clone(),
            account: change.account.clone(),
            name: change.name.clone(),
            detail: change.detail.clone(),
        }
    }
}

/// An account to make.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct NewAccount {
    /// The name to log in with: lower case letters, digits, and `-` `_` `.`, at most
    /// 64 characters. Refused otherwise, so that one person cannot become two accounts.
    pub name: String,
    /// `admin`, `operator` or `viewer`. Required: there is no safe one to assume.
    pub role: String,
    /// The name to show a person instead of the login name. At most 128 characters and
    /// no control characters.
    #[serde(default)]
    pub display: Option<String>,
}

/// What to change about an account. Anything left out is left alone.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ChangeAccount {
    /// A new name: lower case letters, digits, and `-` `_` `.`, at most 64 characters.
    /// The tokens and the sessions stay, because they hang off the identifier rather
    /// than the name.
    #[serde(default)]
    pub name: Option<String>,
    /// A new role: `admin`, `operator` or `viewer`.
    #[serde(default)]
    pub role: Option<String>,
    /// The name to show, at most 128 characters and no control characters. An empty
    /// string clears it.
    #[serde(default)]
    pub display: Option<String>,
}

/// Change the settings this names, and leave the rest of the file alone.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = ServerPatch,
        description = "The settings to change. Anything left out is left alone, and the comments and the layout of the file survive. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`. A key of a table, such as `zones`, goes one at a time by its dotted name, such as `zones.default_ttl`: the table sent whole as an object is refused. A list of tables, `forward` or `negative_trust_anchor`, goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, and an empty list or `null` takes every block out. A list of objects for any other setting is refused",
        example = json!({"max_retries": 4, "zones.default_ttl": 600}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:2644e6b680cedf4d73fba923"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // Which settings this change turns off, decided before it applies because that
    // is when the old value is still readable. The counting happens after, so a row
    // written in between is in the number.
    let turned_off = turning_off(&state, &body);
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Server,
        &body,
        &caller,
        turned_off,
        keep,
    )
    .await
}

/// Which privacy settings this change turns off.
///
/// Read before the change applies, because that is when the value it replaces is
/// still there. Empty when the body turns nothing off.
fn turning_off(state: &ApiState, body: &str) -> Vec<query_log::Column> {
    let Ok(asked) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let running = state.live.snapshot();

    let mut turned_off = Vec::new();
    for (setting, column, was_on) in [
        (
            "store_names",
            query_log::Column::Name,
            running.server.store_names(),
        ),
        (
            "store_clients",
            query_log::Column::Client,
            running.server.store_clients(),
        ),
    ] {
        if was_on && asked.get(setting).and_then(serde_json::Value::as_bool) == Some(false) {
            turned_off.push(column);
        }
    }
    turned_off
}

/// What the log still carries for each of those columns.
///
/// Counted **after** the change, so a row written between the request and the
/// change is in the number. A column whose count cannot be read is still reported,
/// without a number: absent is not zero. Found by review.
async fn still_carried(state: &ApiState, columns: Vec<query_log::Column>) -> Vec<StillStored> {
    if columns.is_empty() {
        return Vec::new();
    }
    let clear_with = String::from("POST /api/queries/redact");
    let Some(store) = state.queries.clone() else {
        return columns
            .into_iter()
            .map(|column| StillStored {
                column: QueryColumn::from(column),
                rows: None,
                clear_with: clear_with.clone(),
            })
            .collect();
    };

    // Counting is a read of the database, so it goes to a blocking thread.
    let counted = tokio::task::spawn_blocking(move || {
        columns
            .into_iter()
            .map(|column| (column, store.carrying(column)))
            .collect::<Vec<_>>()
    })
    .await;

    match counted {
        Ok(counted) => counted
            .into_iter()
            .filter_map(|(column, rows)| match rows {
                // Nothing carries it, so there is nothing to tell anybody about.
                Ok(0) => None,
                Ok(rows) => Some(StillStored {
                    column: QueryColumn::from(column),
                    rows: Some(rows),
                    clear_with: clear_with.clone(),
                }),
                Err(error) => {
                    // A log that opens, or that is off, has a count nobody knows yet. That is not
                    // a fault of the count, and the open logs its own failure, so no warning
                    // here.
                    if matches!(error, state::StoreError::Starting | state::StoreError::Off) {
                        tracing::debug!(%error, "the query log cannot count what it carries now");
                    } else {
                        tracing::warn!(%error, "could not count what the query log still carries");
                    }
                    Some(StillStored {
                        column: QueryColumn::from(column),
                        rows: None,
                        clear_with: clear_with.clone(),
                    })
                }
            })
            .collect(),
        Err(error) => {
            tracing::warn!(error = %crate::problem::ended(&error), "the count of what the query log carries did not finish");
            Vec::new()
        }
    }
}

/// Change what this machine does, one setting at a time.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    patch,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::NodePatch,
        description = "The settings to change. Anything left out is left alone. A key sent as `null` is taken out of the file, so its default applies, and its commented line from the default file comes back. A key this server does not know is refused rather than ignored, also as `null`",
        example = json!({"udp_workers": 4}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:9f31c0a7de54b18e2b7ac641"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A setting the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // Bytes rather than `String`, and the credential first. Axum's `String` extractor
    // answers its own bare 400 for a body that is not UTF-8, before this handler runs, so
    // a caller with no credential heard 400 about their body instead of 401. Found by
    // review.
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Node,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace the whole file with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/server",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this server forwards to\nforwarders = [\"1.1.1.1\", \"9.9.9.9\"]\nmax_retries = 3\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:57bd2e94af10c8d63e0b95f2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_server(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(&state, &headers, SettingsFile::Server, &body, &caller, keep).await
}

/// Replace `node.toml` with the text in the body.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    put,
    path = "/api/node",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all",
        example = "# what this machine answers on\nlisten = [\"127.0.0.1:5300\"]\nudp_workers = 4\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:c8a4f61b0d97e532ab146d80"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_node(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(&state, &headers, SettingsFile::Node, &body, &caller, keep).await
}

/// Replace `file` with the text of `body`: one `ReplaceFile`.
///
/// The payload comes from the body alone, as for [`patch_file`]. The applier adds a
/// `blocking.toml` or a `clients.toml` that the generation does not hold, under its lock. The
/// write keeps `keep`, the charge of the body, as [`patch_file`] does.
pub(crate) async fn replace_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &[u8],
    caller: &auth::Caller,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match replace_payload(file, body) {
        Ok(payload) => apply(state, headers, payload, caller, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `ReplaceFile` of `file` with the text of `body`. A body that is not UTF-8 is not a
/// configuration file, and it used to answer with the framework's bare status rather than a
/// problem document. Found by review.
pub(crate) fn replace_payload(file: SettingsFile, body: &[u8]) -> Result<Payload, Problem> {
    Ok(Payload::ReplaceFile {
        path: PathBuf::from(file.path()),
        content: crate::problem::text_of(body)?,
    })
}

/// What a first boot is asked for: the token, and who the first administrator is.
// Its `Debug` shows neither the token, nor the name, nor the password. The name is text of the
// caller, which can be a password typed into the wrong field.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Setup {
    /// The token from the file in the state root.
    pub token: String,
    /// The name the first administrator will have: lower case letters, digits, and
    /// `-` `_` `.`, at most 64 characters.
    pub user: String,
    /// Their password, at least 12 characters. There are no rules about which
    /// characters: length is what makes a password hard to guess.
    pub password: String,
}

impl std::fmt::Debug for Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Setup")
            .field("token", &"<redacted>")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Who somebody is, after they proved it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Identity {
    /// The account's immutable identifier, which is what a change to this account
    /// names.
    // Here because only an administrator reads the account list, so without it somebody
    // who is not one had no way to learn the identifier their own password change needs.
    // Found by review.
    pub id: String,
    /// The name that account logs in with.
    pub user: String,
    /// `admin`, `operator` or `viewer`.
    pub role: AccountRole,
    /// The value a page echoes in the `x-csrf-token` header, for a session. A
    /// bearer token needs none, because a browser does not send one by itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<String>,
    /// When the session ends, in seconds since the Unix epoch: eight hours after the login. A read
    /// of the session does not move it. Absent where no session started.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UnixSeconds>,
}

/// Create the first administrator, once, with the setup token.
///
/// Open: no credentials, because the token is the credential and it works once.
#[utoipa::path(
    post,
    path = "/api/setup",
    tag = "session",
    security(),
    request_body(content = Setup, example = json!({"token": "aa11bb22cc33.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a", "user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "The first administrator now exists", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Not the setup token, or it is spent"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A name this server will not carry, or a password too short to be one"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed, or hashing the password. The answer names no cause, and the log of the server says why"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "An account with that name already exists"),
    ),
)]
async fn setup(
    State(state): State<ApiState>,
    crate::guard::Client(address): crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    crate::problem::Body(asked): crate::problem::Body<Setup>,
) -> axum::response::Response {
    let now = now_seconds();
    let presented = tadoru_core::Secret::new(asked.token);
    let Some(token) = tadoru_core::Presented::parse(presented.expose()) else {
        return Problem::bad_request("that is not a setup token").into_response();
    };
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        address,
        &format!("setup {}", token.id),
    );
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };

    // The name is checked here, before anything is written, so a name this server
    // will not carry does not spend the token.
    let name = asked.user.trim().to_string();
    if let Err(error) = tadoru_core::check_name(&name) {
        return Problem::invalid_account(error.to_string()).into_response();
    }
    if asked.password.chars().count() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // The token is checked **before** anything is written. Writing the identity
    // first let anybody who reaches the socket send a token of their own invention
    // and have the name they chose become an administrator: the request answered
    // 401 and the role was already in `users.toml`. Found by review, and it was the
    // worst defect in this file.
    // Through the places of the reads, before the permit of the hash: the route is open, so a
    // stranger chooses how many of these arrive at once.
    let checked = {
        let id = token.id.clone();
        let secret = token.secret.clone();
        // The read holds the token of the body and can run past `accounts-busy`, so it keeps the
        // charge of the body too.
        let kept = charge
            .as_ref()
            .map(|axum::Extension(charge)| Arc::clone(charge));
        auth::read(&state, move |store| {
            let _kept = &kept;
            Ok(store.token(&id)?.is_some_and(|row| {
                row.kind == state::TokenKind::Setup
                    && row.usable_at(now)
                    && tadoru_core::token_matches(&secret, &row.verifier)
            }))
        })
        .await
    };
    match checked {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            attempt.failed();
            return refuse_setup().into_response();
        }
        // A stranger who holds no token reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(%error, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(detail = %problem.detail, "the setup token could not be read");
            return failed_setup("The setup token could not be read").into_response();
        }
    }

    // The identity and the credential are one row and one transaction, so there is
    // no order to get right and nothing to leave half done. The earlier design wrote
    // the identity through the configuration write path and the verifier to the
    // store, and had to reason about which order left the safer wreckage.
    //
    // Hashing is deliberately slow, so it goes to a blocking thread, and it takes a
    // permit first: argon2id asks for 19 MiB a time, and a caller who can start any
    // number of them at once can take the machine's memory instead of guessing a
    // password. Found by review.
    let auth = std::sync::Arc::clone(&state.auth);
    let root = state.config.roots().state.path.clone();
    let secret = tadoru_core::Secret::new(asked.password);
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let held = Held::of(charge);
    let redeemed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // The check above is repeated here, inside the step that spends the token,
        // because another request can have spent it in between.
        let Some(row) = auth.token(&token.id)? else {
            return Ok(None);
        };
        if row.kind != state::TokenKind::Setup
            || !row.usable_at(now)
            || !tadoru_core::token_matches(&token.secret, &row.verifier)
        {
            return Ok(None);
        }
        let verifier = match tadoru_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };
        let redeemed = auth
            .redeem_setup_token(&row.id, &name, &verifier, now)
            .map_err(Refusal::from)?;
        // The file goes with the row, so the state root does not keep a secret that no longer
        // works. In the step that spent the token, so a client that goes away does not leave it.
        if redeemed.is_some()
            && let Err(error) = setup_token::forget(&root, &auth)
        {
            tracing::warn!(%error, "the setup token was redeemed and its file stayed");
        }
        Ok(redeemed)
    })
    .await;

    match redeemed {
        Ok(Ok(Some(set_up))) => {
            // Which of the two it was. A token redeemed under the name of an
            // administrator nobody could log in as sets a password on that account,
            // and reporting a creation for it says something untrue. Found by
            // review.
            match &set_up {
                state::SetUp::Created(account) => {
                    tracing::info!(user = %account.name, "the first administrator was created");
                }
                state::SetUp::Mended(account) => {
                    tracing::info!(
                        user = %account.name,
                        "the setup token set the password of an administrator nobody could log in as"
                    );
                }
            }
            attempt.succeeded();
            let account = set_up.into_account();
            Json(Identity {
                id: account.id,
                user: account.name,
                role: AccountRole::from(account.role),
                csrf: None,
                expires_at: None,
            })
            .into_response()
        }
        Ok(Ok(None)) => {
            attempt.failed();
            refuse_setup().into_response()
        }
        Ok(Err(refusal)) => unwritten_setup(refusal).into_response(),
        Err(error) => {
            tracing::error!(error = %crate::problem::ended(&error), "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written").into_response()
        }
    }
}

/// The answer to a refusal of `POST /api/setup`. A refusal the caller caused, such as a name
/// another account has, keeps its answer. Any other is a 500 with no cause in it.
fn unwritten_setup(refusal: Refusal) -> Problem {
    match refusal {
        Refusal::Store(error @ state::StoreError::Refused { .. }) => {
            Problem::store("The credential could not be written", &error)
        }
        Refusal::Store(error) => {
            tracing::error!(%error, "the credential of the first administrator could not be written");
            failed_setup("The credential could not be written")
        }
        Refusal::Hashing(problem) => {
            tracing::error!(%problem, "the password of the first administrator could not be hashed");
            failed_setup("The password could not be hashed")
        }
        Refusal::Damaged(problem) => {
            tracing::error!(%problem, "a stored password verifier could not be read");
            failed_setup("The stored password could not be read")
        }
    }
}

/// A 500 of `POST /api/setup`, with no cause in it.
fn failed_setup(title: &str) -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        title,
        "the server could not finish the setup. The log of the server says why",
    )
}

/// Whether this server still needs its first administrator, and whether the setup token in the
/// state root still works. A token that expired is not usable, and a restart of the server writes
/// a new one.
///
/// Open: it needs no credential, and it ignores one that the request carries. The answer names
/// no token and no path.
#[utoipa::path(
    get,
    path = "/api/setup",
    tag = "session",
    security(),
    responses(
        (status = 200, body = setup_token::SetupState, description = "Where setup stands. `token_usable` is there while `needed` is true", examples(
            ("needed" = (summary = "Nobody can administer this server yet, and the token in the state root expired", value = json!({"needed": true, "token_usable": false}))),
            ("set_up" = (summary = "An administrator can log in", value = json!({"needed": false}))),
        )),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed. The answer names no cause, and the log of the server says why"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn setup_state(State(state): State<ApiState>) -> axum::response::Response {
    let root = state.config.roots().state.path.clone();
    let now = now_seconds();
    match auth::read(&state, move |store| {
        setup_token::status(&root, store, UnixSeconds::new(now))
    })
    .await
    {
        Ok(Ok(answer)) => Json(answer).into_response(),
        // A stranger reads this answer, so the cause goes to the log and not to the detail.
        Ok(Err(error)) => {
            tracing::error!(%error, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
        // The budget of the read ran out, which names no cause either.
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            problem.into_response()
        }
        Err(problem) => {
            tracing::error!(detail = %problem.detail, "the state of setup could not be read");
            unreadable_setup().into_response()
        }
    }
}

/// The 500 of `GET /api/setup`, with no cause in it.
fn unreadable_setup() -> Problem {
    Problem::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage",
        "The state of setup could not be read",
        "the store could not be read. The log of the server says why",
    )
}

/// The longest label a token can carry.
///
/// Long enough for a sentence about what the token is for, and far short of what the
/// store refuses, so a caller sees 422 rather than a storage failure.
pub const LABEL_LENGTH: usize = 200;

/// The shortest password this server accepts.
///
/// Twelve, and no rules about which characters. Length is what makes a password
/// hard to guess, and a rule about punctuation mostly makes people write it down.
pub const PASSWORD_LENGTH: usize = 12;

/// Why a login could not be decided, once its account was read.
///
/// A verifier this build cannot read is a damaged row: it is logged, and answered as a wrong
/// password, so the answer does not tell a stranger which names have an account.
#[derive(Debug)]
enum Checked {
    Damaged { account: String, problem: String },
}

/// Why the credential could not be written.
#[derive(Debug)]
enum Refusal {
    Store(state::StoreError),
    Hashing(String),
    /// A stored verifier this build cannot read, which is a damaged row.
    Damaged(String),
}

impl Refusal {
    fn into_problem(self) -> Problem {
        match self {
            Self::Store(error) => Problem::store("The credential could not be written", &error),
            Self::Hashing(problem) => Problem::storage("The password could not be hashed", problem),
            Self::Damaged(problem) => Problem::storage(
                "The stored password could not be read",
                format!(
                    "this account's password verifier is damaged, so no password can be \
                     checked against it: {problem}. An administrator can set a password \
                     for the account again"
                ),
            ),
        }
    }
}

impl From<state::StoreError> for Refusal {
    fn from(error: state::StoreError) -> Self {
        Self::Store(error)
    }
}

/// What a login is asked for.
// Its `Debug` shows neither the name nor the password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct Login {
    /// The name the account logs in with.
    pub user: String,
    /// The password. A wrong one costs the same time as a name that does not exist.
    pub password: String,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("user", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Log in, and get a session cookie.
///
/// Open: no credentials, because this is where credentials are presented.
#[utoipa::path(
    post,
    path = "/api/session",
    tag = "session",
    security(),
    request_body(content = Login, example = json!({"user": "alice", "password": "a long enough passphrase"})),
    responses(
        (status = 200, body = Identity, description = "Logged in, with the cookie set. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "Those are not credentials this server knows"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts for that name from this caller. The count is per caller, so one caller cannot lock a name out for another"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed. The answer names no cause, and the log of the server says why"),
    ),
)]
async fn log_in(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    crate::auth::FromPeer(from): crate::auth::FromPeer,
    crate::guard::Client(address): crate::guard::Client,
    crate::problem::Body(asked): crate::problem::Body<Login>,
) -> axum::response::Response {
    let now = now_seconds();
    let name = asked.user.trim().to_string();
    // The caller and the name together, rather than the name alone. A limiter keyed on the
    // name is a way to lock somebody out: ten wrong passwords for a name you do not own
    // refuse that name to whoever does. The kernel says which uid asked and a caller cannot
    // claim one, so a guess costs the guesser their own bucket. Found by review.
    //
    // The kernel's word rather than the decision `FromSocket` carries. That decision holds two
    // uids, and the group an operator grants this socket to is larger, so keying on it left
    // every other member of the group sharing one bucket per name. Review found that as well.
    //
    // A connection whose uid nothing could read shares one bucket per name, which is what every
    // caller did before. On a TCP door the client of `Remote` takes the place of the uid, with
    // the keys of its address as well.
    let guessing = match (address, from) {
        (Some(_), _) => format!("user {name}"),
        (None, Some(local)) => format!("uid:{} {name}", local.uid),
        (None, None) => format!("unknown {name}"),
    };
    // A check before the wait, so a stranger past a limit costs no hash, and the reservation
    // after it, so the logins that wait hold no room of the tries in flight.
    let keys = crate::auth::Key::of(crate::auth::Class::Login, address, &guessing);
    if let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }

    // One read, of one row. The role and the verifier are the same object now,
    // so a login cannot see one of them and miss the other. It goes through the
    // places of the reads before the permit of the hash, so a stalled store answers 503 and
    // holds no permit of the hash. Every name is read, so the time tells nothing.
    let user = name.clone();
    let account = match auth::read(&state, move |store| store.account_named(&user)).await {
        Ok(Ok(account)) => account,
        // A stranger reads these answers, so the cause goes to the log.
        Ok(Err(error)) => {
            tracing::error!(%error, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
        Err(problem) if problem.status == StatusCode::SERVICE_UNAVAILABLE.as_u16() => {
            return problem.into_response();
        }
        Err(problem) => {
            tracing::error!(detail = %problem.detail, "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
    };
    let password = tadoru_core::Secret::new(asked.password);
    // A permit before the hash, because argon2id asks for 19 MiB each time and a
    // caller can start as many logins as they like. Found by review.
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = match state.attempts.allow(&keys) {
        Ok(attempt) => attempt,
        Err(problem) => return problem.into_response(),
    };
    // The id and the name of the stored account, which the count of the account and the line of
    // a failed login name. The typed name is text of the caller, so the line never holds it.
    let stored = account
        .as_ref()
        .map(|found| (found.id.clone(), found.name.clone()));
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // A name with no account, or an account with no password, is hashed against a
        // verifier of our own, so the answer takes as long as a real one. Without
        // this, a name that does not exist answers at once and a probe learns which
        // names do.
        let verifier = account
            .as_ref()
            .and_then(|account| account.verifier.clone())
            .unwrap_or_else(|| ABSENT_VERIFIER.clone());
        // A verifier this build cannot read is a damaged row, not a wrong password, and the
        // operator must learn of it, so the cause goes to the log. The caller gets the answer
        // of a wrong password, because a different one tells a stranger which names have an
        // account. The password is then checked against the verifier of our own, so the
        // damage costs a full hash and the time does not tell either.
        let matched = match tadoru_core::verify_password(&password, &verifier) {
            Ok(matched) => matched,
            Err(problem) => {
                let _ = tadoru_core::verify_password(&password, &ABSENT_VERIFIER);
                return Err(Checked::Damaged {
                    account: account.map(|account| account.name).unwrap_or_default(),
                    problem: problem.to_string(),
                });
            }
        };
        Ok::<Option<state::Account>, Checked>(account.filter(|_| matched))
    })
    .await;

    let account = match checked {
        Ok(Ok(account)) => account,
        // Logged here, answered below as a wrong password. The name is the stored row's, and the
        // typed name is in no line.
        Ok(Err(Checked::Damaged { account, problem })) => {
            tracing::error!(
                %account,
                %problem,
                "a stored password verifier is not one this build can read"
            );
            None
        }
        Err(error) => {
            tracing::error!(error = %crate::problem::ended(&error), "the account of a login could not be read");
            return failed_login("The account could not be read").into_response();
        }
    };

    let Some(account) = account.filter(|account| account.can_log_in()) else {
        attempt.failed();
        let stored = stored
            .as_ref()
            .map(|(id, name)| (id.as_str(), name.as_str()));
        state.attempts.account_failed(stored);
        // The client on a TCP door, and the uid on the socket. Never the password, and never
        // the typed name: the name of the stored account where the login found one, and "an
        // unknown name" where it found none.
        let uid = from.map(|local| local.uid);
        tracing::info!(
            ?door,
            client = address.map(tracing::field::display),
            uid,
            user = stored.map_or("an unknown name", |(_, name)| name),
            "a login failed"
        );
        return Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Those are not credentials this server knows",
            "the name or the password is wrong",
        )
        .into_response();
    };
    attempt.succeeded();

    let (presented, whole) = tadoru_core::Presented::generate();
    let csrf = tadoru_core::Secret::generate(32);
    let session = state::Session {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        account: account.id.clone(),
        csrf: csrf.expose().to_string(),
        created_at: now,
        expires_at: now.saturating_add(auth::SESSION_LIFETIME),
    };
    // Only while the account's verifier is still the one this login checked. A
    // password reset can land between the hash above and this write, and it deletes
    // the sessions: without the check, this then writes one made with the password the
    // reset replaced. Found by review.
    let Some(expected) = account.verifier.as_deref() else {
        return Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthenticated",
            "Those are not credentials this server knows",
            "the name or the password is wrong",
        )
        .into_response();
    };
    let started = {
        let auth = std::sync::Arc::clone(&state.auth);
        let session = session.clone();
        let expected = expected.to_string();
        tokio::task::spawn_blocking(move || auth.start_session(&session, &expected)).await
    };
    match started {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            return Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "That password was changed while you were logging in",
                "log in again with the password it was changed to",
            )
            .into_response();
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "the session of a login could not be started");
            return failed_login("The session could not be started").into_response();
        }
        Err(error) => {
            tracing::error!(error = %crate::problem::ended(&error), "the task that starts the session of a login did not finish");
            return failed_login("The session could not be started").into_response();
        }
    }
    // Housekeeping, not enforcement: the read refuses an expired session, and this
    // keeps the table from growing for ever.
    // The sessions that have run out, on the way past. Not worth its own request and
    // not worth the request thread either.
    {
        let auth = std::sync::Arc::clone(&state.auth);
        tokio::task::spawn_blocking(move || {
            let _ = auth.prune_sessions(now);
        });
    }

    let cookie = auth::session_cookie(door, whole.expose(), auth::SESSION_LIFETIME);
    (
        [
            (header::SET_COOKIE, cookie),
            (header::VARY, String::from("Cookie")),
        ],
        Json(Identity {
            id: account.id,
            user: account.name,
            role: AccountRole::from(account.role),
            csrf: Some(csrf.expose().to_string()),
            expires_at: Some(UnixSeconds::new(session.expires_at)),
        }),
    )
        .into_response()
}

/// The session of the cookie, read back, so a page that reloads keeps its session.
///
/// Role: any role, with a session cookie. The read does not move the end of the session. A bearer
/// token is refused, because it has no session, and the socket proves nobody here.
#[utoipa::path(
    get,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `tadoru_session=<id>.<secret>`. This route is for a cookie only"),
    ),
    responses(
        (status = 200, body = Identity, description = "The session of the cookie, with its forgery token and its end. The answer carries `Cache-Control: no-store` and `Vary: Cookie`", example = json!({"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin", "csrf": "3635e66ffa341ec61f379781d219408e302da11d0c9731cbd10b6ba83dd74309", "expires_at": 1789166216})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route reads a cookie's session"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session: no cookie, a cookie this server does not know, or a session that ended"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the store failed"),
    ),
)]
async fn read_session(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let (caller, session) = match auth::current_session(&state, &headers, client, now_seconds).await
    {
        Ok(found) => found,
        Err(problem) => return problem.into_response(),
    };
    (
        [(header::VARY, "Cookie")],
        Json(Identity {
            id: caller.id,
            user: caller.name,
            role: AccountRole::from(caller.role),
            csrf: Some(session.csrf),
            expires_at: Some(UnixSeconds::new(session.expires_at)),
        }),
    )
        .into_response()
}

/// End this session.
///
/// Role: any role, and your own session only. For a cookie rather than a bearer
/// token.
#[utoipa::path(
    delete,
    path = "/api/session",
    tag = "session",
    security(("session" = [])),
    params(
        ("cookie" = String, Header, description = "The session cookie, as `tadoru_session=<id>.<secret>`. This route is for a cookie only"),
        ("x-csrf-token" = String, Header, description = "The forgery token the login answered with. Required here, because another site must not be able to log somebody out"),
    ),
    responses(
        (status = 204, description = "The session is over"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A bearer token was sent, and this route ends a cookie's session"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No session to end"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The session's forgery token is missing or wrong"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Ending the session failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn log_out(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Not `writer`: ending your own session is not a configuration change, and a
    // viewer who could not log out would be a viewer who cannot stop being logged
    // in. It still needs the forgery token, because another site must not be able
    // to log somebody out. Found by review.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if caller.how != auth::How::Session {
        return auth::not_a_session().into_response();
    }

    if let Some(id) = auth::session_id(&headers)
        && let Err(error) = forgetting(&state, &id).await
    {
        return Problem::storage("Ending the session failed", error).into_response();
    }
    // The cookie goes as well, or the browser keeps sending one that is dead.
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, auth::session_cookie(door, "", 0))],
    )
        .into_response()
}

/// The clients and the groups of the running revision, and `clients.toml` as that revision holds
/// it.
///
/// Two lists, and a client carries the name of its group rather than a copy of the policy. To read
/// what one machine is tested against, take its `group` and find that name in `groups`. The lists
/// answer what a query gets, and `file` answers what the file says.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientPolicy {
    /// Every client this revision names, `default` first.
    pub clients: Vec<ClientRow>,
    /// Every group this revision holds, `default` first.
    pub groups: Vec<ClientGroup>,
    /// `clients.toml` as the running revision holds it, in the shape that a change of the file
    /// takes back. A top-level key the file leaves out is left out here too, and a key that an
    /// entry leaves out is `null`. A file that is not there is an object with no key.
    ///
    /// It differs from the lists in three places. The lists name `default` as a client, give the
    /// group of a client that names none, and count the entries of a group that the file lists.
    pub file: config::raw::Clients,
}

/// One client, the group whose policy applies to it, and the selectors that pick it.
///
/// The selectors are the ones the server matches with, as the running revision checked them, and
/// not the text of the file: `file` of the answer holds that.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientRow {
    /// The name a log row carries. `default` is the client every unmatched query gets.
    pub name: String,
    /// The group this client joined, or `default` where it named none.
    pub group: String,
    /// The source addresses that are this client, sorted, such as `192.168.1.20`. Empty for
    /// `default`.
    pub addresses: Vec<String>,
    /// The prefixes whose addresses are this client, longest first, such as `192.168.20.0/24`. A
    /// prefix of one address reads as the address alone, such as `192.0.2.9`. Empty for
    /// `default`.
    pub subnets: Vec<String>,
    /// The listening addresses of this server that make a query this client, sorted. Empty for
    /// `default`.
    pub arrived_on: Vec<String>,
}

/// One group, as the running revision holds it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientGroup {
    /// What the group is called, which is what a blocked row carries in `block_group`.
    pub name: String,
    /// What the file wrote: `all` for `sources = "all"`, or `named` for a list of ids.
    pub sources: GroupSources,
    /// Which sources that is in this revision, in the order they are tried.
    ///
    /// Beside the word rather than instead of it. `all` follows a source added tomorrow and a
    /// list does not, so an answer holding the resolved list alone cannot say whether the next
    /// revision changes this group.
    pub resolved_sources: Vec<String>,
    /// Whether anything is tested for this group at all. `false` blocks nothing, including the
    /// names the group itself names.
    pub blocking: bool,
    /// How many names of its own this group blocks, above the baseline entries.
    pub blocks: usize,
    /// How many names of its own this group allows.
    pub allows: usize,
    /// What a blocked answer is for this group: `zero`, `nodata`, `nxdomain` or `address`.
    ///
    /// Absent where the group names no mode, and then the `blocking.toml` answer applies. This is
    /// the group's own setting rather than the answer resolved out of the two files.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub mode: Option<BlockedMode>,
    /// The IPv4 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v4: Option<String>,
    /// The IPv6 address this group answers with, where its mode is `address`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_v6: Option<String>,
    /// Whether this group tests the names inside an answer as well as the name asked for.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies. The
    /// group's own setting rather than the answer resolved out of the two files, the same as
    /// `mode`.
    //
    // Review found the field missing from a route that otherwise described a group whole. A plain
    // comment, because the generated page is for whoever runs the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cname_blocking: Option<bool>,
    /// Whether `use-application-dns.net` is answered NXDOMAIN for this group, which tells Firefox
    /// that this network filters DNS.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies, the
    /// same as `mode`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary: Option<bool>,
    /// What this group does about the two names Apple Private Relay starts up through: `allow` or
    /// `block`.
    ///
    /// Absent where the group names no answer, and then the `blocking.toml` answer applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub private_relay: Option<PrivateRelay>,
}

/// The clients and the groups the server is running, and `clients.toml`.
///
/// Two answers, and `Accept` picks one, the same as `/api/server`. Both read the file of the
/// running revision from the disk, so a copy of `clients.toml` that is damaged fails both.
///
/// Role: any role. On the socket, the server's own uid or root needs no credential. Any
/// role sees the addresses, the subnets and the listening addresses that pick each client, in the
/// lists and in `file`. It is policy rather than content: no query and no address that asked.
#[utoipa::path(
    get,
    path = "/api/clients",
    tag = "clients",
    params(
        ("accept" = Option<String>, Header, description = "`text/plain` answers with the file's own text, comments and all, which is what `PUT` takes back. Anything else answers with the policy and the file as JSON"),
    ),
    responses(
        (
            status = 200,
            body = ClientPolicy,
            description = "The clients, their selectors and the groups of the running revision, and the file as that revision holds it. Any role sees the addresses, the subnets and the listening addresses that pick each client. With `Accept: text/plain` the answer is the file's own text instead, with the same entity tag, and empty text where the running generation has no `clients.toml`",
            headers(("etag" = String, description = "The revision this answer is from, with its record. Send it back as If-Match to write against it")),
            example = json!({"clients": [{"name": "default", "group": "default", "addresses": [], "subnets": [], "arrived_on": []}, {"name": "kids-tablet", "group": "kids", "addresses": ["192.168.1.20"], "subnets": [], "arrived_on": []}], "groups": [{"name": "default", "sources": "all", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 0, "allows": 0}, {"name": "kids", "sources": "named", "resolved_sources": ["hagezi-pro"], "blocking": true, "blocks": 2, "allows": 1, "mode": "nxdomain"}], "file": {"client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "subnets": null, "arrived_on": null, "group": "kids"}], "group": [{"name": "kids", "sources": ["hagezi-pro"], "blocking": null, "allow": ["school.example.org"], "block": ["games.example.net", "video.example.net"], "mode": "nxdomain", "block_v4": null, "block_v6": null, "cname_blocking": null, "canary": null, "private_relay": null}]}}),
        ),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading `clients.toml` of the running revision failed, for either answer"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word on the socket proves a reader here, for `tadoru config show clients.toml`
    // against a running server. Of the routes of `blocking.toml` and `clients.toml`, the socket's
    // word counts for these eight alone.
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }

    // From the snapshot, so this answers the policy the query path is using. The text, `file` and
    // the tag are of its revision, read from its generation and not from the config root, which
    // can hold an edit nobody adopted.
    let snapshot = state.live.snapshot();
    if wants_text(&headers) {
        return file_text_at(&state, SettingsFile::Clients, snapshot.revision).await;
    }
    // The file as it was written, because a checked group holds compiled entries and not the
    // names. A file that cannot be read is a 500 rather than an answer without it, which a form
    // would save as no clients.
    let file = match clients_file_at(&state, snapshot.revision).await {
        Ok(file) => file,
        Err(problem) => return problem,
    };
    // What `sources = "all"` means in this revision. Every source `blocking.toml` defines, in the
    // order the file wrote them, which is the order the binary builds the keys in
    // (`build_groups` in `tadoru/src/main.rs`).
    let every: Vec<String> = snapshot
        .blocking
        .sources()
        .iter()
        .map(|source| String::from(source.id().as_str()))
        .collect();
    let groups: Vec<ClientGroup> = snapshot
        .clients
        .groups()
        .iter()
        .map(|group| ClientGroup {
            name: String::from(group.name.as_str()),
            sources: GroupSources::from(&group.sources),
            resolved_sources: match &group.sources {
                config::clients::Selection::AllEnabled => every.clone(),
                // Every id here names a source this revision defines, because a group naming one
                // nothing defines is a refused revision.
                config::clients::Selection::Only(named) => {
                    named.iter().map(|id| String::from(id.as_str())).collect()
                }
            },
            blocking: group.blocking,
            blocks: group.entries.block_rules(),
            allows: group.entries.allow_rules(),
            mode: group.blocked.map(BlockedMode::from),
            block_v4: group
                .blocked
                .and_then(|blocked| blocked.v4())
                .map(|four| four.to_string()),
            block_v6: group
                .blocked
                .and_then(|blocked| blocked.v6())
                .map(|six| six.to_string()),
            cname_blocking: group.cname_blocking,
            canary: group.canary,
            // The word the file writes rather than the bool the code checks, because an answer
            // that a command sends back has to read as the file it came from.
            private_relay: group.private_relay_blocked.map(PrivateRelay::of),
        })
        .collect();
    let table = snapshot.clients.clients();
    let clients: Vec<ClientRow> = table
        .rows()
        .map(|(id, name, group)| {
            let selectors = table.selectors(id);
            let shown = |addresses: &[std::net::IpAddr]| -> Vec<String> {
                addresses.iter().map(ToString::to_string).collect()
            };
            ClientRow {
                name: String::from(name.as_str()),
                // The name of that group, or `default` for an id the group list does not hold. One
                // file is checked as one value, so a published snapshot cannot disagree with itself.
                // `pipeline::Groups::at` answers the same way for an id past its end, so this answers
                // what the query path does to that client rather than a refusal about it.
                group: String::from(
                    snapshot
                        .clients
                        .group(group)
                        .map_or(tadoru_core::GroupName::default_group(), |found| {
                            found.name.clone()
                        })
                        .as_str(),
                ),
                addresses: shown(selectors.addresses()),
                subnets: selectors
                    .subnets()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                arrived_on: shown(selectors.arrived_on()),
            }
        })
        .collect();
    let revision = snapshot.revision;
    drop(snapshot);

    tagged(
        &state,
        revision,
        Json(ClientPolicy {
            clients,
            groups,
            file,
        }),
    )
    .await
}

/// Change the clients or the groups of `clients.toml` that this names, and leave the rest of the
/// file alone.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    patch,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = crate::setting_rules::ClientsPatch,
        description = "The lists to change, `client`, `group` or both, as `file` of `GET /api/clients` gives them. A list left out is left alone. A list goes whole as a list of objects and replaces every block of it, in place, with the keys in the order of the manual and a key at its default left out. A key of an entry sent as `null` is left out of the entry. The comment lines above each block stay by place, and those inside a block are lost. A list equal to the one that runs changes nothing, so `file` of a read sent back spends no revision. An empty list or `null` takes every block out. The two lists are checked together and with `blocking.toml`, so a group renamed goes in one body with the clients that name it. A server that has no `clients.toml` gets one with the first change that writes an entry, and a change that leaves it empty adds none and spends no revision",
        example = json!({"group": [{"name": "kids", "sources": ["hagezi-pro"], "block": ["games.example.net"]}], "client": [{"name": "kids-tablet", "addresses": ["192.168.1.20"], "group": "kids"}]}),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:5c7e02a9d14b3f68e1a0b7c4"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), or a change already refused"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A client, a group or a list the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn patch_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let body = match crate::problem::text_of(&body) {
        Ok(body) => body,
        Err(problem) => return problem.into_response(),
    };
    // The payload comes from the body and the file alone. The applier checks the two files
    // together under its lock, so a change of `blocking.toml` that races this one sees its result.
    let keep = charge.map(|axum::Extension(charge)| charge);
    patch_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        Vec::new(),
        keep,
    )
    .await
}

/// Replace `clients.toml` with the text in the body.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs none.
#[utoipa::path(
    put,
    path = "/api/clients",
    tag = "configuration",
    params(
        ("if-match" = Option<String>, Header, description = "The ETag of a read of the configuration, as the read gave it, or a list of such tags. It names the revision and its record. A change written against a tag that does not run is refused with 409"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers with the first outcome rather than applying it twice"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = String,
        content_type = "text/plain",
        description = "The whole file, as its own text. Not JSON: this replaces the file, comments and all, byte for byte. Any content type is taken. The file is checked whole and with `blocking.toml`. A server that has no `clients.toml` gets one, and an empty body writes an empty file, so no client and no group but `default` is left",
        example = "# the devices of the house\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\n[[client]]\nname = \"kids-tablet\"\naddresses = [\"192.168.1.20\"]\ngroup = \"kids\"\n",
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the revision it became", example = json!({"revision": 2, "command": "api:4b8e1f06c27d93a5e0c1b7d2"})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body or a header this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change the configuration, or a session cookie without its forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused (`already-refused`) by its key, while the same text sent again without a key is judged again, or a key that names a change of the records of a zone"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A file the server cannot use, a key that `clients.toml` does not take, or a file that disagrees with `blocking.toml`: a group naming a source it does not define, or a group gone that one of its `[[regex]]` rules names"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn replace_clients(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // The credential first, then the body, as for `/api/blocking`. The applier checks the file
    // whole and with `blocking.toml` under its lock, so a change of that file that races this one
    // sees its result.
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let keep = charge.map(|axum::Extension(charge)| charge);
    replace_file(
        &state,
        &headers,
        SettingsFile::Clients,
        &body,
        &caller,
        keep,
    )
    .await
}

/// What a range query asks for.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Range {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means the
    /// oldest row the log still holds.
    #[param(example = 1789134000000_i64)]
    pub from: Option<i64>,
    /// To this moment, in milliseconds since the Unix epoch. Left out, there is no upper end, so a
    /// row of the current second, or one with an `at` ahead of the clock of this server, comes
    /// too.
    #[param(example = 1789137600000_i64)]
    pub to: Option<i64>,
    /// One client's address. Leave it out for every client.
    #[param(example = "192.0.2.10")]
    pub client: Option<String>,
    /// One name, in any case: the log holds each name in lower case. Letters outside ASCII are
    /// refused: send the `xn--` form of the name. With `store_names` off, a new row holds no
    /// name, and this does not find it.
    pub name: Option<String>,
    /// With `name`: `true` finds the names under it too, on a boundary of labels. `false` by
    /// default. Not without `name`, and not with the root.
    #[param(value_type = Option<bool>)]
    pub subtree: Option<String>,
    /// Part of a name, in any case: the rows whose name holds this text. It is a plain substring
    /// with no wildcard, so `%` and `_` are characters too. It matches the name as the log writes
    /// it: in lower case, with its last dot, and with a byte outside ASCII as its escape, such as
    /// `\195`. 1 to 255 characters from `!` to `~`: a rule of the search, so a name with many
    /// escapes can be longer. It combines with every other filter, and `name` and `subtree` work
    /// as before. With `store_names` off, a new row holds no name, and this does not find it.
    #[param(max_length = 255, min_length = 1)]
    pub name_contains: Option<String>,
    /// Record types by name, such as `AAAA` or `TYPE65`, or by number, separated by commas: any of
    /// them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub qtype: Option<String>,
    /// Response codes by name, such as `SERVFAIL` or `RCODE23`, or by number up to 4095,
    /// separated by commas: any of them matches. 16 at most.
    #[param(value_type = Option<Vec<String>>, style = Form, explode = false)]
    pub rcode: Option<String>,
    /// `true` finds the failed answers: a query, not blocked, with a code other than NOERROR and
    /// NXDOMAIN. `false` finds every other row.
    #[param(value_type = Option<bool>)]
    pub failure: Option<String>,
    /// Sources, separated by commas: any of them matches. `cache`, `stale`, `synthesized`,
    /// `forwarded`, `recursed`, `local` or `blocked`. 16 at most.
    #[param(value_type = Option<Vec<QuerySource>>, style = Form, explode = false)]
    pub source: Option<String>,
    /// Policies, separated by commas: any of them matches. `applied`, `bypassed`, `disabled`
    /// or `group-off`. 16 at most.
    #[param(value_type = Option<Vec<QueryPolicy>>, style = Form, explode = false)]
    pub policy: Option<String>,
    /// One group, as `client_group` names it. A row of a build before that column has none, and
    /// neither has a new row written with `store_clients` off, so this does not find them.
    pub group: Option<String>,
    /// One client, as `client_name` names it. A new row written with `store_clients` off has
    /// none, so this does not find it.
    pub client_name: Option<String>,
    /// How many rows at most, in the order of `sort` and `order`, from 1 to 1000. A thousand by
    /// default. 0 reads as 1, and more than 1000 as 1000. The answer says the number it used in
    /// `limit`.
    #[param(example = 100)]
    pub limit: Option<usize>,
    /// What the rows are sorted by: `time`, when the query arrived, or `duration`, how long the
    /// answer took. `time` by default. Rows of equal duration are sorted by time, in the same
    /// direction.
    #[param(value_type = Option<QuerySort>)]
    pub sort: Option<String>,
    /// Which way the rows run: `desc`, the newest or the slowest first, or `asc`, the oldest or
    /// the fastest first. `desc` by default.
    #[param(value_type = Option<QueryOrder>)]
    pub order: Option<String>,
    /// Walk on to the next page, in the order of `sort` and `order`: the `before` of the answer
    /// before, sent back as it came. Newest first, that is the older rows. It holds the place that
    /// the walk reached and the newest row it can give, so a row written since is left to
    /// `after`, and each row comes once. A cursor of another `sort` or `order` is refused
    /// (`bad-cursor`). Not with `after`.
    #[param(example = "v1.1789137500000.120.130")]
    pub before: Option<String>,
    /// Read the rows written since: the `after` of the answer before, sent back as it came. A row
    /// that the server wrote late comes here whatever its `at`. It reads under any `sort` and
    /// `order`, and its rows come in that order. Not with `before`.
    pub after: Option<String>,
}

/// One row of the query log, as the API answers it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Query {
    /// The identifier of the row. The server gives a larger one to each row it writes, and never
    /// gives one twice.
    pub id: i64,
    /// When the query arrived, in milliseconds since the Unix epoch.
    pub at: i64,
    /// Absent for a row written with `store_clients` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
    /// What `clients.toml` calls the client that asked, or `default` when it names none.
    /// Absent for a row written with `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    /// The group whose policy the client ran under, and `default` where no group claims the
    /// client. Present on every query and update, blocked or not. Absent for a row written with
    /// `store_clients` off, and for a row an older build wrote. A group of one machine is that
    /// machine's name, so `redact` of `client` clears it too.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_group: Option<String>,
    /// The machine that relayed the query, where a load balancer or a proxy named the client in
    /// `client`. Absent for a query that came from its client, for a row written with
    /// `store_clients` off, and for a row an older build wrote.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The name asked for, or for an update the zone, in lower case: the letters A to Z are
    /// folded, and a byte outside ASCII stays as its escape, such as `\195`. A row of this build
    /// or of an earlier release holds it so. Absent for a row written with `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The record type asked for, as its number: 1 is A, 28 is AAAA, 15 is MX.
    pub qtype: u16,
    /// The response code answered: 0 is NOERROR, 2 is SERVFAIL, 3 is NXDOMAIN.
    pub rcode: u16,
    /// How many records the answer carried.
    pub answers: u32,
    /// How long this server took, in microseconds, from arrival to answer.
    pub elapsed_us: u64,
    /// `cache`, `stale`, `synthesized`, `forwarded`, `recursed`, `local` or `blocked`.
    pub source: QuerySource,
    /// Whether the blocking policy ran for this query. `applied` covers a query it ran for,
    /// whether or not a rule matched. `bypassed` is a client in `bypass`, which the policy
    /// skipped entirely. `disabled` is the switch that turns blocking off for a while.
    /// `group-off` is a group that tests nothing. `block_group`, `block_list` and `block_rule`
    /// can be absent under `applied` too, from a query no rule matched, from an operator's own
    /// entry, or from a privacy setting. `block_origin` is absent only for a query no rule
    /// matched, and for a row a build before this column wrote.
    pub policy: QueryPolicy,
    /// Which upstream answered a forwarded or a recursed query: the address and port of the server
    /// whose reply the client got, such as `9.9.9.9:853`, a failure code included, or its name and
    /// port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5 proxy
    /// reaches by its name. For a recursed
    /// query it is the server whose reply ended the walk, not one that referred the walk on. Absent
    /// where no upstream replied, for an answer this server gave from its cache or its zones, for
    /// a failure that this server wrote, for a walk with more steps than its path keeps, for a row
    /// written with `store_names` off, and for a row an older build wrote.
    /// It follows `store_names`, because the servers of a `[[forward]]` name the suffix that the
    /// name is under, and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Which group's policy applied to a blocked query, and `default` where no group claims
    /// the client. On a row that migration 11 or later wrote, it repeats `client_group`. An older blocked row has this and no `client_group`. Absent where the operator asked not to store which machine asked, because a
    /// group of one machine is that machine's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_group: Option<String>,
    /// Which kind of rule blocked it: `source` for a list, `baseline` for a top-level entry of
    /// `blocking.toml`, `group` for an entry of the client's own group, `regex` for a pattern
    /// rule. Two more name no rule at all: `canary` for the Firefox canary domain and
    /// `private-relay` for a Private Relay start-up name. Both carry no list and no rule, because
    /// this server answers those names itself.
    /// Absent for a query nothing blocked, and for a row a build before this column wrote.
    /// Neither privacy setting clears it. The four rule words name a kind of rule rather than a
    /// machine or a name. `canary` and `private-relay` do name their names, because each built-in
    /// rule has one. They stay anyway, because every Firefox and every Apple device asks those
    /// names on every network it joins. A source id can be any name, so the word is its own column
    /// rather than a value in `block_list`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub block_origin: Option<QueryBlockOrigin>,
    /// The source that holds the rule that blocked it. Absent for an operator's own entry and
    /// for a pattern rule, because neither belongs to a list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_list: Option<String>,
    /// The rule as this server compiled it, which is `name` or `*.name`, or the pattern where a
    /// pattern rule blocked it. A rule is a name, so it is absent for a row written with
    /// `store_names` off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_rule: Option<String>,
    /// Which name matched, where that is not the name in the question. A query for one name can
    /// come back as an alias chain that ends at a blocked name, and this says which name that was.
    /// Absent for a query the question's own name blocked, and for a row written with `store_names`
    /// off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_name: Option<String>,
    /// The alias chain the block sits in: the names of it, the question's name first. It is a
    /// list here, because the column holds a list. A block that a name of a chain caused carries
    /// this beside `block_name`. Absent where the question's own name blocked the query, absent
    /// for a row written with `store_names` off, and absent for a chain too long for the column.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<String>>,
    /// The Extended DNS Error codes the client received, as numbers in the order they went out:
    /// 6 is DNSSEC Bogus, 15 is Blocked, 20 is Not Authoritative. Empty for an answer that
    /// carried none, and for a query with no OPT record. Absent for a row a build before this
    /// field wrote, because that build did not record the codes it sent. The text of each code
    /// is not kept. Neither privacy setting clears the numbers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extended_errors: Option<Vec<u16>>,
    /// What kind of request the row records: `query` for a question, `update` for a dynamic
    /// update. An update names the zone it changes in `name`, with `qtype` 6, and the code of its
    /// answer. `source` is `local` for it, and `policy` means nothing for it. Every row a build
    /// before this field wrote is a `query`. Neither privacy setting clears it.
    pub kind: QueryKind,
    /// The path of the answer: each exchange that forwarding or recursion had with a server for
    /// this query, in the order they started, and how many steps were left out. A query that
    /// coalesced with another holds the path of the one resolution that answered both. A stale
    /// answer that went out because its refresh failed holds the path of that refresh. A stale
    /// answer that went out while its refresh still ran, one whose refresh did not start, and one
    /// held after a failure have none. Absent where no resolution sent anything, such as an
    /// answer from the cache or from a zone of this server, for a row written
    /// with `store_names` off, and for a row an older build wrote. It follows `store_names`,
    /// because its steps name the zones that a walk crossed and the servers of a `[[forward]]`,
    /// and the redaction of `name` clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<QueryPath>,
    /// The transport that the query or the update came over: `udp`, `tcp`, `tls` (DNS over TLS),
    /// `https` (DNS over HTTPS on HTTP/2 or HTTP/1.1, `doh.sock` included), `quic` (DNS over QUIC)
    /// or `h3` (DNS over HTTPS on HTTP/3). A row over HTTP/3 that a build that counted HTTP/3 as
    /// `https` wrote says `https`. Absent for a row written with `store_clients` off, and for a row
    /// that a build that wrote no transport wrote. It follows `store_clients`, because on a network
    /// with one client of DNS over HTTPS it names that machine, and the redaction of `client`
    /// clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<QueryTransport>,
    /// Whether the response that the client got has the AA bit. A zone of this server sets it,
    /// also where an alias in the zone leads to a name outside it that an upstream answered:
    /// such a row is `forwarded` or `recursed` and still has the bit. `false` for an answer from
    /// the cache or from upstream alone, for a failure or a refusal that this server wrote, and
    /// for an update. Absent for a row an older build wrote. Neither privacy setting clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative: Option<bool>,
}

/// The transport that a query came over, as the `transport` of a row of the query log holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum QueryTransport {
    /// DNS over UDP.
    Udp,
    /// DNS over TCP.
    Tcp,
    /// DNS over TLS (RFC 7858).
    Tls,
    /// DNS over HTTPS (RFC 8484).
    Https,
    /// DNS over QUIC (RFC 9250).
    Quic,
    /// DNS over HTTPS on HTTP/3 (RFC 8484, RFC 9114).
    #[serde(rename = "h3")]
    Http3,
}

impl From<tadoru_core::Transport> for QueryTransport {
    /// With no catch-all, so a transport that the server adds fails to compile here until the
    /// schema has a word for it.
    fn from(transport: tadoru_core::Transport) -> Self {
        match transport {
            tadoru_core::Transport::Udp => Self::Udp,
            tadoru_core::Transport::Tcp => Self::Tcp,
            tadoru_core::Transport::Tls => Self::Tls,
            tadoru_core::Transport::Https => Self::Https,
            tadoru_core::Transport::Quic => Self::Quic,
            tadoru_core::Transport::Http3 => Self::Http3,
        }
    }
}

/// What a range query answered, and whether it is the whole answer.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Queries {
    /// The rows, in the order of `sort` and `order`. One answer reads 65 536 rows of the log at
    /// most, so it can hold fewer rows than `limit`, or none, and still carry `before`.
    pub rows: Vec<Query>,
    /// How many rows were dropped inside the interval asked for.
    ///
    /// Not zero means the answer is incomplete, and by how much. A log with gaps
    /// and no way to know is worse than one that says how many rows it lost.
    pub dropped_in_range: u64,
    /// Send this as `before`, with the same `sort` and `order`, for the next page: the next older
    /// one newest first. Absent where the walk reached its end, and in the answer of an `after`
    /// read, which keeps the `before` it had. Present where the walk stopped at the rows that one
    /// answer reads, with no row or a few.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "v1.1789137428125.99.130")]
    pub before: Option<String>,
    /// Send this as `after` to read the rows written since this answer. On a `before` read, it is
    /// the `after` of the first page of the walk, so a client that polls keeps the `after` of its
    /// own last poll rather than take this one.
    #[schema(example = "v1.130")]
    pub after: String,
    /// Whether the log held no row past `after` at this read, so a poll with `after` has nothing
    /// more to read yet. `false` means more rows wait: ask again with `after` at once. An `after`
    /// read that stopped at the rows that one answer reads answers `false`, though it can hold no
    /// row. On a `before` read, it says so of the `after` of the first page of the walk.
    pub caught_up: bool,
    /// The most rows that this answer holds, from 1 to 1000: the `limit` asked for, as the
    /// server read it.
    pub limit: usize,
    /// What the rows are sorted by, as the server read `sort`.
    #[schema(value_type = QuerySort)]
    pub sort: String,
    /// Which way the rows run, as the server read `order`.
    #[schema(value_type = QueryOrder)]
    pub order: String,
    /// How many rows this answer passed over because this build cannot read them, such as a row
    /// that a newer build wrote. The cursors still move past them. Not zero means the rows are
    /// incomplete, and by how much.
    pub unreadable: u64,
}

/// What was asked, and answered, between two moments, a page at a time.
///
/// A first read sends no cursor and gets the newest rows. Send the `before` of an answer for the
/// next older page, and its `after` to poll for the rows written since. Each row comes once
/// across the pages of one walk. A cursor carries no filter: change a filter, and an old cursor
/// reads the new filter from its place.
///
/// `sort` and `order` give another order, such as the slowest answers first with
/// `sort=duration`. A `before` walks on in the order it was made in, so send it back with the
/// same `sort` and `order`. An `after` reads the rows written since under any order.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/queries",
    tag = "query log",
    params(Range),
    responses(
        (status = 200, body = Queries, description = "The rows, in the order of `sort` and `order`", example = json!({"rows": [{"id": 99, "at": 1789137428125_i64, "client": "192.0.2.10", "name": "example.com.", "qtype": 1, "rcode": 0, "answers": 2, "elapsed_us": 14213, "source": "forwarded", "policy": "applied", "extended_errors": [], "kind": "query"}], "dropped_in_range": 0, "after": "v1.130", "caught_up": true, "limit": 100, "sort": "time", "order": "desc", "unreadable": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range, a filter, a `sort` or an `order` this cannot read, with what it takes, `subtree` without `name` or with the root, a `name_contains` that is empty, longer than 255 characters, or holds a space, a control character or a letter outside ASCII, a cursor that is not one of this server or is of another `sort` or `order` (`bad-cursor`), or both `before` and `after`"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "This read got no place within 1 second (`busy`), with `Retry-After: 1`. Two reads at once hold a place: a read with no cursor that has any filter, or `sort=duration`; every read with `before`; and a read with `after` that has any filter, a `from` above 0, or a `to` below 9223372036854775807. A read with `after`, no filter, no `from` above 0 and no lower `to` takes no place in either `sort`"),
    ),
)]
async fn queries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<Range>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    // Every role reads the log, including `viewer`. That is what `viewer` is for.
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read at all, such as `before` sent twice or a `limit` that is not a
    // number, is a problem document too, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "each parameter of the query log comes once, and from, to and limit are numbers",
        )
        .into_response();
    };

    let Some(store) = state.queries.clone() else {
        return Problem::unavailable(NOTHING_TO_READ).into_response();
    };

    // No upper end where `to` is left out. A default of now, from the clock of this server, drops a
    // row of the current second, and a row whose `at` is ahead of that clock, from the first read
    // and then from every poll, which moves past its `id`. Found by review.
    let to = asked.to.unwrap_or(i64::MAX);
    let from = asked.from.unwrap_or(0);
    if from > to {
        return Problem::bad_request(format!("{from} is after {to}, so that range holds nothing"))
            .into_response();
    }
    let filter = match query_filter::filter_of(&asked) {
        Ok(filter) => filter,
        Err(problem) => return problem.into_response(),
    };
    let order = match query_cursor::order_of(asked.sort.as_deref(), asked.order.as_deref()) {
        Ok(order) => order,
        Err(problem) => return problem.into_response(),
    };
    let cursor =
        match query_cursor::cursor_of(asked.before.as_deref(), asked.after.as_deref(), order) {
            Ok(cursor) => cursor,
            Err(problem) => return problem.into_response(),
        };
    // The reader reads 0 as 1 and caps the rest at its most.
    let limit = asked.limit.unwrap_or(query_log::MAX_PAGE);
    // A read that `Filter::scans` names can read up to the bound of a page in rows that it does
    // not give. [`crate::SCANNING_AT_ONCE`] run at once. One that finds no place free waits in
    // turn for [`crate::SCANNING_WAIT`], then answers 429. The permit goes into the read and ends
    // with it, so a caller that goes away holds it until its page is read, one page at most.
    let scanning = if filter.scans(from, to, order, cursor) {
        match std::sync::Arc::clone(&state.scanning).try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                tracing::debug!("a read of the query log waits for a place");
                let taking = std::sync::Arc::clone(&state.scanning).acquire_owned();
                match tokio::time::timeout(crate::SCANNING_WAIT, taking).await {
                    Ok(Ok(permit)) => Some(permit),
                    _ => return scanning_busy(),
                }
            }
        }
    } else {
        None
    };

    // On a blocking thread, and through the read-only connection: a month of
    // history is a slow query and it must not stall ingestion.
    let read = tokio::task::spawn_blocking(move || {
        let _scanning = scanning;
        store
            .reader()?
            .sorted(from, to, &filter, order, cursor, limit)
    })
    .await;

    match read {
        Ok(Ok(page)) => Json(Queries {
            rows: page
                .rows
                .into_iter()
                .map(|query_log::Logged { id, row }| Query {
                    id,
                    at: row.at,
                    client: row.client.map(|address| address.to_string()),
                    client_name: row.client_name,
                    client_group: row.client_group,
                    via: row.via.map(|address| address.to_string()),
                    name: row.name,
                    qtype: row.qtype,
                    rcode: row.rcode,
                    answers: row.answers,
                    elapsed_us: row.elapsed_us,
                    source: QuerySource::from(row.source),
                    policy: QueryPolicy::from(row.policy),
                    upstream: row.upstream,
                    block_group: row.block_group,
                    block_origin: row.block_origin.map(QueryBlockOrigin::from),
                    block_list: row.block_list,
                    block_rule: row.block_rule,
                    block_name: row.block_name,
                    // The column holds the list as JSON text, and this answer holds it as a
                    // list: a client that had to parse a string out of a parsed answer would be
                    // parsing JSON twice. Text that does not read as a list of names answers
                    // `None` rather than a row nobody can read, which nothing this server writes
                    // produces. Found by review.
                    chain: row
                        .chain
                        .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok()),
                    extended_errors: row.extended_errors,
                    kind: QueryKind::from(row.kind),
                    // An object here, for the reason `chain` gives, and absent where the text does
                    // not read.
                    path: row.path.as_deref().and_then(query_path::path_of),
                    transport: row.transport.map(QueryTransport::from),
                    authoritative: row.authoritative,
                })
                .collect(),
            dropped_in_range: page.dropped_in_range,
            before: page.before.map(query_cursor::before_text),
            after: query_cursor::after_text(page.after),
            caught_up: page.caught_up,
            limit: page.limit,
            sort: query_cursor::sort_word(order.sort).to_string(),
            order: query_cursor::direction_word(order.direction).to_string(),
            unreadable: page.unreadable,
        })
        .into_response(),
        // The cursor's order was checked above, and `state` checks it again. Its refusal is the
        // same 400.
        Ok(Err(state::StoreError::Refused { problem })) => {
            query_cursor::refused(&problem).into_response()
        }
        Ok(Err(error)) => {
            Problem::query_log("The query log could not be read", NOTHING_TO_READ, &error)
                .into_response()
        }
        Err(error) => Problem::storage(
            "The query log could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// What a redaction asks for.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct Redact {
    /// Which column to clear: `name` or `client`.
    pub column: String,
    /// Also drop the aggregates built from that column. Off by default.
    ///
    /// A cleared row and a kept top list leave the value readable in the list. Somebody
    /// asking for a value to be gone means the list too.
    ///
    /// A redaction of `client`, with or without `purge`, keeps the `devices` and `transports`
    /// counts of `GET /api/stats/hourly`. A count names no address, so the counts of an hour stay
    /// right. But on a network with one client of DNS over HTTPS, the `https` count of an hour
    /// still says when that machine asked, and how much.
    #[serde(default)]
    pub purge: bool,
}

/// What a redaction did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Redacted {
    /// Which column was cleared: `name` or `client`.
    pub column: QueryColumn,
    /// How many rows changed.
    pub rows: usize,
    /// What is left that carries the value, which is zero unless something was
    /// written while this ran.
    pub still_carried: u64,
}

/// Clear a column in the rows already written.
///
/// Turning a privacy setting off stops new rows carrying a value.
/// This clears the rows that are already there. It is written
/// down in the query log's own record, because clearing a column is a thing somebody
/// did.
///
/// First it measures what it can write, about the size of the rows of the log and of the index of
/// the column, and refuses with 507 `no-room` where the disk does not hold that: nothing is
/// cleared, and the detail names both figures.
///
/// A redaction of `client` keeps the counts of each hour first, by the privacy settings. Before
/// the query log has read them it answers 503 `privacy-not-read`, and clears and records nothing.
/// A running server reads them before it serves the API, so it does not send this answer: it is
/// a guard.
///
/// Role: `operator` or `admin`.
#[utoipa::path(
    post,
    path = "/api/queries/redact",
    tag = "query log",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = Redact, example = json!({"column": "client", "purge": false})),
    responses(
        (status = 200, body = Redacted, description = "The column is clear", example = json!({"column": "client", "rows": 2, "still_carried": 0})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A column this build does not know"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role that is not allowed to change anything, or a session cookie without its forgery token"),
        (status = 507, body = Problem, content_type = "application/problem+json", description = "Too little free space for what the redaction can write, on the disk of the query log or of its temporary files (`no-room`). Nothing was cleared, and the detail names both figures"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), it is still opening its database (`query-log-starting`), or it has not read the privacy settings yet, which a redaction of `client` needs (`privacy-not-read`). That last one cleared nothing and recorded nothing. A running server reads the settings before it serves the API, so it does not send this answer: it is a guard"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn redact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A change to what is stored, so it needs a role that changes things. Not the
    // administrator role: removing data is what an operator does with the log they
    // are responsible for.
    let caller = match auth::writer(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: Redact = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };

    let Some(column) = query_log::Column::from_label(&asked.column) else {
        return Problem::bad_request(format!(
            "{:?} is not a column this server can clear. It is name or client",
            asked.column
        ))
        .into_response();
    };
    let (Some(log), Some(store)) = (state.query_log.clone(), state.queries.clone()) else {
        return Problem::unavailable(NOTHING_TO_CLEAR).into_response();
    };

    let who = caller.name.clone();
    let purge = asked.purge;
    let at = now_seconds().saturating_mul(1000);
    // On a blocking thread: this waits for the writer thread to reach the request,
    // and the writer is finishing whatever batch it holds.
    let clearing = tokio::task::spawn_blocking(move || {
        let rows = log.redact(column, purge, &who, at)?;
        let still_carried = store.carrying(column)?;
        Ok::<(usize, u64), state::StoreError>((rows, still_carried))
    });

    // The same honest answer a slow configuration change gets. Giving up on the
    // wait does not cancel the clearing, so this says the outcome is unknown rather
    // than that it failed. Found by review.
    let done = match tokio::time::timeout(WRITE_TIMEOUT, clearing).await {
        Ok(done) => done,
        Err(_) => {
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "still-clearing",
                "The column may still be being cleared",
                format!(
                    "the query log's writer has held this for {} seconds. Read \
                     /api/queries to see whether the column is clear",
                    WRITE_TIMEOUT.as_secs()
                ),
            )
            .into_response();
        }
    };

    match done {
        Ok(Ok((rows, still_carried))) => {
            tracing::warn!(
                by = %caller.name,
                column = column.label(),
                rows,
                purge,
                "cleared a column in the query log"
            );
            Json(Redacted {
                column: QueryColumn::from(column),
                rows,
                still_carried,
            })
            .into_response()
        }
        // The fold of a redaction of `client` needs the privacy switches, which the first reload
        // of the configuration gives. It refused before it wrote anything. The
        // server serves the API only after that reload, so this answer is a guard.
        Ok(Err(state::StoreError::PrivacyNotRead)) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "privacy-not-read",
            "The privacy settings are not read yet",
            "the query log has not read the privacy settings yet, and a redaction of client keeps \
             the counts of each hour by them first. Nothing was cleared. The server reads them \
             before it serves the API, so the configuration was not loaded: report this with the \
             server log",
        )
        .into_response(),
        Ok(Err(error)) => match no_room(&error) {
            Some(problem) => problem.into_response(),
            None => Problem::query_log("The column could not be cleared", NOTHING_TO_CLEAR, &error)
                .into_response(),
        },
        Err(error) => Problem::storage(
            "The column could not be cleared",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The 507 of a redaction that found too little room for what it can write, with both figures
/// and without the path of the file. `None` for any other error.
fn no_room(error: &state::StoreError) -> Option<Problem> {
    let detail = match error {
        state::StoreError::NoRoomToRedact {
            column,
            needed,
            free,
            ..
        } => format!(
            "a redaction of {column} can write up to {needed} bytes on the disk of the query \
             log, where {free} are free. Nothing was cleared. Free some space on that disk, and \
             ask again"
        ),
        state::StoreError::NoTempRoomToRedact {
            column,
            needed,
            free,
            ..
        } => format!(
            "a redaction of {column} can write up to {needed} bytes of temporary files in the \
             temporary directory of the query log, where {free} are free. Nothing was cleared. \
             Free some space there, or start the server with SQLITE_TMPDIR set to a directory \
             with room, and ask again"
        ),
        _ => return None,
    };
    Some(Problem::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "no-room",
        "There is not room to clear the column",
        detail,
    ))
}

/// One hour of the aggregates.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Hour {
    /// The start of the hour, in milliseconds since the Unix epoch.
    pub hour: i64,
    /// How many queries arrived in that hour.
    pub queries: u64,
    /// How many of them a blocklist answered.
    pub blocked: u64,
    /// How many the cache answered without asking anybody.
    pub cached: u64,
    /// How many were answered with SERVFAIL, such as after a timeout or where no upstream
    /// answered. `failures` counts every code of a failure.
    pub failed: u64,
    /// How long an answer took, in microseconds, at the middle and the tail. Not an
    /// average: a small number of very slow answers is what a person notices, and it
    /// barely moves a mean.
    pub p50_us: u64,
    /// The slowest answer in the fastest 95 out of 100, in microseconds.
    pub p95_us: u64,
    /// The same for 99 out of 100, which is where a person notices.
    pub p99_us: u64,
    /// How many distinct devices asked. A client that `clients.toml` names counts once, whatever
    /// addresses it used. A client with no name counts once for each address, so a phone with
    /// temporary IPv6 addresses can count more than once. Absent for an hour where no question
    /// names a client, for an hour first counted with `store_clients` off, and for an hour that
    /// an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<u64>,
    /// How many this server answered from a zone that it holds: a `local` answer with the AA bit.
    /// At most `local`. An alias of a zone that an upstream finished counts in `forwarded` or
    /// `recursed` alone. A question of an older build has no AA bit, so the count can be short in
    /// the hour of an upgrade. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative: Option<u64>,
    /// How many were asked upstream. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<u64>,
    /// How many were walked from the root, in the recursive mode. Absent for an hour that an
    /// older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recursed: Option<u64>,
    /// How many answers this server wrote itself: those from a zone, and also a REFUSED or a
    /// SERVFAIL of its own. `local` less `authoritative` is the rest of them. Absent for an hour
    /// that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<u64>,
    /// How many the cache answered past the time to live, because no current answer came. Absent
    /// for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<u64>,
    /// How many were made from denials that the server proved before, with no query upstream.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub synthesized: Option<u64>,
    /// How many failed: not blocked, with a code other than NOERROR and NXDOMAIN. These are the
    /// rows that `failure=true` of `GET /api/queries` finds. `failed` counts SERVFAIL alone.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failures: Option<u64>,
    /// How many came over each transport. Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<HourTransports>,
    /// How many asked for each record type, by its name, such as `A`, `AAAA` or `TYPE65280` for a
    /// number with no name. The 32 most frequent types of the hour, and `other` for the rest, so
    /// the counts sum to `queries`. A name of a type is upper case, so `other` is never one.
    /// Absent for an hour that an older build counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qtypes: Option<BTreeMap<String, u64>>,
    /// How many were answered with each response code, by its name, such as `NOERROR`, `SERVFAIL`
    /// or `RCODE23` for a number with no name. The 16 most frequent codes of the hour, and `other`
    /// for the rest, so the counts sum to `queries`. Absent for an hour that an older build
    /// counted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcodes: Option<BTreeMap<String, u64>>,
    /// Whether the hour is still being counted. It is `true` for the hour that holds now, and for
    /// the hour before it where rows of it wait for a fold. Such an hour comes from the query log,
    /// up to 10 seconds behind it, or from what was folded of it where the hour holds more than
    /// 30 000 rows or the read waited a second for another count. `behind` tells the two apart.
    /// An hour that reads `false` can still change: a later fold, or a row written late into it,
    /// can move its counts.
    pub counting: bool,
    /// Whether the hour answers what was folded of it, though rows of it wait that the answer did
    /// not count: the hour holds more than 30 000 rows, or the read waited a second for another
    /// count. Such an hour can be minutes behind the query log, and `counting` is true too. It is
    /// `false` for an hour counted from the query log, which is 10 seconds behind it at most, and
    /// for every hour that the folding has reached. One exception: after a restart, until the
    /// first fold reaches the rows that the server wrote since, the read cannot tell which rows of
    /// an hour of more than 30 000 rows wait, so such an hour can read `true` though it is folded.
    pub behind: bool,
}

/// The key of the counts of `qtypes` and `rcodes` that the hour leaves out.
const OTHER_KEY: &str = "other";

/// A list of types or codes of an hour as the answer names it: each key by `name`, and the
/// remainder, with every key that `name` cannot name, summed under `other`. A key that names
/// nothing is a value of a damaged or foreign file, and summing it keeps the total equal to
/// `queries`.
fn named(
    list: &[query_log::Tallied],
    name: impl Fn(i64) -> Option<String>,
) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for tallied in list {
        let key = name(tallied.key).unwrap_or_else(|| OTHER_KEY.to_owned());
        let count: &mut u64 = counts.entry(key).or_default();
        *count = count.saturating_add(tallied.queries);
    }
    counts
}

/// The name of a record type, or `None` for a number that is no type.
fn type_name(key: i64) -> Option<String> {
    let value = u16::try_from(key).ok()?;
    Some(dns_proto::RecordType::new(value).to_string())
}

/// The name of a response code, or `None` for a number that is no code.
fn code_name(key: i64) -> Option<String> {
    let value = u16::try_from(key).ok()?;
    dns_proto::Rcode::new(value).map(|code| code.to_string())
}

/// The questions of one hour by the transport that they came over.
///
/// A question with no transport counts in none of them: a question of an older build, and a
/// question written with `store_clients` off. So the sum can be less than `queries`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HourTransports {
    /// DNS over UDP.
    pub udp: u64,
    /// DNS over TCP.
    pub tcp: u64,
    /// DNS over TLS.
    pub tls: u64,
    /// DNS over HTTPS on HTTP/2 or HTTP/1.1, `doh.sock` included. An hour that a build that counted
    /// HTTP/3 as `https` counted holds DNS over HTTPS on HTTP/3 here too.
    pub https: u64,
    /// DNS over QUIC.
    pub quic: u64,
    /// DNS over HTTPS on HTTP/3. 0 for an hour that a build that counted HTTP/3 as `https` counted,
    /// which counted those questions in `https`.
    pub h3: u64,
}

impl From<query_log::Hourly> for Hour {
    fn from(hour: query_log::Hourly) -> Self {
        let parts = hour.breakdown;
        Self {
            hour: hour.hour,
            queries: hour.queries,
            blocked: hour.blocked,
            cached: hour.cached,
            failed: hour.failed,
            p50_us: hour.p50_us,
            p95_us: hour.p95_us,
            p99_us: hour.p99_us,
            devices: hour.devices,
            authoritative: parts.map(|parts| parts.authoritative),
            forwarded: parts.map(|parts| parts.forwarded),
            recursed: parts.map(|parts| parts.recursed),
            local: parts.map(|parts| parts.local),
            stale: parts.map(|parts| parts.stale),
            synthesized: parts.map(|parts| parts.synthesized),
            failures: parts.map(|parts| parts.failures),
            transports: parts.map(|parts| HourTransports {
                udp: parts.transports.udp,
                tcp: parts.transports.tcp,
                tls: parts.transports.tls,
                https: parts.transports.https,
                quic: parts.transports.quic,
                h3: parts.transports.h3,
            }),
            qtypes: hour.qtypes.as_deref().map(|list| named(list, type_name)),
            rcodes: hour.rcodes.as_deref().map(|list| named(list, code_name)),
            counting: hour.counting,
            behind: hour.behind,
        }
    }
}

/// What a range of hours asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct Hours {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means the 744 hours
    /// (31 days) that end with the hour of `to`. A range that holds more than 744 hours is
    /// refused.
    #[param(example = 1789134000000_i64)]
    pub from: Option<i64>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now. Both ends are
    /// inside, so the hour that starts at `to`, or holds it, is in the answer. The next part of a
    /// long range starts at the start of the hour after the hour of the last `to`.
    #[param(example = 1789137600000_i64)]
    pub to: Option<i64>,
}

/// Which list `GET /api/stats/top` answers with.
///
/// The schema's vocabulary for the `kind` parameter. The store has its own type for the
/// same choice, and this one is the wire's: the API says what it accepts without the
/// store having to know about schema documents.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TopKind {
    /// The names that were asked for.
    Domains,
    /// The addresses that asked.
    Clients,
}

/// What a top list asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopOf {
    /// Which list: `domains` for the names asked for, `clients` for the addresses that
    /// asked. `domains` by default.
    // A string in the extractor and an enumeration in the schema. An enumeration here
    // hands a bad value to the framework, which answers without a problem document,
    // while this handler's own message says what the two lists are.
    #[param(value_type = Option<TopKind>, example = "domains")]
    pub kind: Option<String>,
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every
    /// hour the buckets still hold.
    #[param(example = 1789134000000_i64)]
    pub from: Option<i64>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now.
    #[param(example = 1789137600000_i64)]
    pub to: Option<i64>,
    /// How many at most, and a thousand at the very most. A hundred by default, and
    /// everything the list leaves out is summed into one `other` row.
    #[param(example = 20)]
    pub limit: Option<usize>,
}

/// One name or client in a top list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Rank {
    /// The name or the address, or `other` for everything the list left out. That
    /// row is what makes the totals add up.
    pub key: String,
    /// How many queries that name or client accounted for in the range.
    pub queries: u64,
    /// How many of those a blocklist answered.
    pub blocked: u64,
}

/// The busiest names or clients across a range, and how far back the list names them.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TopList {
    /// The busiest first, then one `other` row for what the answer left out.
    pub ranks: Vec<Rank>,
    /// The start of the oldest hour of the range whose list names a key, in milliseconds since
    /// the Unix epoch: a name, or an address for `kind=clients`. An hour before it holds no list,
    /// so its questions are in `other` alone. An hour after it can hold none either. A list goes
    /// for its share of `retention_mib`, oldest hour first, and an hour counted with `store_names`
    /// or `store_clients` off, or a purge, leaves one out. Absent where no hour of the range names
    /// a key. The hour that holds now counts where the answer counted it from the query log. A
    /// quiet hour has no list either, so names were lost only where `GET /api/stats/hourly` shows
    /// an hour with questions before it, or where `names_missing` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = 1789134000000_i64)]
    pub names_since: Option<i64>,
    /// Whether an hour of the range after `names_since` had questions and its list names no key:
    /// it holds no list, because `store_names` or `store_clients` was off then or a purge cleared
    /// it, or `other` alone, because its questions named nothing, or because the log keeps one
    /// question in N (`keep_one_row_in` above 1) and kept no row of the hour. Its questions are in
    /// `other` alone. The hour that holds now counts as for `names_since`. False where `names_since` is
    /// absent: then no hour names a key.
    #[schema(example = false)]
    pub names_missing: bool,
}

/// The most a top list answers with.
pub const MAX_RANKED: usize = 1000;

/// What happened, hour by hour.
///
/// From the buckets, which are kept for five years (1826 days) after the hour they count, so they
/// outlive the rows they were folded from. The hour that holds now, and the hour before it in
/// the minutes after it ended, are counted from the query log where the buckets do not hold all of
/// it yet, and `counting` marks them. One count of them answers every read of the statistics for
/// 10 seconds, so they can be that far behind the log. Such an hour that the read did not count
/// answers what was folded of it, and `behind` marks it. An older hour answers what was folded of
/// it, or is absent, until the folding reaches it.
///
/// One answer holds 744 hours (31 days) at most, so its size has a bound. Ask for a longer
/// range in parts, and start each part at the start of the hour after the hour of the `to` of
/// the part before.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/stats/hourly",
    tag = "statistics",
    params(Hours),
    responses(
        (status = 200, body = Vec<Hour>, description = "The hours, oldest first", example = json!([{"hour": 1789134000000_i64, "queries": 1842, "blocked": 0, "cached": 1201, "failed": 3, "p50_us": 180, "p95_us": 14200, "p99_us": 31000, "devices": 7, "authoritative": 40, "forwarded": 590, "recursed": 0, "local": 44, "stale": 2, "synthesized": 5, "failures": 6, "transports": {"udp": 1610, "tcp": 12, "tls": 160, "https": 48, "quic": 0, "h3": 12}, "qtypes": {"A": 1020, "AAAA": 690, "HTTPS": 110, "PTR": 21, "other": 1}, "rcodes": {"NOERROR": 1700, "NXDOMAIN": 136, "SERVFAIL": 3, "REFUSED": 3}, "counting": false, "behind": false}])),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range this cannot read, or one that holds more than 744 hours (`range-too-long`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn hourly(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<Hours>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read, such as a `from` that is not a number, is a problem document,
    // as on the top lists, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request("from and to come once each, and are whole numbers")
            .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match hourly_window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };

    let read = tokio::task::spawn_blocking(move || store.reader()?.hourly(from, to)).await;
    match read {
        Ok(Ok(hours)) => {
            Json(hours.into_iter().map(Hour::from).collect::<Vec<_>>()).into_response()
        }
        Ok(Err(error)) => Problem::query_log(
            "The buckets could not be read",
            NOTHING_TO_AGGREGATE,
            &error,
        )
        .into_response(),
        Err(error) => Problem::storage(
            "The buckets could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The busiest names or clients across a range.
///
/// From the lists of the hours. The hour that holds now, and the hour before it in the minutes
/// after it ended, come from the query log where the lists do not hold all of it yet, up to 10
/// seconds behind it, as `GET /api/stats/hourly` counts them. With `store_names` or
/// `store_clients` off, such an hour keeps the list that the last fold left, and `other` takes its
/// new questions.
///
/// `names_since` says how far back the lists name anything. The oldest hours lose their lists
/// first, to the share of `retention_mib` that the lists may take, and keep their counts.
/// `names_missing` says whether a later hour with questions names nothing.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/stats/top",
    tag = "statistics",
    params(TopOf),
    responses(
        (status = 200, body = TopList, description = "The busiest first, and how far back the list names them", example = json!({"ranks": [{"key": "example.com.", "queries": 412, "blocked": 0}, {"key": "other", "queries": 118, "blocked": 0}], "names_since": 1789134000000_i64, "names_missing": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A kind or a range this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn top(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<TopOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read, such as a `limit` that is not a number, is a problem document,
    // as on `top-blocked`, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "kind, from, to and limit come once each. from and to are whole numbers, and limit \
             is a whole number from 0",
        )
        .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };

    let kind = asked.kind.as_deref().unwrap_or("domains");
    let Some(which) = query_log::Top::from_label(kind) else {
        return Problem::bad_request(format!(
            "{kind:?} is not a list this server keeps. It is domains or clients"
        ))
        .into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };
    let limit = asked.limit.unwrap_or(100).min(MAX_RANKED);

    let read =
        tokio::task::spawn_blocking(move || store.reader()?.top(which, from, to, limit)).await;
    match read {
        Ok(Ok(found)) => Json(TopList {
            ranks: found
                .ranked
                .into_iter()
                .map(|ranked| Rank {
                    key: ranked.key,
                    queries: ranked.queries,
                    blocked: ranked.blocked,
                })
                .collect(),
            names_since: found.names_since,
            names_missing: found.names_missing,
        })
        .into_response(),
        Ok(Err(error)) => Problem::query_log(
            "The top list could not be read",
            NOTHING_TO_AGGREGATE,
            &error,
        )
        .into_response(),
        Err(error) => Problem::storage(
            "The top list could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// What a list of the most blocked names asks for.
///
/// Of the query: the handler takes it as a `Result`, which hides from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopBlockedOf {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every
    /// hour the buckets still hold.
    #[param(example = 1789134000000_i64)]
    pub from: Option<i64>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now.
    #[param(example = 1789137600000_i64)]
    pub to: Option<i64>,
    /// How many names at most, and a thousand at the very most. A hundred by default, and the
    /// blocked questions the list leaves out are summed into one `other` row.
    #[param(example = 20)]
    pub limit: Option<usize>,
}

/// One blocked name in the list of the most blocked.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BlockedRank {
    /// The name, or `other` for the blocked questions the list left out.
    pub key: String,
    /// How many questions for that name were blocked in the range.
    pub blocked: u64,
}

/// The names with the most blocked questions across a range.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TopBlocked {
    /// The most blocked first, then one `other` row for what the answer left out.
    pub names: Vec<BlockedRank>,
    /// Whether the list is the whole truth. Each hour keeps its 1000 most blocked names, so a
    /// name that was 1001st in each of many hours can have the most blocks in the range and still
    /// be missing. It is `false` where any hour of the range holds a partial list or none: more
    /// than 1000 blocked names in an hour, an hour that an older build counted, an hour counted
    /// with `store_names` off, or an hour whose names a purge of `name` dropped. It is `false`
    /// too for a current hour that the answer took from what was folded of it while rows of it
    /// wait: an hour of more than 30 000 rows, or a read that waited a second for another count.
    /// And it is `false` for an hour of a log that keeps one question in N (`keep_one_row_in`
    /// above 1): its list stands for questions that no row holds.
    pub exact: bool,
    /// The start of the oldest hour of the range whose list names a blocked name, in milliseconds
    /// since the Unix epoch, as on `GET /api/stats/top`. Absent where no hour of the range names
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = 1789134000000_i64)]
    pub names_since: Option<i64>,
    /// Whether an hour of the range after `names_since` had blocked questions and its list names
    /// no blocked name: it holds no list, because `store_names` was off then, a purge cleared it
    /// or an older build counted it, or `other` alone, because its questions named nothing, or
    /// because the log keeps one question in N (`keep_one_row_in` above 1) and kept no blocked row
    /// of the hour. Its blocked questions are in `other` alone. The hour that holds now counts as for
    /// `names_since`. False where `names_since` is absent: then no hour names a blocked name. It
    /// is narrower than `exact`, which is also false for a list cut at 1000 names, an hour before
    /// `names_since` that had blocked questions, and a current hour that the answer did not count
    /// from the query log.
    #[schema(example = false)]
    pub names_missing: bool,
}

/// The names with the most blocked questions across a range.
///
/// Ranked by the blocked questions, so a name that is blocked often and asked less than the
/// busiest names is here, and in the `other` row of `GET /api/stats/top`. The hour that holds
/// now, and the hour before it in the minutes after it ended, come from the query log where the
/// lists do not hold all of it yet, as on `GET /api/stats/top`. `exact` says whether the list is
/// the whole truth, and `names_since` how far back it names anything. `names_missing` says
/// whether a later hour with blocked questions names nothing.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/stats/top-blocked",
    tag = "statistics",
    params(TopBlockedOf),
    responses(
        (status = 200, body = TopBlocked, description = "The most blocked first, and whether the list is exact", example = json!({"names": [{"key": "ads.example.", "blocked": 412}, {"key": "other", "blocked": 18}], "exact": true, "names_since": 1789134000000_i64, "names_missing": false})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range or a limit this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn top_blocked(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<TopBlockedOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read, such as a `limit` that is not a number, is a problem document
    // too, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request(
            "from, to and limit come once each. from and to are whole numbers, and limit is a \
             whole number from 0",
        )
        .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };
    let limit = asked.limit.unwrap_or(100).min(MAX_RANKED);

    let read =
        tokio::task::spawn_blocking(move || store.reader()?.top_blocked(from, to, limit)).await;
    match read {
        Ok(Ok(found)) => Json(TopBlocked {
            names: found
                .names
                .into_iter()
                .map(|ranked| BlockedRank {
                    key: ranked.key,
                    blocked: ranked.blocked,
                })
                .collect(),
            exact: found.exact,
            names_since: found.names_since,
            names_missing: found.names_missing,
        })
        .into_response(),
        Ok(Err(error)) => Problem::query_log(
            "The blocked names could not be read",
            NOTHING_TO_AGGREGATE,
            &error,
        )
        .into_response(),
        Err(error) => Problem::storage(
            "The blocked names could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// What `GET /api/stats/latency` is asked for. The handler takes it as a `Result`, which hides
/// from the document where it is.
#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LatencyOf {
    /// From this moment, in milliseconds since the Unix epoch. Left out, it means every hour that
    /// the buckets still hold. There is no bound of hours.
    #[param(example = 1789134000000_i64)]
    pub from: Option<i64>,
    /// To this moment, in milliseconds since the Unix epoch. The default is now. Both ends are
    /// inside, so the hour that starts at `to`, or holds it, is in the answer.
    #[param(example = 1789137600000_i64)]
    pub to: Option<i64>,
}

/// One band of time: the answers that took at least `from_us` and less than `to_us`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LatencyBand {
    /// The lower edge, in microseconds, inside the band. 0 for the band under 100 µs.
    #[schema(example = 1330)]
    pub from_us: u64,
    /// The upper edge, in microseconds, outside the band. Absent for the last band, 10 s and more.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 1780)]
    pub to_us: Option<u64>,
}

impl From<query_log::bands::Band> for LatencyBand {
    fn from(band: query_log::bands::Band) -> Self {
        Self {
            from_us: band.from_us,
            to_us: band.to_us,
        }
    }
}

/// How long the answers of a range of hours took, at the middle and at the tail.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Latency {
    /// How many answers the figures count: the questions of the hours of the range that keep
    /// their bands of time.
    pub answers: u64,
    /// How many questions the range holds, as `GET /api/stats/hourly` sums them. More than
    /// `answers` where an hour keeps no bands: an hour that an older build counted, before the
    /// bands, and that no new row has reached; an hour of 2^31 questions or more; an hour with a
    /// negative time, which only a damaged file holds; and an hour whose bands in the file do not
    /// read, or do not sum to its questions. Such an hour can come after `since` too.
    pub queries: u64,
    /// The start of the oldest hour of the range that keeps bands, in milliseconds since the Unix
    /// epoch. Absent where no hour of the range keeps them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 1789134000000_i64)]
    pub since: Option<i64>,
    /// Whether an hour of the range is still being counted, as `counting` of
    /// `GET /api/stats/hourly`: the hour that holds now, or the hour before it while the folding
    /// has not reached all of its rows. Such an hour is counted from the query log, up to 10
    /// seconds behind it. Where the hour has more than 30,000 rows, or another read counts it for
    /// longer than 1 second, it answers what was folded of it, which can be minutes behind, and
    /// none of its questions before its first fold. It is true then too, and `behind` says so.
    pub counting: bool,
    /// Whether an hour of the range answers what was folded of it, though rows of it wait that the
    /// figures do not count: the hour holds more than 30,000 rows, or another read counted it for
    /// longer than 1 second. The figures can then be minutes behind the query log, and they hold
    /// none of the questions of such an hour before its first fold. `counting` is true too.
    pub behind: bool,
    /// The band of time that holds the median: at least half of the answers took less than its
    /// `to_us`, and fewer than half took less than its `from_us`. Absent where `answers` is 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50: Option<LatencyBand>,
    /// The band that holds the 95th percentile, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95: Option<LatencyBand>,
    /// The band that holds the 99th percentile, the same way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p99: Option<LatencyBand>,
}

impl From<query_log::Latency> for Latency {
    fn from(read: query_log::Latency) -> Self {
        Self {
            answers: read.answers,
            queries: read.queries,
            since: read.since,
            counting: read.counting,
            behind: read.behind,
            p50: read.p50.map(LatencyBand::from),
            p95: read.p95.map(LatencyBand::from),
            p99: read.p99.map(LatencyBand::from),
        }
    }
}

/// How long the answers of a range of hours took: the 50th, 95th and 99th percentiles.
///
/// Each figure is the band of time that holds it. Each hour keeps how many of its answers took
/// each band of time, in 42 bands: under 0.1 ms, eight bands a decade up to 10 s, and 10 s or
/// more. The bands of the hours add up, so the exact percentile of the same answers is inside the
/// band of the answer. Two edges next to each other differ by at most 34 %. The exact percentiles
/// of each hour stay in `GET /api/stats/hourly`.
///
/// Any range of hours, with no bound: the answer has one size. Hours that an older build counted
/// keep no bands, and are left out: `answers` against `queries` says so, and `since` names the
/// oldest hour that keeps them. The hour that holds now is counted as on `GET /api/stats/hourly`.
///
/// Role: any role.
#[utoipa::path(
    get,
    path = "/api/stats/latency",
    tag = "statistics",
    params(LatencyOf),
    responses(
        (status = 200, body = Latency, description = "The band of each percentile, and the answers that they count", example = json!({"answers": 51234, "queries": 51300, "since": 1789134000000_i64, "counting": true, "behind": false, "p50": {"from_us": 0, "to_us": 100}, "p95": {"from_us": 31600, "to_us": 42200}, "p99": {"from_us": 10000000}})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A range this cannot read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The query log is not running (`unavailable`), or it is still opening its database (`query-log-starting`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading the query log failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn latency(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<LatencyOf>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(&state, &headers, client, now_seconds).await {
        return problem.into_response();
    }
    // A query that does not read is a problem document, and it comes after the credentials.
    let Ok(axum::extract::Query(asked)) = asked else {
        return Problem::bad_request("from and to come once each, and are whole numbers")
            .into_response();
    };
    let Some(store) = state.queries.clone() else {
        return no_stats().into_response();
    };
    let (from, to) = match window(asked.from, asked.to) {
        Ok(window) => window,
        Err(problem) => return problem.into_response(),
    };

    let read = tokio::task::spawn_blocking(move || store.reader()?.latency(from, to)).await;
    match read {
        Ok(Ok(found)) => Json(Latency::from(found)).into_response(),
        Ok(Err(error)) => Problem::query_log(
            "The bands of time could not be read",
            NOTHING_TO_AGGREGATE,
            &error,
        )
        .into_response(),
        Err(error) => Problem::storage(
            "The bands of time could not be read",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The range a stats question asks about, checked.
fn window(from: Option<i64>, to: Option<i64>) -> Result<(i64, i64), Problem> {
    let to = to.unwrap_or_else(|| now_seconds().saturating_mul(1000));
    let from = from.unwrap_or(0);
    if from > to {
        return Err(Problem::bad_request(format!(
            "{from} is after {to}, so that range holds nothing"
        )));
    }
    Ok((from, to))
}

/// The most hours that one answer of `GET /api/stats/hourly` holds: 744, which is 31 days.
///
/// Each hour of the answer carries its counts and its lists, so an answer over every hour that the
/// buckets hold has no bound on its size. The console asks for 24 hours, 7 days or 30 days, 720
/// hours at most, and 744 holds the longest of them with a day to spare. The maintainer chose
/// this on 2026-11-03.
///
/// The bound counts the hours that the answer can hold, and not the time between the ends. Both
/// ends are inside, so a range of exactly 744 hours from the start of an hour holds 745 starts of
/// an hour, which is one too many. Review found it.
pub const MAX_HOURLY_HOURS: i64 = 744;

/// One hour, in milliseconds.
const HOUR_MS: i64 = 60 * 60 * 1000;

/// The first start of an hour at or after `from`, in milliseconds.
fn first_start(from: i64) -> i64 {
    let hours = from.div_euclid(HOUR_MS) + i64::from(from.rem_euclid(HOUR_MS) != 0);
    hours.saturating_mul(HOUR_MS)
}

/// How many starts of an hour lie in `from..=to`: the buckets that a read of the range can find.
fn hours_in(from: i64, to: i64) -> i64 {
    let first = first_start(from) / HOUR_MS;
    let last = to.div_euclid(HOUR_MS);
    last.saturating_sub(first).saturating_add(1)
}

/// The range of `GET /api/stats/hourly`, checked: [`window`], with `from` at the start of the
/// hour 743 hours before the hour of `to` where it is left out, so the default holds 744 hours,
/// and a range that holds more than [`MAX_HOURLY_HOURS`] refused.
fn hourly_window(from: Option<i64>, to: Option<i64>) -> Result<(i64, i64), Problem> {
    let to = to.unwrap_or_else(|| now_seconds().saturating_mul(1000));
    let from = from.unwrap_or_else(|| {
        to.div_euclid(HOUR_MS)
            .saturating_sub(MAX_HOURLY_HOURS - 1)
            .saturating_mul(HOUR_MS)
    });
    let (from, to) = window(Some(from), Some(to))?;
    let hours = hours_in(from, to);
    if hours > MAX_HOURLY_HOURS {
        // The first part ends at the start of its last hour. The next part starts at the start of
        // the hour after the hour of that `to`, whether or not that `to` is on the hour.
        let first = first_start(from);
        let part_to = first.saturating_add((MAX_HOURLY_HOURS - 1).saturating_mul(HOUR_MS));
        let next = part_to.saturating_add(HOUR_MS);
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "range-too-long",
            "The range is too long",
            format!(
                "a range of hourly counts holds 744 hours (31 days) at most, and {from} to {to} \
                 holds {hours}. Both ends are inside. Ask for {from} to {part_to} first, and start \
                 the next part at {next}, the start of the hour after the hour of that to"
            ),
        ));
    }
    Ok((from, to))
}

/// The one answer when there is no query log to aggregate.
fn no_stats() -> Problem {
    Problem::unavailable(NOTHING_TO_AGGREGATE)
}

/// The 429 of a read that `Filter::scans` names and that got no place within
/// [`crate::SCANNING_WAIT`]. It promises nothing of the next try: others can wait before it.
fn scanning_busy() -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        "busy",
        "Another request of this kind is running",
        format!(
            "{} reads of the query log that its indexes do not answer alone run at once, and \
             this read got no place within 1 second. Try again in a second",
            crate::SCANNING_AT_ONCE
        ),
    )
    .into_response();
    response.headers_mut().insert(
        header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("1"),
    );
    response
}

/// What the query log routes say when the log is not running: there is no log in this build, or
/// its database did not open.
const NOTHING_TO_READ: &str = "the query log is not running, so there is nothing to read. Its \
                               database could not be opened, and the log says why";
const NOTHING_TO_CLEAR: &str = "the query log is not running, so there is nothing to clear";
const NOTHING_TO_AGGREGATE: &str = "the query log is not running, so there is nothing to \
                                    aggregate. Its database could not be opened, and the log \
                                    says why";

/// What a password change is asked for.
// Its `Debug` shows neither password.
#[derive(serde::Deserialize, utoipa::ToSchema)]
pub struct NewPassword {
    /// The new password, at least 12 characters.
    pub password: String,
    /// The password being replaced. Required for your own password, and ignored for
    /// an administrator setting somebody else's.
    pub current: Option<String>,
}

impl std::fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewPassword")
            .field("password", &"<redacted>")
            .field("current", &self.current.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Set your own password. An administrator can set anybody's.
///
/// This is what makes an account somebody added able to log in. Changing your own takes
/// the password being replaced, always, so a borrowed session cannot lock its owner out.
/// An administrator setting somebody else's does not, because they are not proving that
/// they are that person.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    put,
    path = "/api/accounts/{account}/password",
    tag = "accounts",
    params(
        ("account" = String, Path, description = "Whose password, by the account's identifier", example = "7de6046c6554b95c"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(content = NewPassword, example = json!({"password": "bob long passphrase"})),
    responses(
        (status = 204, description = "The password is changed and that account's sessions are over"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or the current password is wrong"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's password, without the role for it, or a session cookie without its forgery token"),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "A body this cannot read"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The content type is not one this route takes. A JSON body needs `application/json`, and a configuration file is sent as text"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "No account with that identifier"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A password too short to be one"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Too many passwords are being checked at once. The check is deliberately slow, so a few run at a time. Or: A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn set_password(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    client: crate::guard::Client,
    headers: HeaderMap,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked: NewPassword = match crate::problem::json_of(&headers, &body) {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let account = match found(&state, &id).await {
        Ok(account) => account,
        Err(problem) => return problem.into_response(),
    };
    // By identifier, not by name: the caller's name could have been changed to
    // somebody else's old one, and the identifier is what does not move.
    let own = account.id == caller.id;
    if !own && !caller.role.may_manage_accounts() {
        return Problem::forbidden(format!(
            "{} is {} and setting somebody else's password needs {}",
            caller.name,
            caller.role.with_article(),
            Role::Admin.label()
        ))
        .into_response();
    }
    if asked.password.chars().count() < PASSWORD_LENGTH {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "weak-password",
            "That password is too short",
            format!("it has to be at least {PASSWORD_LENGTH} characters"),
        )
        .into_response();
    }

    // Guessing the current password is guessing a password, so a change of one's own password
    // reserves an attempt: a wrong current password counts, and a change that lands clears the
    // count, as a login does. It checks before the wait and reserves after it, as a login does.
    let keys = crate::auth::Key::of(
        crate::auth::Class::Login,
        client.0,
        &format!("account {}", caller.id),
    );
    if own && let Err(problem) = state.attempts.check(&keys) {
        return problem.into_response();
    }

    let auth = std::sync::Arc::clone(&state.auth);
    let secret = tadoru_core::Secret::new(asked.password);
    let current = asked.current.map(tadoru_core::Secret::new);
    let target = account.clone();
    let by = actor(&caller);
    let now = now_seconds();
    let Some(permit) = waiting_to_hash(&state).await else {
        return busy_hashing().into_response();
    };
    let attempt = if own {
        match state.attempts.allow(&keys) {
            Ok(attempt) => Some(attempt),
            Err(problem) => return problem.into_response(),
        }
    } else {
        None
    };
    let held = Held::of(charge);
    let changed = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _held = held.begin();
        // Changing your own password needs the one being replaced, always. Otherwise
        // a borrowed session, or a token somebody left in a script, is enough to lock
        // its owner out of their own account.
        //
        // An account with no verifier cannot reach this: nothing can authenticate as
        // it, so its first password is an administrator's to set.
        let expected = if own {
            let Some(verifier) = target.verifier.as_deref() else {
                return Ok(Changed::Stored(state::Replaced::Moved));
            };
            let Some(current) = current else {
                return Ok(Changed::Stored(state::Replaced::Moved));
            };
            // A verifier this build cannot read is damage and not a wrong password, the
            // same as it is at login. Answering "that is not the password being replaced"
            // for it sends somebody to check a password that was never the problem.
            // Found by review.
            match tadoru_core::verify_password(&current, verifier) {
                Ok(true) => {}
                Ok(false) => return Ok(Changed::WrongCurrent),
                Err(problem) => return Err(Refusal::Damaged(problem.to_string())),
            }
            Some(verifier.to_string())
        } else {
            None
        };

        let verifier = match tadoru_core::hash_password(&secret) {
            Ok(verifier) => verifier,
            Err(error) => return Err(Refusal::Hashing(error.to_string())),
        };

        // One transaction: the verifier, the sessions and the audit row. The verifier
        // it was checked against goes with it, so a change made while this was hashing
        // is not overwritten by a decision taken before that change. Both found by
        // review.
        let replaced = auth.set_password(&target.id, &verifier, expected.as_deref(), &by, now)?;
        Ok(Changed::Stored(replaced))
    })
    .await;

    match changed {
        Ok(Ok(Changed::Stored(state::Replaced::Applied))) => {
            if let Some(attempt) = attempt {
                attempt.succeeded();
            }
            tracing::info!(by = %caller.name, user = %account.name, "a password was set");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Ok(Changed::Stored(state::Replaced::Missing))) => {
            no_such_account(&account.name).into_response()
        }
        Ok(Ok(Changed::Stored(state::Replaced::Moved))) => {
            if let Some(attempt) = attempt {
                attempt.failed();
            }
            not_the_password_being_replaced().into_response()
        }
        // A guess at the password, which the count of the account reads as a failed login.
        Ok(Ok(Changed::WrongCurrent)) => {
            if let Some(attempt) = attempt {
                attempt.failed();
            }
            let guessed = (account.id.as_str(), account.name.as_str());
            state.attempts.account_failed(Some(guessed));
            not_the_password_being_replaced().into_response()
        }
        Ok(Err(refusal)) => refusal.into_problem().into_response(),
        Err(error) => Problem::storage(
            "The password could not be changed",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// A token, as the list shows it. Never the token itself.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TokenRow {
    /// The public half of the token, which is what a log records and what revoking
    /// one names. Never the secret half.
    pub id: String,
    /// What it is for, in the words whoever made it used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Which account it acts as, by identifier.
    pub account: String,
    /// When it was made, in seconds since the Unix epoch.
    #[schema(value_type = i64)]
    pub created_at: UnixSeconds,
}

/// What a new token is asked for.
#[derive(Debug, Default, serde::Deserialize, utoipa::ToSchema)]
pub struct NewToken {
    /// What it is for, in your words, at most 200 characters. Shown in the list, so
    /// that revoking the right one does not need a guess.
    pub label: Option<String>,
}

/// A new token, shown once.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct Created {
    /// The public half, which is what the list shows and what revoking it names.
    pub id: String,
    /// The only copy that will ever exist. It is not stored and cannot be read
    /// again.
    pub token: String,
}

/// The tokens that act for you.
///
/// Role: any role for your own, and `admin` to see everybody's.
#[utoipa::path(
    get,
    path = "/api/tokens",
    tag = "tokens",
    responses(
        (status = 200, body = Vec<TokenRow>, description = "Your tokens, or every account's for an administrator, newest first", example = json!([{"id": "7a9282af6cc6", "label": "a dashboard", "account": "b470dfe3a6d01b92", "created_at": 1789137404}])),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn list_tokens(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::reader(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    match auth::read(&state, |store| store.tokens()).await {
        Ok(Ok(tokens)) => {
            // Yours, unless you are an administrator. A token is a credential, so
            // the list of somebody else's is not an operator's business.
            let rows: Vec<TokenRow> = tokens
                .into_iter()
                .filter(|token| token.kind == state::TokenKind::Api)
                .filter(|token| {
                    // By identifier. A name can be renamed, and a token belongs to
                    // the account rather than to whatever it is called today.
                    caller.role.may_manage_accounts()
                        || token.account.as_deref() == Some(caller.id.as_str())
                })
                .map(|token| TokenRow {
                    id: token.id,
                    label: token.label,
                    account: token.account.unwrap_or_default(),
                    created_at: UnixSeconds::new(token.created_at),
                })
                .collect();
            Json(rows).into_response()
        }
        Ok(Err(error)) => Problem::storage("The tokens could not be read", error).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Make a token that acts for you.
///
/// Role: any role. The token acts as you, so it carries your role.
#[utoipa::path(
    post,
    path = "/api/tokens",
    tag = "tokens",
    params(
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    request_body(
        content = Option<NewToken>,
        description = "A label, or no body at all for a token with none",
        example = json!({"label": "a dashboard"}),
    ),
    responses(
        (status = 200, body = Created, description = "The token, shown this once only", example = json!({"id": "7a9282af6cc6", "token": "7a9282af6cc6.9c459c458bee553bf742646574ac3299e0d29315c25230cfbabc28950e8c0f3a"})),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "A label longer than 200 characters"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Writing the token failed"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A session cookie without its forgery token"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn create_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
    charge: Option<axum::Extension<Arc<Charge>>>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    // A token that acts as you can do no more than you can, so making one is
    // self-service rather than a configuration change. A viewer's token reads.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    // A body at all is optional here: a token with no label is a token. A body that is
    // there and unreadable is refused with a problem document rather than ignored, which
    // is what the optional extractor did. Found by review.
    let label = if body.is_empty() {
        None
    } else {
        match crate::problem::json_of::<NewToken>(&headers, &body) {
            Ok(asked) => asked.label,
            Err(problem) => return problem.into_response(),
        }
    };
    // Checked here, because past this the store refuses it and the caller sees a failure
    // that reads like a broken database. A label is for a person to recognise a token by,
    // and this is far past what anybody types. Found by review.
    if let Some(label) = &label
        && label.chars().count() > LABEL_LENGTH
    {
        return Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-label",
            "That label is too long",
            format!("a token's label is at most {LABEL_LENGTH} characters"),
        )
        .into_response();
    }

    // Hashed with SHA-256 rather than argon2id, and `verifier.rs` says why: this
    // is 32 random bytes, so guessing it is not the threat, and a slow hash would
    // cost every request that presents it.
    let (presented, whole) = tadoru_core::Presented::generate();
    let token = state::Token {
        id: presented.id.clone(),
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label,
        account: Some(caller.id.clone()),
        created_at: now_seconds(),
        // Deliberately none. A token that expires breaks an automation at a moment
        // nobody chose, so rotation is an operator's decision.
        expires_at: None,
        spent_at: None,
    };
    let auth = std::sync::Arc::clone(&state.auth);
    let written = {
        let token = token.clone();
        let by = actor(&caller);
        let held = Held::of(charge);
        tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            auth.put_token(&token, Some(&by), now_seconds())
        })
        .await
    };
    match written {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return Problem::store("Writing the token failed", &error).into_response();
        }
        Err(error) => {
            return Problem::storage("Writing the token failed", crate::problem::ended(&error))
                .into_response();
        }
    }

    tracing::info!(user = %caller.name, id = %presented.id, "an API token was created");
    Json(Created {
        id: presented.id,
        token: whole.expose().to_string(),
    })
    .into_response()
}

/// Revoke a token.
///
/// Role: your own, whatever your role, or anybody's with `admin`.
#[utoipa::path(
    delete,
    path = "/api/tokens/{token}",
    tag = "tokens",
    params(
        ("token" = String, Path, description = "The token's identifier, which is the part before the dot. Not the token itself", example = "7a9282af6cc6"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 204, description = "It is gone"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "Somebody else's token, or a session cookie without its forgery token"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "There is no such token"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Reading or writing the store failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "A read of the accounts did not end within 3 seconds (`accounts-busy`)"),
    ),
)]
async fn revoke_token(
    State(state): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    // Self-service, with the ownership check below. Revoking your own token is not
    // a configuration change, and somebody else's is refused whatever the role
    // says, unless it is an administrator.
    let caller = match auth::self_service(&state, &headers, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };

    let asked = id.clone();
    let token = match auth::read(&state, move |store| store.token(&asked)).await {
        Ok(Ok(Some(token))) => token,
        Ok(Ok(None)) => return Problem::not_found("there is no such token").into_response(),
        Ok(Err(error)) => {
            return Problem::storage("The token could not be read", error).into_response();
        }
        Err(problem) => return problem.into_response(),
    };
    if token.kind != state::TokenKind::Api {
        return Problem::not_found("there is no such token").into_response();
    }
    // Yours, or anybody's if you are an administrator.
    if !caller.role.may_manage_accounts() && token.account.as_deref() != Some(caller.id.as_str()) {
        return Problem::forbidden("that token is somebody else's").into_response();
    }

    let revoked = {
        let auth = std::sync::Arc::clone(&state.auth);
        let id = id.clone();
        let by = actor(&caller);
        tokio::task::spawn_blocking(move || auth.forget_token(&id, Some(&by), now_seconds())).await
    };
    match revoked {
        Ok(Ok(_)) => {
            tracing::info!(user = %caller.name, %id, "an API token was revoked");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(Err(error)) => Problem::storage("The token could not be revoked", error).into_response(),
        Err(error) => Problem::storage(
            "The token could not be revoked",
            crate::problem::ended(&error),
        )
        .into_response(),
    }
}

/// The one answer every failed redemption gives.
fn refuse_setup() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "This server does not know that token",
        "the setup token is the one in the state root, it works once, and it lasts \
         a day",
    )
}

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
    /// Where it came from: `api`, `filesystem`, `cluster`, `dynamic-update`, `acme`, `witness` or
    /// `expiry`. An expiry sweep makes no revision, so no row of the history has `expiry`.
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
    pub changed: Option<config::changes::Changes>,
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
    const DEFAULT: usize = 200;
    /// The most rows a page holds.
    const MOST: usize = 1000;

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
/// Role: any role.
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
    ),
)]
async fn revisions(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    asked: Result<axum::extract::Query<RevisionPage>, axum::extract::rejection::QueryRejection>,
) -> axum::response::Response {
    if let Err(problem) = auth::reader_or_socket(&state, &headers, local, client, now_seconds).await
    {
        return problem.into_response();
    }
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
        let rows = config.revisions(before, limit).map(|rows| {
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
                    let revision = row.revision?;
                    let restorable =
                        recorded && kept.binary_search(&revision).is_ok() && revision != running;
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
                        at: UnixSeconds::new(row.received_at),
                        running: revision == running,
                        restorable,
                        changed,
                    })
                })
                .collect();
            Json(history).into_response()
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
fn changed_of(row: &state::Recorded) -> Option<config::changes::Changes> {
    let text = row.changes.as_deref()?;
    match config::changes::Changes::from_text(text) {
        Ok(changes) => Some(changes),
        Err(error) => {
            tracing::warn!(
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
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (status = 200, body = Applied, description = "Applied, with the new revision it became", example = json!({"revision": 5, "command": "api:6c11a254b8879d46b4680d06"})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A role below admin whose change gives what an admin alone gives (`needs-admin`): `private = true` on a source, a url outside the catalog of known lists through the outbound proxy, or url fetches through a proxy that no list fetch of the revision that runs went through, that the revision that runs does not hold already. Its `sources` lists each source as `id` and `grant`, which is `private`, `proxied` or `proxy`"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "A revision that moved or an If-Match that does not match (a tag of another record, as from before a restore, a revision alone, a weak tag, or an empty list), a change already refused, a key that names a change of the records of a zone, or a rollback that changes the files of a frozen primary zone (`zone-frozen`). A request with a key that was refused goes again with a new key, or with none"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The revision is not one to go back to (`invalid-configuration`), and the `detail` says why: `revision N failed, so a rollback cannot reach it` for a row that says `failed`, or that still says `staged` because the server could not write its refusal, `revision N is already running`, `there is no revision N in the command log` for a revision with no record, a revision that an older build recorded with a file under a name that the walk of the config root skips (`Revision N was recorded with the file`, whose `file` is `generations/N/<path>` and whose `setting` is `generation`), or a directory of its configuration that is gone or does not match its record. A rollback that changes a stub zone which holds the journal of a primary zone, or turns it into a primary, is refused too, its deletion first being the way out: `this stub holds the journal of a primary zone, and this rollback changes it`, whose `file` is the directory of the zone in the configuration root and whose `setting` is `zones`, whether or not that journal ends in a freeze. A rollback to a revision whose `zone.toml` turns `record_expiry` on is refused where the zone, with the changes of its journal, holds an expiry time at or before now (`expiry-past-on`, `setting` `record_expiry`, the records in `detail`), and while the clock gate does not trust the clock (`invalid-configuration`, the same `setting`). A rollback that turns the key off is never refused for its expiry times. A rollback to files whose every NS record of the apex has an expiry time, which a build before that rule took, is refused (`apex-ns-expiry`, `setting` `zones`, the file `records.zone`). The `file` names the directory of the revision, relative to the state root (`generations/N`) for a row that says `failed`, or the configuration root for one that runs, and for the first three the `setting` is `payload`. The refused rollback is a revision of its own, which says `failed`", example = json!({"type": "/problems/invalid-configuration", "title": "The configuration would not be valid", "status": 422, "detail": "revision 4 failed, so a rollback cannot reach it", "file": "generations/4", "setting": "payload"})),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Not settled inside the write timeout, and the outcome is unknown. Or the server is stopping (`stopping`): that change was refused and changed nothing, and the same change can be sent again once the server is back"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "Recording the change failed, or reading the credential failed"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
    ),
)]
async fn rollback(
    State(state): State<ApiState>,
    Path(revision): Path<u64>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    let caller = match auth::writer_or_socket(&state, &headers, local, client, now_seconds).await {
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
    let payload = Payload::Rollback { to: revision };
    apply(&state, &headers, payload, &caller, None).await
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
    /// The settings of `node.toml` whose change waits for a restart, as they stand when the answer
    /// is made, in the order of its rules. Absent while none waits. Another change can land
    /// between this one and the answer, so the list is of the revision that runs then, and not of
    /// this change alone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waits_for_restart: Vec<String>,
}

/// The settings of `node` whose change waits for a restart, against what the process serves.
/// Empty where nothing handed the API what it serves, as in a state built by hand.
pub(crate) fn waits_for_restart(state: &ApiState, node: &config::Node) -> Vec<String> {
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
    /// What to call to clear them. Keeping them is the default, and this is the
    /// other choice.
    pub clear_with: String,
}

/// The body of `PATCH /api/server`: the settings of `server.toml`, with each key of `[zones]` by
/// its dotted name, such as `zones.default_ttl`, and no `zones` object.
///
/// Its own schema, made from the schema of the file, because the route sends a body one setting at
/// a time and refuses a table sent whole. The schema of the file named a `zones` object and
/// forbade any other key, so a client built from it sent the one body that is refused. Review
/// found it.
pub(crate) struct ServerPatch;

impl utoipa::PartialSchema for ServerPatch {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::RefOr;
        use utoipa::openapi::schema::Schema;
        let mut file = <config::raw::Server as utoipa::PartialSchema>::schema();
        if let RefOr::T(Schema::Object(object)) = &mut file {
            object.description = Some(String::from(
                "The body of `PATCH /api/server`: the settings of `server.toml` to change, with \
                 each key of `[zones]` by its dotted name. A key that the body leaves out stays \
                 as it is, and a key sent as `null` goes back to its default. `forward` and \
                 `negative_trust_anchor` take the whole list and replace every block of it: the \
                 comment lines above each block stay by place, and those inside a block are \
                 lost. A list equal to the one that runs changes nothing, and an empty list or \
                 `null` takes every block out. `zones.transfer.allow` takes the rules of zone \
                 transfers the same way, as `[[zones.transfer.allow]]` blocks after every other \
                 key of `[zones]`. The table `zones.transfer` is not sent by its own name.",
            ));
            object.properties.remove("zones");
            if let RefOr::T(Schema::Object(zones)) =
                <config::raw::ZoneDefaults as utoipa::PartialSchema>::schema()
            {
                for (key, value) in zones.properties {
                    let setting = format!("zones.{key}");
                    // A table that holds a list of tables, `zones.transfer`, goes by the list, as
                    // a body sends it: this body takes no table.
                    let path = std::path::Path::new(config::server::FILE);
                    if let Some(array) = config::rules::array_inside(path, &setting) {
                        let inner = array.setting.rsplit('.').next().unwrap_or(array.setting);
                        if let RefOr::T(Schema::Object(table)) =
                            <config::raw::ZoneTransfer as utoipa::PartialSchema>::schema()
                            && let Some(list) = table.properties.get(inner)
                        {
                            object
                                .properties
                                .insert(array.setting.to_string(), list.clone());
                        }
                        continue;
                    }
                    object.properties.insert(setting, value);
                }
            }
        }
        file
    }
}

impl utoipa::ToSchema for ServerPatch {
    fn schemas(
        schemas: &mut Vec<(
            String,
            utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
        )>,
    ) {
        <config::raw::Server as utoipa::ToSchema>::schemas(schemas);
    }
}

/// Turn a JSON body into one `Set` per setting it names, and apply them together.
///
/// A batch, so several settings become one revision: a client that changes two
/// things asked for one change, and half of it applying is a state nobody asked
/// for.
///
/// The payload comes from the body and the file alone. Whether the generation holds the file is the
/// applier's to decide, under its lock, so two writers that race see one outcome.
///
/// `keep` is the charge of the body. The payload is a copy of the body, so the write keeps the
/// charge until it ends, also past a `503 still-writing`.
pub(crate) async fn patch_file(
    state: &ApiState,
    headers: &HeaderMap,
    file: SettingsFile,
    body: &str,
    caller: &auth::Caller,
    turned_off: Vec<query_log::Column>,
    keep: Option<Arc<Charge>>,
) -> axum::response::Response {
    match settings_payload(headers, file.path(), body) {
        Ok(payload) => apply_and_say(state, headers, payload, caller, turned_off, keep).await,
        Err(problem) => problem.into_response(),
    }
}

/// The `Set` of each setting of a JSON object in `body`, for `file`, and the `Unset` of each one
/// sent as `null`: one, or a `Batch` of them. A `null` inside an array is refused with the rest of
/// what the body cannot carry. The refusals are the answers of `patch_file`.
///
/// Public for the fuzz target `settings_body` alone: a pure function of the headers, the file and
/// the body, which reads no state, so the target and `tests/regressions.rs` call it as the routes
/// do. Its rules are in `tests/support/settings_body.rs`.
pub fn settings_payload(headers: &HeaderMap, file: &str, body: &str) -> Result<Payload, Problem> {
    // The content type is checked here, not only the body. Every other route that
    // takes JSON checks it through this function, and these two declare the 415 it
    // gives. Parsing a body labelled TOML as JSON is the confusion that costs an
    // operator an hour. Found by review of a declared answer no code produced.
    let asked: serde_json::Value = crate::problem::json_of(headers, body.as_bytes())?;
    let Some(object) = asked.as_object() else {
        return Err(Problem::bad_request(
            "the body has to be a JSON object of settings",
        ));
    };
    if object.is_empty() {
        return Err(Problem::bad_request(
            "the body names no settings, so there is nothing to change",
        ));
    }

    let mut members = Vec::with_capacity(object.len());
    for (setting, value) in object {
        // Before the value is read, so `null` and an object are refused as a list is.
        if let Some(problem) = held_table_refusal(file, setting) {
            return Err(problem);
        }
        // `null` takes the setting out of the file, so its default applies (RFC 7396 section 2).
        if value.is_null() {
            members.push(Payload::Unset {
                path: PathBuf::from(file),
                setting: setting.clone(),
            });
            continue;
        }
        // JSON in, TOML out. They spell a number and a string the same way and a
        // list the same way, which is what makes this honest for the settings
        // these files hold. A value neither can express is refused rather than
        // guessed at.
        // A list takes values alone. `null` there has no place in the file.
        if holds_null(value) {
            return Err(Problem::bad_request(format!(
                "{setting} holds null in its list, and a list takes values alone. To put the \
                 setting back to its default, send null for the whole of it"
            )));
        }
        // A list of objects is the whole of an array of tables, such as `forward`, and goes to
        // no other setting.
        if let Some(items) = value.as_array()
            && items.iter().any(serde_json::Value::is_object)
        {
            members.push(Payload::Set {
                path: PathBuf::from(file),
                setting: setting.clone(),
                value: tables_as_toml(file, setting, items)?,
            });
            continue;
        }
        let Some(toml) = json_as_toml(value) else {
            // With no object in it, what the value cannot carry is a number past what TOML holds,
            // and the hint about tables would send the caller the wrong way. Review found it.
            if !holds_object(value) {
                return Err(Problem::bad_request(format!(
                    "{setting} was sent as a number past what TOML holds. A whole number goes \
                     from -9223372036854775808 to 9223372036854775807"
                )));
            }
            // The file can hold a table. This body cannot carry one, because it changes one
            // setting at a time and a table is a group of them. Review found the earlier wording
            // blaming the file for that.
            return Err(Problem::bad_request(match own_lists(file) {
                Some(lists) => format!(
                    "{setting} was sent as a value this body cannot carry. {file} holds no \
                     table of settings, and its lists of tables, {lists}, go as lists of objects"
                ),
                None => format!(
                    "{setting} was sent as a value this body cannot carry. A list of tables, \
                     such as forward, goes as a list of objects. One key of a table such as \
                     [zones] goes by its dotted name, such as zones.default_ttl"
                ),
            }));
        };
        members.push(Payload::Set {
            path: PathBuf::from(file),
            setting: setting.clone(),
            value: toml,
        });
    }

    Ok(if members.len() == 1 {
        members.remove(0)
    } else {
        Payload::Batch(members)
    })
}

/// The refusal of `setting` of `file` where it names the table that holds a list of tables, such as
/// `transfer` of `zone.toml` (`config::rules::array_inside`), whatever its value. A body sends the
/// list by its own name: a list of objects, an empty list or `null`, which the table alone cannot
/// say. Without this, `null` would reach the applier as the unset of a table, which it refuses
/// with no word of the list. The setting is read as a TOML key path, as the applier reads it, so
/// `"transfer"` and `'transfer'` are refused too. A key that does not read is
/// the applier's to refuse.
fn held_table_refusal(file: &str, setting: &str) -> Option<Problem> {
    let array = config::rules::array_inside(std::path::Path::new(file), setting)?;
    let list = array.setting;
    Some(Problem::bad_request(format!(
        "{setting} is the table that holds {list}, and a body changes the list by its own name. \
         Send {list} as a list of objects, [] or null"
    )))
}

/// A JSON list of objects as the TOML list of inline tables that a `Set` of an array of tables
/// carries. A key sent as `null` is left out of its entry. Refused with 400 for a setting of `file`
/// that takes no tables, for a list that mixes objects with other values, and for an object that
/// holds an object.
fn tables_as_toml(
    file: &str,
    setting: &str,
    items: &[serde_json::Value],
) -> Result<String, Problem> {
    // By the key path, as the applier reads it, so a quoted spelling of the name takes its tables
    // as an empty list and `null` of it reach the writer.
    let takes_tables = config::rules::array_named(std::path::Path::new(file), setting).is_some();
    if !takes_tables {
        return Err(Problem::bad_request(match own_lists(file) {
            Some(lists) => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of {file}, {lists}, takes objects"
            ),
            None => format!(
                "{setting} was sent as a list of objects, and it takes no tables. Only a list of \
                 tables of the file, such as forward, takes objects"
            ),
        }));
    }
    let mut array = toml_edit::Array::new();
    for (at, item) in items.iter().enumerate() {
        let Some(object) = item.as_object() else {
            return Err(Problem::bad_request(format!(
                "{setting} mixes objects with other values, and each entry of it is an object"
            )));
        };
        let mut entry = toml_edit::InlineTable::new();
        for (key, member) in object {
            // A key read as `null`, such as the `note` of a forward that has none, is a key the
            // entry leaves out, so the list that a read gave goes back as it came.
            if member.is_null() {
                continue;
            }
            // The place of the key, as the check of the file names it.
            let place = format!("{setting}[{at}].{key}");
            if holds_null(member) {
                return Err(Problem::bad_request(format!(
                    "{place} holds null in its list, and a list takes values alone. To leave the \
                     key out of the entry, send null for the whole of it"
                )));
            }
            let Some(value) = json_as_value(member) else {
                return Err(Problem::bad_request(format!(
                    "{place} was sent as a value this body cannot carry: an object, or a number \
                     past what TOML holds. Each key of an entry is a string, a number, a boolean \
                     or a list of those, or null to leave it out"
                )));
            };
            entry.insert(key, value);
        }
        array.push(entry);
    }
    Ok(array.to_string())
}

/// The lists of tables of `file` in words, such as `source, block, allow or regex`, where the
/// refusals of a body name the lists of the file itself: `blocking.toml` and `clients.toml`, which
/// hold no table of settings. `None` for every other file, whose refusals keep the words that name
/// `forward` and `[zones]`, byte for byte.
fn own_lists(file: &str) -> Option<String> {
    if file != config::blocking::FILE && file != config::clients::FILE {
        return None;
    }
    let names: Vec<&str> = config::rules::arrays_of(std::path::Path::new(file))
        .iter()
        .map(|array| array.setting)
        .collect();
    match names.split_last()? {
        (last, []) => Some((*last).to_string()),
        (last, rest) => Some(format!("{} or {last}", rest.join(", "))),
    }
}

/// Whether `value` is an object, or a list that holds one at any depth.
fn holds_object(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(_) => true,
        serde_json::Value::Array(items) => items.iter().any(holds_object),
        _ => false,
    }
}

/// Whether a list in `value`, at any depth, holds `null`.
fn holds_null(value: &serde_json::Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item.is_null() || holds_null(item)))
}

/// One JSON value as the TOML text a configuration file holds.
///
/// Through `toml_edit` rather than through `format!`, because a string is not
/// written the same way in the two languages. Rust writes a control character as
/// `\u{7f}` and TOML spells it `\u007F`, so formatting the debug form produced
/// text that TOML then refused. Found by review.
fn json_as_toml(value: &serde_json::Value) -> Option<String> {
    Some(json_as_value(value)?.to_string())
}

fn json_as_value(value: &serde_json::Value) -> Option<toml_edit::Value> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::Bool(yes) => Some((*yes).into()),
        serde_json::Value::Number(number) => {
            // TOML integers are signed and 64 bits. A JSON number above that is
            // refused rather than turned into a float, which would change it.
            if let Some(whole) = number.as_i64() {
                Some(whole.into())
            } else if number.is_u64() || number.is_i64() {
                None
            } else {
                number.as_f64().map(Into::into)
            }
        }
        serde_json::Value::String(text) => Some(text.as_str().into()),
        serde_json::Value::Array(items) => {
            let mut array = toml_edit::Array::new();
            for item in items {
                array.push(json_as_value(item)?);
            }
            Some(array.into())
        }
        // A nested object is a table, and a table is a group of settings rather
        // than a value. Whoever wants to change one names it with a dotted
        // setting, which is what `Set` takes.
        serde_json::Value::Object(_) => None,
    }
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
    id: config::CommandId,
) -> Option<axum::response::Response> {
    let config = std::sync::Arc::clone(&state.config);
    let read = tokio::task::spawn_blocking(move || config.repeat_of(&id)).await;
    match read {
        Ok(Ok(found)) => settled(found).map(|error| refused(state, &error, no_refinement)),
        Ok(Err(error)) => Some(Problem::from(&error).into_response()),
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
        base,
        deadline,
        keep: None,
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
    /// The revision that the route checked against.
    pub(crate) base: u64,
    /// When the record has to have settled.
    pub(crate) deadline: tokio::time::Instant,
    /// What the blocking task of the record holds until it ends, as [`Change::keep`]: the charge of
    /// the body where the identity is made of it.
    pub(crate) keep: Option<Arc<Charge>>,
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
        base,
        deadline,
        keep,
    } = refusal;
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    let keyed = match keyed_id(headers, identity, caller) {
        Ok(id) => id.map(|id| Command {
            id,
            origin: config::ChangeOrigin::Api {
                user: caller.name.clone(),
            },
            revision: against.clone(),
            payload: identity.clone(),
        }),
        Err(refused) => return Step::Answer(refused.into_response()),
    };
    if tokio::time::Instant::now() >= deadline {
        return Step::Answer(out_of_time().into_response());
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Step::Answer(too_many_changes().into_response());
    };
    let config = std::sync::Arc::clone(&state.config);
    let detail = problem.detail.clone();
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
            base,
            now,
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
        Ok(Err(error)) => Step::Answer(refused(state, &error, no_refinement)),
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
fn refused(state: &ApiState, error: &CommandError, refine: Refinement) -> axum::response::Response {
    match error {
        CommandError::AlreadyApplied(applied) => (
            StatusCode::OK,
            Json(Applied {
                revision: Revision::new(applied.revision),
                command: applied.id.to_string(),
                // A retry is answered with what the first attempt got, and what the
                // log still carries is a fact about now rather than about then.
                still_stored: Vec::new(),
                // A fact about now too, as the field says of every answer.
                waits_for_restart: waits_for_restart(state, &state.live.snapshot().node),
            }),
        )
            .into_response(),
        error => refine(error)
            .unwrap_or_else(|| Problem::from(error))
            .into_response(),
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
    /// change still answers inside `REQUEST_TIMEOUT`. `None` is `WRITE_TIMEOUT` from now. Found
    /// by review.
    pub(crate) deadline: Option<tokio::time::Instant>,
    /// What the blocking task of the change holds until it ends: the charge of the body whose text
    /// the payload carries, its bytes and, for a large body, its place ([`crate::guard::Charge`]).
    /// `None` only where nothing of the body reaches the payload, such as a payload of the path.
    /// Review found every settings write passing `None`, so a write held past its answer kept a
    /// copy of its body that the budget called free.
    pub(crate) keep: Option<Arc<Charge>>,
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
    Needs(config::grants::Grants),
}

/// The 403 of a change that gives what an admin alone gives: it names each
/// source and why, and no address.
pub(crate) fn needs_admin(caller: &auth::Caller, grants: &config::grants::Grants) -> Problem {
    use crate::problem::{Grant, GrantedSource};
    let named = |ids: &[blocklist::SourceId]| {
        ids.iter()
            .map(|id| format!("`{}`", id.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    };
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
                "{} is {}, and an admin alone makes this change: {}. An admin makes it, or take \
                 that out of the change",
                caller.name,
                caller.role.with_article(),
                why.join("; and ")
            ),
        )
    }
}

/// Submit `change` as a command, and say what the route does next.
pub(crate) async fn change_on(state: &ApiState, headers: &HeaderMap, change: Change<'_>) -> Step {
    let Change {
        payload,
        identity,
        caller,
        turned_off,
        refine,
        base,
        deadline,
        keep,
    } = change;
    let until = deadline.unwrap_or_else(|| tokio::time::Instant::now() + WRITE_TIMEOUT);
    // A try that starts with no time left would only report that it has not settled, so it is
    // not started, and nothing is recorded.
    if tokio::time::Instant::now() >= until {
        return Step::Answer(out_of_time().into_response());
    }
    let identity = identity.unwrap_or(&payload);
    let against = match crate::entity_tag::against(headers) {
        Ok(revision) => revision,
        Err(problem) => return Step::Answer(problem.into_response()),
    };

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
    // A caller that chose a key promises itself exact replay, and that promise needs
    // every attempt in the ledger. A caller that chose none gets the other rule: writing
    // what is already there is not a change and spends no revision number.
    // Found by review.
    let keyed = headers.contains_key("idempotency-key");
    let id = match keyed_id(headers, identity, caller) {
        Ok(Some(id)) => id,
        Ok(None) => match &against {
            Some(against) => config::command_id_against("api", identity, against),
            None => config::command_id("api", identity, base.unwrap_or(state.live.revision())),
        },
        Err(problem) => return Step::Answer(problem.into_response()),
    };

    let command = Command {
        id: id.clone(),
        // Who asked, by name. The audit trail says which identity made a change,
        // which is the whole point of having identities: a row saying "api" tells
        // an operator nothing they did not know. Found by review.
        origin: config::ChangeOrigin::Api {
            user: caller.name.clone(),
        },
        revision: against,
        payload,
    };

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
    let writing = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        // Without a key, a repeat of a refused change is judged again as a new attempt, and a
        // repeat of one that landed or has not settled gets its first answer.
        let save = |command: Command, base: Option<u64>| match (keyed, base) {
            (true, Some(base)) => config.submit_on(command, base, false, now),
            (true, None) => config.submit(command, now),
            (false, base) => config.submit_without_key(command, base, now),
        };
        if !limited {
            return Written::Done(save(command, base));
        }
        // Where the route names no base, a revision that lands between the judge and the save is
        // judged again, twice at most.
        for _ in 0..3 {
            let granting = match config.grants_of(&command, keyed, now) {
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
                    return Written::Done(Err(CommandError::Moved { base }));
                }
                (Some(base), _) => Some(base),
                (None, judged) => judged,
            };
            match save(command.clone(), pinned) {
                Err(CommandError::Moved { .. }) if base.is_none() => continue,
                done => return Written::Done(done),
            }
        }
        Written::Done(Err(CommandError::Moved {
            base: base.unwrap_or_default(),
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
            return Step::Answer(needs_admin(caller, &grants).into_response());
        }
        Ok(Written::Done(done)) => Ok(done),
        Err(error) => Err(error),
    };
    Step::Answer(match submitted {
        Ok(Err(CommandError::Moved { .. })) => return Step::Again,
        Ok(Ok(applied)) => (
            StatusCode::OK,
            Json(Applied {
                revision: Revision::new(applied.revision),
                command: applied.id.to_string(),
                // After the change, so a row written between the request and the
                // change is counted.
                still_stored: still_carried(state, turned_off).await,
                // The running revision is the one of the change, published before the submit
                // returned, unless a later change landed in between. Then the list is of that one.
                waits_for_restart: waits_for_restart(state, &state.live.snapshot().node),
            }),
        )
            .into_response(),
        // Already applied is the answer the first attempt got, which is what a
        // retry is asking for.
        Ok(Err(error)) => refused(state, &error, refine),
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
        health,
        crate::catalog::read_catalog,
        crate::forwarder_catalog::read_forwarder_catalog,
        blocking_sources,
        refresh_blocklist_source,
        crate::blocking_refresh::refresh_all,
        accept_blocklist_source,
        crate::list_upload::route::upload,
        crate::list_upload::read::read_list_file,
        crate::list_upload::delete::delete_list_file,
        crate::list_import::import_entries,
        crate::list_import::export::export_entries,
        blocking_state,
        set_blocking_state,
        openapi,
        read_server,
        patch_server,
        replace_server,
        read_node,
        patch_node,
        replace_node,
        read_blocking,
        patch_blocking,
        replace_blocking,
        patch_clients,
        replace_clients,
        crate::dry_run::check_server,
        crate::dry_run::check_node,
        crate::dry_run::check_blocking,
        crate::dry_run::check_clients,
        read_accounts,
        create_account,
        patch_account,
        delete_account,
        account_history,
        revisions,
        rollback,
        crate::difference::difference,
        setup_state,
        setup,
        log_in,
        read_session,
        log_out,
        list_tokens,
        create_token,
        revoke_token,
        set_password,
        clients,
        queries,
        redact,
        hourly,
        top,
        top_blocked,
        latency,
        crate::logs::route::logs,
        crate::info::read,
        crate::search::search,
        crate::cache::browse,
        crate::cache::flush,
        crate::dns_client::route::ask_server,
        crate::zones::list,
        crate::zones::one,
        crate::zone_changes::create,
        crate::zone_changes::patch,
        crate::zone_changes::delete,
        crate::zone_import::import,
        crate::zones::records,
        crate::zone_records::change,
        crate::zone_records::import::merge,
        crate::zones::export,
        crate::zone_freeze::freeze,
        crate::zone_freeze::thaw,
        crate::zone_clock_resume::resume,
        crate::zone_checkpoint::checkpoint,
        crate::node_secrets::read_node_secrets,
        crate::node_secrets::write_node_secret,
        crate::node_secrets::clear_node_secret,
    ),
    components(schemas(
        crate::node_secrets::NodeSecrets,
        crate::node_secrets::NodeSecretEntry,
        crate::node_secrets::SecretValue,
        crate::node_secrets::SecretChanged,
        crate::node_secrets::SecretReload,
        crate::node_secrets::SecretReloadReason,
        config::raw::Server,
        ServerPatch,
        config::raw::ZoneDefaults,
        config::raw::Node,
        crate::setting_rules::NodePatch,
        config::raw::Blocking,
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
        config::raw::Clients,
        crate::setting_rules::ClientsPatch,
        RevisionRow,
        crate::difference::Difference,
        crate::difference::FileDifference,
        crate::difference::SettingDifference,
        Applied,
        crate::dry_run::CheckedChange,
        Problem,
        setup_token::SetupState,
        Setup,
        Identity,
        Login,
        TokenRow,
        NewToken,
        Created,
        NewPassword,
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
        crate::cache::CacheTotals,
        crate::cache::AnswerTotals,
        crate::cache::TailoredTotals,
        crate::cache::CutTotals,
        crate::cache::SpanTotals,
        crate::cache::FlushCache,
        crate::cache::CacheFlushed,
        crate::cache::FlushCounts,
        crate::zones::ZoneRow,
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
        crate::zone_changes::NewZone,
        crate::zone_freeze::Frozen,
        crate::zone_clock_resume::ZoneClockResumed,
        crate::zone_freeze::Thawed,
        crate::zone_freeze::ThawAsked,
        crate::zone_checkpoint::Checkpointed,
        crate::zone_checkpoint::CheckpointResult,
        crate::zone_checkpoint::CheckpointText,
        crate::zone_records::RecordProblem,
        crate::zone_records::RecordRefusal,
        crate::zone_records::RecordsChanged,
        crate::zone_records::import::RecordsImported,
        crate::zone_records::ChangeResult,
        crate::zone_records::LineOutcome,
        crate::zone_records::RecordList,
        crate::zone_records::RecordOutcomes,
        crate::zone_records::request::RecordChange,
        crate::zone_records::request::SetTtl,
        crate::zone_records::request::ReplaceItem,
        crate::zone_records::request::NoteItem,
        crate::zones::ZoneKind,
        crate::zones::ZoneEdits,
        crate::zones::StubRow,
        crate::zones::StubKind,
        crate::zones::StubState,
        crate::zones::StubTimersRow,
        crate::zones::StubServerRow,
        crate::zones::ReplicationRow,
        crate::zones::NsTtlRow,
        crate::zones::TransferRow,
        crate::zones::TransferRuleRow,
        crate::zones::AnameRow,
        crate::zones::AnameState,
        crate::zones::RecordsPage,
        crate::zones::RecordLine,
        ZoneState,
        ZoneHealthState,
        QueryLogHealth,
        crate::telemetry_health::TelemetryStorage,
        crate::telemetry_health::OffReason,
        crate::telemetry_health::FullReason,
        crate::telemetry_health::EmptiedReason,
        crate::telemetry_health::OldCopyState,
        crate::listener_device_health::ListenSetting,
        crate::listener_device_health::ListenerDeviceState,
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
        &HowToAuthenticate,
        &TheGuardAnswers,
        &HealthIsEither,
        &RefusalsAreEither,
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
                crate::auth::COOKIE,
                "A session from `POST /api/session`. Every change also needs the \
                 `x-csrf-token` header, because a browser sends a cookie whether or not \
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
pub const CONTRACT_VERSION: &str = "3";

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/place_settings_tests.rs"]
mod place_settings_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/secret_health_tests.rs"]
mod secret_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/telemetry_health_tests.rs"]
mod telemetry_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/certificate_health_tests.rs"]
mod certificate_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/read_blocking_tests.rs"]
mod read_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/patch_blocking_tests.rs"]
mod patch_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/put_blocking_tests.rs"]
mod put_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/check_blocking_tests.rs"]
mod check_blocking_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/grant_tests.rs"]
mod grant_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/read_clients_tests.rs"]
mod read_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/patch_clients_tests.rs"]
mod patch_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/put_clients_tests.rs"]
mod put_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/write_charge_tests.rs"]
mod write_charge_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/check_clients_tests.rs"]
mod check_clients_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "routes/account_failures_tests.rs"]
mod account_failures_tests;

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    fn served() -> (
        tempfile::TempDir,
        Router,
        std::sync::Arc<config::ConfigManager>,
    ) {
        let (dir, state, manager, _) = crate::testing::served();
        (
            dir,
            crate::testing::router(state, crate::Door::Socket),
            manager,
        )
    }

    /// Wait until the query log holds this many rows.
    ///
    /// The writer batches, so a test that records rows and reads them at once reads
    /// none. This is the same wait a dashboard would see.
    async fn wait_for_rows(router: &Router, want: usize) {
        for _ in 0..40 {
            let (_, body) = call(router, get("/api/queries")).await;
            let answered: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
            if answered["rows"]
                .as_array()
                .is_some_and(|rows| rows.len() >= want)
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the query log never held {want} rows");
    }

    /// A request that carries the test server's token.
    ///
    /// Every route but `/health`, `/openapi.json` and `/setup` needs credentials,
    /// so the default here is to have them. The tests that
    /// are about not having them build their own request.
    fn signed() -> axum::http::request::Builder {
        Request::builder().header("authorization", format!("Bearer {}", crate::testing::TOKEN))
    }

    /// The status and the body of one request.
    async fn call(router: &Router, request: Request<Body>) -> (StatusCode, String) {
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn patch(body: &str) -> Request<Body> {
        signed()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn get(path: &str) -> Request<Body> {
        signed().uri(path).body(Body::empty()).unwrap()
    }

    /// A signed write of the disable switch, with this body.
    fn put_switch(body: &str) -> Request<Body> {
        signed()
            .method("PUT")
            .uri("/api/blocking/state")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    /// Every route is in the schema. A route without an entry is a route nobody
    /// outside can discover, and this is the test that catches one being added
    /// without documentation.
    #[tokio::test]
    async fn every_route_is_in_the_schema() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/openapi.json")).await;
        assert_eq!(status, StatusCode::OK);

        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        let paths = document["paths"]
            .as_object()
            .expect("the document has paths");
        for route in PATHS {
            assert!(
                paths.contains_key(*route),
                "{route} is served and not in the schema"
            );
        }
        assert_eq!(
            paths.len(),
            PATHS.len(),
            "the schema and the router disagree about how many routes there are"
        );
    }

    /// The mount is `/api`, and the old versioned prefix is gone rather than answering both ways. A
    /// move that leaves the old paths working leaves two interfaces, which is the thing that this
    /// mount avoids.
    #[tokio::test]
    async fn the_mount_is_api_and_nothing_else() {
        let (_dir, router, _) = served();

        assert_eq!(call(&router, get("/api/health")).await.0, StatusCode::OK);
        for gone in [
            "/api/v1/health",
            "/api/health/",
            "/apiary/health",
            "/health",
        ] {
            assert_eq!(
                call(&router, get(gone)).await.0,
                StatusCode::NOT_FOUND,
                "{gone} still answers"
            );
        }

        // A known path with the wrong method is 405, not 404. A client that gets 404
        // there looks for a path that is right in front of it.
        let posted = signed()
            .method("POST")
            .uri("/api/health")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            call(&router, posted).await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    /// The schema carries the contract version, because the path no longer carries
    /// one. A client with no discriminator anywhere cannot tell what it is
    /// talking to.
    #[tokio::test]
    async fn the_schema_says_which_contract_it_is() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(document["info"]["version"], CONTRACT_VERSION);
        // The entity tag and `If-Match` changed, and so did the answer of `GET /api/stats/top`, and
        // each of the two breaks a client.
        assert_eq!(CONTRACT_VERSION, "3");
    }

    /// The DNSSEC part of the health answer names each route once, and it says nothing where every
    /// route answered with the signatures.
    ///
    /// The `discovery` object is absent where the node names no host. It says `ok` where every
    /// listener is named and a certificate serves, and names each problem otherwise.
    #[test]
    fn the_discovery_health_names_its_problems() {
        assert!(discovery_health(&tadoru_core::DiscoveryReport::default()).is_none());
        let address: std::net::IpAddr = "192.168.1.2".parse().expect("an address");
        let named = tadoru_core::DiscoveryReport {
            name: Some(String::from("dns.home.arpa")),
            local_answer: vec![address],
            sets: vec![address],
            problems: Vec::new(),
            ..tadoru_core::DiscoveryReport::default()
        };
        assert_eq!(
            serde_json::to_value(discovery_health(&named)).expect("a value"),
            serde_json::json!({
                "ok": false,
                "name": "dns.home.arpa",
                "local_answer": ["192.168.1.2"],
                "sets": ["192.168.1.2"],
            }),
            "no certificate serves"
        );
        let none = tadoru_core::DiscoveryReport {
            sets: Vec::new(),
            problems: vec![String::from(
                "the local zones answer dns.home.arpa with no address",
            )],
            ..named.clone()
        };
        let fitted = tadoru_core::DiscoveryReport {
            certificate: Some(tadoru_core::CertificateFit {
                for_name: false,
                answered: vec![(address, true)],
                upgrades: vec![(address, tadoru_core::Upgrade::Opportunistic)],
            }),
            ..named.clone()
        };
        assert_eq!(
            serde_json::to_value(discovery_health(&fitted)).expect("a value")["ok"],
            true
        );
        assert_eq!(
            serde_json::to_value(discovery_health(&fitted)).expect("a value")["certificate"],
            serde_json::json!({
                "valid_for_name": false,
                "answered": [{"address": "192.168.1.2", "answers": true}],
                "addresses": [{"address": "192.168.1.2", "upgrade": "opportunistic"}],
            })
        );
        let body = serde_json::to_value(discovery_health(&none)).expect("a value");
        assert_eq!(body["ok"], false);
        assert_eq!(body["sets"], serde_json::json!([]));
        assert_eq!(body["problems"].as_array().map(Vec::len), Some(1));
    }

    /// A dashboard alerts on a field appearing, so an empty list must not be in the answer. The
    /// value is tested rather than the route, because the state a test router carries has no probe
    /// behind it.
    #[test]
    fn the_dnssec_health_names_a_route_once_and_stays_quiet_otherwise() {
        let quiet = DnssecHealth {
            ok: true,
            signatures_stripped: Vec::new(),
            no_answer: Vec::new(),
            negative_trust_anchors: Vec::new(),
            anchors: None,
        };
        let body = serde_json::to_value(&quiet).expect("a value");
        assert_eq!(body, serde_json::json!({ "ok": true }), "no empty lists");

        let report = tadoru_core::Report {
            stripping: vec![String::from("corp.example.")],
            no_answer: vec![String::from("upstreams")],
        };
        let loud = DnssecHealth {
            ok: report.ok(),
            signatures_stripped: report.stripping,
            no_answer: report.no_answer,
            negative_trust_anchors: Vec::new(),
            anchors: None,
        };
        assert_eq!(
            serde_json::to_value(&loud).expect("a value"),
            serde_json::json!({
                "ok": false,
                "signatures_stripped": ["corp.example."],
                "no_answer": ["upstreams"],
            }),
            "each route is named under what it did"
        );
    }

    /// A certificate entry carries its state, its file and its expiry, and a problem only where the
    /// last read was refused. The state is judged at the time of the request.
    #[test]
    fn a_certificate_entry_follows_the_report() {
        use std::time::{Duration, UNIX_EPOCH};
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let mut report = tadoru_core::CertificateReport {
            origin: tadoru_core::CertificateOrigin::Files,
            file: std::path::PathBuf::from("/etc/letsencrypt/live/dns.example.net/fullchain.pem"),
            validity: Some(tadoru_core::Validity {
                not_before: at(1_700_000_000),
                expires: at(1_800_000_000),
            }),
            problem: None,
            fingerprints: None,
        };
        assert_eq!(
            serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value"),
            serde_json::json!({
                "ok": true,
                "state": "ok",
                "file": "/etc/letsencrypt/live/dns.example.net/fullchain.pem",
                "expires_at": 1_800_000_000_u64,
            })
        );

        report.problem = Some(String::from(
            "node.toml: tls_certificate_file names x, which does not open",
        ));
        let failed =
            serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value");
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["state"], "reload_failed");
        assert!(failed["problem"].is_string());

        let expired =
            serde_json::to_value(certificate_health(&report, at(1_800_000_000))).expect("a value");
        assert_eq!(
            expired["state"], "expired",
            "an expiry outranks a failed reload"
        );

        // A server that waits for its first ACME certificate has no expiry, and names the
        // problem of the order that failed.
        let waiting = tadoru_core::CertificateReport {
            origin: tadoru_core::CertificateOrigin::Acme,
            file: std::path::PathBuf::from("pki/acme/current"),
            validity: None,
            problem: None,
            fingerprints: None,
        };
        assert_eq!(
            serde_json::to_value(certificate_health(&waiting, at(1_790_000_000))).expect("a value"),
            serde_json::json!({
                "ok": false,
                "state": "waiting_for_acme",
                "file": "pki/acme/current",
            })
        );
        let failing = tadoru_core::CertificateReport {
            problem: Some(String::from(
                "the newOrder step failed with rateLimited: too many",
            )),
            ..waiting
        };
        let failing =
            serde_json::to_value(certificate_health(&failing, at(1_790_000_000))).expect("a value");
        assert_eq!(failing["state"], "renewal_failing");
        assert!(failing["problem"].is_string());
    }

    /// A certificate that the server made carries its two fingerprints, each in its labelled form,
    /// and its state; one that waits for its first certificate carries none. Break: the bytes in
    /// another order, lowercase hexadecimal, or base64 with no padding.
    #[test]
    fn a_self_signed_entry_carries_its_fingerprints() {
        use std::time::{Duration, UNIX_EPOCH};
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let mut certificate = [0u8; 32];
        for (at, octet) in certificate.iter_mut().enumerate() {
            *octet = u8::try_from(at * 8).unwrap_or(0) | 0x0a;
        }
        let report = tadoru_core::CertificateReport {
            origin: tadoru_core::CertificateOrigin::SelfSigned,
            file: std::path::PathBuf::from("pki/self-signed/current"),
            validity: Some(tadoru_core::Validity {
                not_before: at(1_700_000_000),
                expires: at(1_800_000_000),
            }),
            problem: None,
            fingerprints: Some(tadoru_core::Fingerprints {
                certificate,
                public_key: [0xfb; 32],
            }),
        };
        let entry =
            serde_json::to_value(certificate_health(&report, at(1_790_000_000))).expect("a value");
        assert_eq!(entry["state"], "ok");
        assert_eq!(entry["file"], "pki/self-signed/current");
        assert_eq!(
            entry["fingerprints"]["certificate_sha256"],
            "0A:0A:1A:1A:2A:2A:3A:3A:4A:4A:5A:5A:6A:6A:7A:7A:8A:8A:9A:9A:AA:AA:BA:BA:CA:CA:DA:DA:EA:EA:FA:FA"
        );
        assert_eq!(
            entry["fingerprints"]["public_key_sha256"],
            "+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/s="
        );
        let first = tadoru_core::CertificateReport {
            validity: None,
            fingerprints: None,
            problem: Some(String::from("the store is busy")),
            ..report
        };
        let first =
            serde_json::to_value(certificate_health(&first, at(1_790_000_000))).expect("a value");
        assert_eq!(first["state"], "renewal_failing");
        assert!(first.get("fingerprints").is_none());
        assert!(first.get("expires_at").is_none());
    }

    /// The `anchors` object says which keys are trusted and which wait, and a field that holds
    /// nothing is absent. The stale time, no trusted key and a wrong clock each make it not ok. A
    /// failed refresh, a damaged file and a clock in its grace window alone do not.
    #[test]
    fn the_anchors_object_follows_the_report() {
        use std::time::{Duration, UNIX_EPOCH};
        use tadoru_core::{AnchorProblem, AnchorReport, Clock, PendingAnchor};
        let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
        let report = AnchorReport {
            trusted: vec![20326],
            pending: vec![PendingAnchor {
                tag: 38696,
                trusted_from: at(1_792_000_000),
            }],
            deleted: false,
            last_success: Some(at(1_790_467_200)),
            stale_at: at(1_790_726_400),
            problem: Some(AnchorProblem::NoKeySet),
            damaged: true,
            states: tadoru_core::AnchorStates::default(),
        };
        let now = at(1_790_467_300);
        assert_eq!(
            serde_json::to_value(anchors_health(&report, now, Clock::Synchronized))
                .expect("a value"),
            serde_json::json!({
                "ok": true,
                "trusted": [20326],
                "pending": [{"tag": 38696, "trusted_from": 1_792_000_000_u64}],
                "last_success": 1_790_467_200_u64,
                "stale_at": 1_790_726_400_u64,
                "problem": "no root key set came back",
                "damaged": true,
            })
        );
        assert!(anchors_health(&report, at(1_790_726_400), Clock::Synchronized).ok);
        assert!(
            !anchors_health(&report, at(1_790_726_401), Clock::Synchronized).ok,
            "stale"
        );
        assert!(anchors_health(&report, now, Clock::Unconfirmed).ok);
        assert!(anchors_health(&report, now, Clock::Assumed).ok);
        assert!(
            !anchors_health(&report, now, Clock::Wrong).ok,
            "no refresh runs under a wrong clock"
        );

        let first = AnchorReport {
            pending: Vec::new(),
            last_success: None,
            problem: None,
            damaged: false,
            ..report.clone()
        };
        assert_eq!(
            serde_json::to_value(anchors_health(&first, now, Clock::Synchronized))
                .expect("a value"),
            serde_json::json!({"ok": true, "trusted": [20326], "stale_at": 1_790_726_400_u64}),
            "a start before its first refresh"
        );
        let deleted = AnchorReport {
            trusted: Vec::new(),
            deleted: true,
            problem: Some(AnchorProblem::Skipped),
            ..first.clone()
        };
        assert_eq!(
            serde_json::to_value(anchors_health(&deleted, now, Clock::Synchronized))
                .expect("a value"),
            serde_json::json!({
                "ok": false,
                "trusted": [],
                "deleted": true,
                "stale_at": 1_790_726_400_u64,
                "problem": "the resolver was too busy to ask for the root's key set",
            }),
        );
        let none = AnchorReport {
            trusted: Vec::new(),
            ..first
        };
        assert!(!anchors_health(&none, now, Clock::Synchronized).ok);
    }

    /// The `dnssec` object of the route is not ok where its `anchors` object is not, even where
    /// every route answered the probe with the signatures.
    #[tokio::test]
    async fn stale_anchors_make_the_dnssec_object_not_ok() {
        use std::sync::Arc;
        use std::time::{Duration, UNIX_EPOCH};
        let (_dir, mut state, _, _) = crate::testing::served();
        let signatures = Arc::new(tadoru_core::Signatures::default());
        signatures.record(Default::default(), Some(tadoru_core::Report::default()));
        state.signatures = Some(signatures);
        let report = |stale_at| tadoru_core::AnchorReport {
            trusted: vec![20326, 38696],
            pending: Vec::new(),
            deleted: false,
            last_success: Some(UNIX_EPOCH),
            stale_at,
            problem: None,
            damaged: false,
            states: tadoru_core::AnchorStates::default(),
        };
        let published = Arc::new(arc_swap::ArcSwap::from_pointee(report(
            std::time::SystemTime::now() + Duration::from_secs(86_400),
        )));
        state.anchors = Some(Arc::clone(&published));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(health["dnssec"]["ok"], true, "{body}");
        assert_eq!(health["dnssec"]["anchors"]["ok"], true, "{body}");

        published.store(Arc::new(report(UNIX_EPOCH + Duration::from_secs(1))));
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(health["dnssec"]["ok"], false, "{body}");
        assert_eq!(health["dnssec"]["anchors"]["ok"], false, "{body}");
    }

    /// Each entry of the file is listed in its order, with its state, and the note only where the
    /// file gives one. The lift, the clock and the end each decide a state.
    #[test]
    fn the_negative_trust_anchors_are_listed_with_their_state() {
        use std::time::{Duration, UNIX_EPOCH};
        use tadoru_core::{Clock, NegativeAnchor, NegativeAnchors};
        let now = UNIX_EPOCH + Duration::from_secs(1_789_000_000);
        let entry = |suffix: &str, until: u64, note: Option<&str>| {
            NegativeAnchor::new(
                dns_proto::Name::from_text(suffix).expect("a name"),
                UNIX_EPOCH + Duration::from_secs(until),
                note.map(String::from),
                true,
            )
        };
        let open = entry("broken.example", 1_789_086_400, Some("ticket 7"));
        let fixed = entry("fixed.example", 1_789_086_400, None);
        let ended = entry("old.example", 1_788_999_999, None);
        let file = NegativeAnchors::new(vec![open, fixed.clone(), ended]);
        let lifted = [fixed].into_iter().collect();

        let listed = negative_health(&file, now, Clock::Synchronized, &lifted);
        assert_eq!(
            serde_json::to_value(&listed).expect("a value"),
            serde_json::json!([
                {"suffix": "broken.example.", "until": 1_789_086_400_u64, "state": "active",
                 "note": "ticket 7"},
                {"suffix": "fixed.example.", "until": 1_789_086_400_u64, "state": "lifted"},
                {"suffix": "old.example.", "until": 1_788_999_999_u64, "state": "expired"},
            ])
        );
        let untrusted = negative_health(&file, now, Clock::Unconfirmed, &lifted);
        let states: Vec<NegativeTrustAnchorState> =
            untrusted.iter().map(|entry| entry.state).collect();
        assert_eq!(
            states,
            [
                NegativeTrustAnchorState::Waiting,
                NegativeTrustAnchorState::Lifted,
                NegativeTrustAnchorState::Expired
            ],
            "the lift and the end still apply on an untrusted clock"
        );
        assert!(
            negative_health(
                &NegativeAnchors::default(),
                now,
                Clock::Synchronized,
                &lifted
            )
            .is_empty()
        );
    }

    /// The `clock` object follows the gate in each of its four states. `grace_left` is there only
    /// under `unconfirmed`, and `witnessed` stays beside `wrong`, which is the conflict an operator
    /// looks for.
    #[test]
    fn the_clock_object_follows_the_gate() {
        use std::time::{Duration, Instant, UNIX_EPOCH};
        let floor = UNIX_EPOCH + Duration::from_secs(1_788_998_400);
        let started = Instant::now();
        let later = floor + Duration::from_secs(3_600);
        let gate = tadoru_core::ClockGate::new(floor, started, Duration::from_secs(600));
        gate.count_graced();
        gate.count_graced();
        gate.count_refused();

        let unconfirmed = clock_health(&gate.report(later, started));
        assert_eq!(
            serde_json::to_value(&unconfirmed).expect("a value"),
            serde_json::json!({
                "state": "unconfirmed",
                "grace": true,
                "witnessed": false,
                "now": 1_789_002_000_u64,
                "floor": 1_788_998_400_u64,
                "grace_left": 600,
                "graced": 2,
                "refused": 1,
            })
        );

        let ended = started + Duration::from_secs(601);
        let assumed = clock_health(&gate.report(later, ended));
        assert_eq!(assumed.state, ClockHealthState::Assumed);
        assert!(!assumed.grace);
        assert_eq!(assumed.grace_left, None, "no window is left to count");

        gate.witness();
        let synchronized = clock_health(&gate.report(later, started));
        assert_eq!(synchronized.state, ClockHealthState::Synchronized);
        assert!(!synchronized.grace && synchronized.witnessed);
        assert_eq!(synchronized.grace_left, None);

        let before = floor - Duration::from_secs(60);
        let wrong = clock_health(&gate.report(before, started));
        assert_eq!(wrong.state, ClockHealthState::Wrong);
        assert!(wrong.grace, "the grace names answer under a wrong clock");
        assert!(wrong.witnessed, "the witness stays, so the conflict shows");
        assert_eq!(wrong.grace_left, None);
        assert!(wrong.now < wrong.floor);
    }

    /// A server with a gate carries `clock` on `/api/health`, and one without it says nothing.
    #[tokio::test]
    async fn the_health_route_carries_the_clock_of_its_gate() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert!(health.get("clock").is_none(), "{health}");

        let (_dir, mut state, _manager, _token) = crate::testing::served();
        state.clock = Some(std::sync::Arc::new(tadoru_core::ClockGate::new(
            std::time::UNIX_EPOCH,
            std::time::Instant::now(),
            std::time::Duration::ZERO,
        )));
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
        let health: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(health["clock"]["state"], "assumed", "{health}");
        assert!(health["clock"].get("grace_left").is_none(), "{health}");
    }

    /// A source that is serving nothing makes the health line say which one, and why.
    ///
    /// A dashboard showing green while a list blocks nothing is a dashboard hiding a failure of
    /// blocking. The function is tested rather than the route, because the route's answer is this
    /// value and the state a test router carries has no blocking behind it.
    #[test]
    fn a_source_serving_nothing_is_named_in_the_health_line() {
        use blocklist::gate::Refusal;
        use blocklist::record::{Attempt, Records};

        let file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let sources = file.sources();

        // One source with a rule, under the key its own settings name.
        let mut compiler = blocklist::Compiler::new(sources[0].reading());
        compiler
            .read_body(b"ads.example.com\n")
            .expect("a body of one name");
        let (rules, counts) = compiler.finish();
        let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
                id: sources[0].id().clone(),
                rules,
                scope: sources[0].scope(),
                counts,
                inputs: sources[0].inputs(),
            })),
        ));

        // And the other refused, with the numbers the gate refused it with. The record carries the
        // fingerprint of the settings its pass was under, the same as a real one.
        let mut records = Records::new();
        let mut refused = Attempt::refused(
            sources[1].id().clone(),
            1000,
            Refusal::TooFew {
                rules: 3,
                floor: 100,
                action: blocklist::Action::Block,
            },
            None,
        );
        refused.inputs = Some(sources[1].inputs());
        records.insert(sources[1].id().clone(), refused);
        let blocking = Blocking {
            held,
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        };

        let health = blocking_health(&blocking, sources, Sees::Full);
        assert!(!health.ok, "one source is serving nothing");
        assert_eq!(health.sources, 2);
        assert_eq!(health.serving, 1);
        assert_eq!(health.empty.len(), 1);
        assert_eq!(health.empty[0].id, "refused");
        assert_eq!(health.empty[0].state, Some(AttemptState::Refused));
        let problem = health.empty[0].problem.as_deref().expect("the numbers");
        assert!(problem.contains("100"), "{problem}");

        // Every source serving is ok, and nothing to report.
        let one = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let health = blocking_health(&blocking, one.sources(), Sees::Full);
        assert!(health.ok);
        assert_eq!(health.serving, 1);
        assert!(health.empty.is_empty());

        // A source nothing has ever read has no state to report, and is still not serving. That is
        // the answer for the seconds between a start and its first pass.
        let never = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"new\"\nurl = \"https://lists.example.com/c\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let health = blocking_health(&blocking, never.sources(), Sees::Full);
        assert!(!health.ok);
        assert_eq!(health.empty[0].state, None);
        assert_eq!(health.empty[0].problem, None);

        // A record about the settings before a change is not this source's record. The operator
        // changed `subtree`, so the set that was serving no longer answers and the pass this server
        // remembers was about the list as it used to be compiled. Reporting that pass as this
        // source's would read as "the last pass worked" beside "serving nothing". Found by review.
        let changed = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n\
             subtree = false\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let health = blocking_health(&blocking, changed.sources(), Sees::Full);
        assert!(!health.ok);
        assert_eq!(health.empty[0].id, "refused");
        assert_eq!(
            health.empty[0].state, None,
            "the record belongs to the settings before the change"
        );

        // And with the fingerprint of the settings it names now, the record is its own again.
        let mut records = blocking.records.load().as_ref().clone();
        if let Some(attempt) = records.get_mut(changed.sources()[0].id()) {
            attempt.inputs = Some(changed.sources()[0].inputs());
        }
        let blocking = Blocking {
            held: std::sync::Arc::clone(&blocking.held),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::clone(&blocking.refreshing),
            refresher: None,
        };
        let health = blocking_health(&blocking, changed.sources(), Sees::Full);
        assert_eq!(health.empty[0].state, Some(AttemptState::Refused));
    }

    /// An empty list names the kind of its last failed attempt in the health, for every role, while
    /// the text of the problem keeps its role rule. A list with no failed attempt has no kind.
    /// Break: drop `unreached` from `EmptySource` or from `blocking_health`.
    #[test]
    fn an_empty_list_names_the_kind_it_was_not_reached_for() {
        use blocklist::gate::Refusal;
        use blocklist::record::{Attempt, Records, Unreached};

        let file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"house\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"gate\"\nurl = \"https://lists.example.com/b\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let sources = file.sources();
        let mut records = Records::new();
        let mut inside = Attempt::unreachable(
            sources[0].id().clone(),
            1000,
            String::from("10.0.0.1:443 is inside this network"),
        );
        inside.unreached = Some(Unreached::Inside);
        inside.inputs = Some(sources[0].inputs());
        records.insert(sources[0].id().clone(), inside);
        let mut refused = Attempt::refused(
            sources[1].id().clone(),
            1000,
            Refusal::TooFew {
                rules: 3,
                floor: 100,
                action: blocklist::Action::Block,
            },
            None,
        );
        refused.inputs = Some(sources[1].inputs());
        records.insert(sources[1].id().clone(), refused);
        let blocking = Blocking {
            held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        };

        let full = blocking_health(&blocking, sources, Sees::Full);
        assert_eq!(full.empty[0].unreached, Some(UnreachedKind::Inside));
        assert_eq!(
            full.empty[0].problem.as_deref(),
            Some("10.0.0.1:443 is inside this network")
        );
        assert_eq!(
            full.empty[1].unreached, None,
            "a gate's refusal has no kind"
        );

        let coarse = blocking_health(&blocking, sources, Sees::Coarse);
        assert_eq!(coarse.empty[0].unreached, Some(UnreachedKind::Inside));
        let problem = coarse.empty[0].problem.as_deref().expect("the words");
        assert!(!problem.contains("10.0.0.1"), "{problem}");

        let json = serde_json::to_value(&coarse).expect("serializes");
        assert_eq!(json["empty"][0]["unreached"], "inside");
        assert!(json["empty"][1].get("unreached").is_none());
    }

    /// A working allow source is `ok` in the health, and its row counts its allow rules and says
    /// `allow`. The source comes from the key of the file, and its body of plain names compiles to
    /// allow rules alone. Break: count block rules in `report_of` or in `blocking_health`, or write
    /// `block` on the row.
    #[test]
    fn a_working_allow_source_serves_in_the_health() {
        let file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"fixes\"\nurl = \"https://lists.example.com/a\"\n\
             action = \"allow\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let source = &file.sources()[0];
        let mut compiler = blocklist::Compiler::new(source.reading());
        compiler
            .read_body(b"ok.example.org\nfine.example.org\n")
            .expect("a body of names");
        let (rules, counts) = compiler.finish();
        assert_eq!(rules.block_rules(), 0, "an allow source blocks nothing");
        let held = blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
            id: source.id().clone(),
            rules,
            scope: source.scope(),
            counts,
            inputs: source.inputs(),
        }));
        let records = blocklist::record::Records::new();

        let row = report_of(source, &held, &records, None, Sees::Full);
        assert_eq!(row.action, SourceAction::Allow);
        assert_eq!(row.state, SourceReportState::Ok);
        assert_eq!(row.serving.as_ref().map(|serving| serving.rules), Some(2));
        assert_eq!(serde_json::to_value(&row).unwrap()["action"], "allow");

        let blocking = Blocking {
            held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(held)),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        };
        let health = blocking_health(&blocking, file.sources(), Sees::Full);
        assert!(health.ok, "{health:?}");
        assert_eq!(health.serving, 1);
        assert!(health.empty.is_empty());
    }

    /// A block source counts its block rules alone, in the row and in the health, as before a
    /// source had an action. Its `@@` lines are rules of its set and not rules of its action, and
    /// a block source of `@@` lines alone blocks nothing, so it serves nothing in the health. The
    /// row says `block`. Break: count every rule of the set in `report_of` or in
    /// `blocking_health`, or write `allow` on the row.
    #[test]
    fn a_block_source_counts_its_block_rules_alone() {
        let file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
             exceptions = \"global\"\n\
             [[source]]\nid = \"exceptions\"\nurl = \"https://lists.example.com/b\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let sources = file.sources();
        let set = |source: &config::blocking::Source, body: &[u8], all: usize| {
            let mut compiler = blocklist::Compiler::new(source.reading());
            compiler.read_body(body).expect("a body of names");
            let (rules, counts) = compiler.finish();
            assert_eq!(rules.len(), all, "the set holds its allow rules too");
            std::sync::Arc::new(blocklist::Compiled {
                id: source.id().clone(),
                rules,
                scope: source.scope(),
                counts,
                inputs: source.inputs(),
            })
        };
        let held = blocklist::Sources::empty()
            .with(set(
                &sources[0],
                b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n",
                3,
            ))
            .with(set(
                &sources[1],
                b"@@||a.example.org^\n@@||b.example.org^\n",
                2,
            ));
        let records = blocklist::record::Records::new();

        let mixed = report_of(&sources[0], &held, &records, None, Sees::Full);
        assert_eq!(mixed.action, SourceAction::Block);
        assert_eq!(mixed.state, SourceReportState::Ok);
        assert_eq!(mixed.serving.as_ref().map(|serving| serving.rules), Some(2));
        let exceptions = report_of(&sources[1], &held, &records, None, Sees::Full);
        assert_eq!(exceptions.action, SourceAction::Block);
        assert_eq!(
            exceptions.serving.as_ref().map(|serving| serving.rules),
            Some(0)
        );

        let blocking = Blocking {
            held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(held)),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        };
        let health = blocking_health(&blocking, sources, Sees::Full);
        assert!(!health.ok);
        assert_eq!(health.serving, 1);
        assert_eq!(health.empty.len(), 1);
        assert_eq!(health.empty[0].id, "exceptions");
    }

    /// The whole row, from a state that has a source serving and a source refused.
    ///
    /// The route is what an operator reads when a list stops working, so every field it promises is
    /// asserted here rather than left to the shape of the type. Found by review of a slice whose only
    /// test was the 503.
    #[tokio::test]
    async fn the_sources_route_reports_what_each_source_is_doing() {
        use blocklist::gate::Refusal;
        use blocklist::record::{Attempt, Records, State};

        let (_dir, mut state, _manager, _token) = crate::testing::served();

        // Two sources in the running configuration.
        let blocking_file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"serving\"\nurl = \"https://lists.example.com/a\"\n\
             [[source]]\nid = \"refused\"\nurl = \"https://lists.example.com/b\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let sources = blocking_file.sources().to_vec();
        state.live.publish(config::Snapshot::new(
            7,
            config::Node::default(),
            config::Server::default(),
            blocking_file,
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        ));

        // One of them serving a set of one rule.
        let mut compiler = blocklist::Compiler::new(sources[0].reading());
        compiler
            .read_body(b"ads.example.com\n")
            .expect("a body of one name");
        let (rules, counts) = compiler.finish();
        let held = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            blocklist::Sources::empty().with(std::sync::Arc::new(blocklist::Compiled {
                id: sources[0].id().clone(),
                rules,
                scope: sources[0].scope(),
                counts,
                inputs: sources[0].inputs(),
            })),
        ));

        // And the records of both passes, as a pass writes them.
        let mut records = Records::new();
        let mut worked = Attempt::worked(sources[0].id().clone(), State::Read, 1000);
        worked.inputs = Some(sources[0].inputs());
        worked.origin = Some(String::from("https://lists.example.com/a"));
        worked.content_at = Some(990);
        worked.interval_minutes = Some(480);
        worked.declared_expiry = Some(480);
        records.insert(sources[0].id().clone(), worked);
        let mut refused = Attempt::refused(
            sources[1].id().clone(),
            2000,
            Refusal::TooFew {
                rules: 3,
                floor: 100,
                action: blocklist::Action::Block,
            },
            Some(blocklist::Checksum::new([9u8; 32])),
        );
        refused.inputs = Some(sources[1].inputs());
        refused.origin = Some(String::from("https://lists.example.com/b"));
        records.insert(sources[1].id().clone(), refused);

        state.blocking = Some(Blocking {
            held,
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        });
        let router = crate::testing::router(state, crate::Door::Socket);

        let response = router
            .clone()
            .oneshot(
                signed()
                    .uri("/api/blocking/sources")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // The revision it answered under names its record, like every other read here. Revision 7
        // of this test has no record in the ledger, so the answer carries no tag, and the read
        // still answers.
        assert_eq!(response.headers().get(header::ETAG), None);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&bytes).unwrap();

        let serving = &rows[0];
        assert_eq!(serving["id"], "serving");
        assert_eq!(serving["origin"], "https://lists.example.com/a");
        assert_eq!(serving["action"], "block");
        assert_eq!(serving["state"], "ok");
        assert_eq!(serving["interval_minutes"], 480);
        assert_eq!(serving["serving"]["rules"], 1);
        assert!(serving["serving"]["bytes"].as_u64().unwrap() > 0);
        assert_eq!(serving["serving"]["fetched_at"], 990);
        assert_eq!(serving["serving"]["counts"]["candidates"], 1);
        assert_eq!(serving["last_attempt"]["state"], "read");
        assert_eq!(serving["last_attempt"]["at"], 1000);
        assert_eq!(serving["last_attempt"]["succeeded_at"], 1000);
        assert_eq!(serving["last_attempt"]["declared_expiry"], 480);
        assert!(serving["last_attempt"]["problem"].is_null());
        // The ordinary case is out of the answer rather than in it as `true`.
        assert!(serving["last_attempt"]["stored"].is_null());

        let refused = &rows[1];
        assert_eq!(refused["id"], "refused");
        assert_eq!(refused["action"], "block");
        assert_eq!(refused["state"], "refused");
        assert!(refused["serving"].is_null(), "it is serving nothing");
        assert_eq!(refused["last_attempt"]["state"], "refused");
        let problem = refused["last_attempt"]["problem"].as_str().unwrap();
        assert!(problem.contains("100"), "{problem}");
        assert_eq!(
            refused["last_attempt"]["refused"].as_str().unwrap().len(),
            64,
            "the checksum of the body an operator can accept"
        );
    }

    /// A record from before a change of address is not this source's record.
    ///
    /// The fingerprint a set is keyed by leaves the URL out on purpose, so a URL an operator
    /// corrected keeps the old content serving. That makes the fingerprint alone too weak to say
    /// whether a record is about the list this source names now. Found by review.
    #[tokio::test]
    async fn a_record_from_another_address_is_not_reported() {
        use blocklist::record::{Attempt, Records, State};

        let (_dir, mut state, _manager, _token) = crate::testing::served();
        let blocking_file = config::blocking::Blocking::from_text(
            "[[source]]\nid = \"moved\"\nurl = \"https://lists.example.com/new\"\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        let source = blocking_file.sources()[0].clone();
        state.live.publish(config::Snapshot::new(
            2,
            config::Node::default(),
            config::Server::default(),
            blocking_file,
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        ));

        let mut records = Records::new();
        let mut before = Attempt::worked(source.id().clone(), State::Read, 1000);
        before.inputs = Some(source.inputs());
        before.origin = Some(String::from("https://lists.example.com/old"));
        records.insert(source.id().clone(), before);

        state.blocking = Some(Blocking {
            held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(records)),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            refresher: None,
        });
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(
            &router,
            signed()
                .uri("/api/blocking/sources")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(rows[0]["state"], "empty");
        assert!(
            rows[0]["last_attempt"].is_null(),
            "a pass over another address is not a pass over this source"
        );
    }

    /// A refresh of a source nothing configured is a 404, and a bad id is one too.
    ///
    /// The refusals are what a caller meets first, and each of them names the id rather than saying
    /// "not found" about a route.
    #[tokio::test]
    async fn refreshing_a_source_nobody_configured_is_refused() {
        let (_dir, mut state, _manager, _token) = crate::testing::served();
        state.blocking = Some(Blocking {
            held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(blocklist::Sources::empty())),
            records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                blocklist::record::Records::new(),
            )),
            refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            // No refresher, which is the same answer as a task that ended: there is nothing that
            // could run a pass.
            refresher: None,
        });
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/blocking/sources/nothing/refresh")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("blocking-not-running"), "{body}");

        // An id no source can have is refused before anything is asked of the server.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/blocking/sources/NOT%20AN%20ID/accept")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("is not an id"), "{body}");
    }

    /// An accept without the checksum of the body is refused before anything else.
    ///
    /// The checksum is what makes an accept about one body rather than about an address. A route that
    /// took the id alone would take whatever is refused when it runs, which is not what the operator
    /// read.
    #[tokio::test]
    async fn an_accept_names_the_body_it_accepts() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Socket);

        // No body at all.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/blocking/sources/ours/accept")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("checksum-needed"), "{body}");

        // And text that is not a checksum.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/blocking/sources/ours/accept")
                .header("content-type", "application/json")
                .body(Body::from("{\"checksum\": \"not one\"}"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("64 hexadecimal"), "{body}");
    }

    /// Both routes need a caller who may write, and a viewer is not one.
    #[tokio::test]
    async fn refreshing_a_source_needs_more_than_a_reader() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        for route in [
            "/api/blocking/sources/ours/refresh",
            "/api/blocking/sources/ours/accept",
        ] {
            let (status, _) = call(
                &router,
                signed()
                    .method("POST")
                    .uri(route)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{route} took a viewer");
        }
    }

    /// A read answers what the switch holds, and a write changes it: on by default, off until
    /// an enable is asked for, and on again once it is.
    #[tokio::test]
    async fn a_caller_reads_and_changes_the_switch() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "a read agrees with what the write did"
        );
        assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

        let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

        // And a read after the enable. Without this the test passed on a route that answered the
        // enable and left the switch off. Found by review.
        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body, r#"{"state":"on","enabled":true,"in_force":"on"}"#,
            "the enable is what a read finds"
        );
    }

    /// A timed disable answers with how long it has left, and a caller reading it back gets the
    /// same number, give or take the time the two requests took.
    #[tokio::test]
    async fn a_timed_disable_reports_what_is_left() {
        let (_dir, router, _) = served();
        let (status, body) =
            call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
        assert_eq!(status, StatusCode::OK);
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["state"], "off");
        assert_eq!(
            answered["remaining_seconds"], 600,
            "the deadline and the answer come from one reading of the clock: {body}"
        );

        // Read back through the switch rather than out of the answer the write built. A route
        // that answered correctly and stored nothing passed the first half of this test. Found by
        // review.
        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK);
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["state"], "off");
        let remaining = answered["remaining_seconds"]
            .as_u64()
            .expect("a number of seconds left");
        assert!(remaining > 0 && remaining <= 600, "{remaining}");
    }

    /// A timed disable outside 1 to 86400 seconds is refused, with the bound in the message. Both
    /// ends of the range are taken. An untimed disable is not refused, because it is the safety
    /// valve a timed one cannot be.
    #[tokio::test]
    async fn a_timed_disable_outside_the_range_is_refused() {
        let (_dir, router, _) = served();
        for seconds in [0_u64, 86401] {
            let body = format!(r#"{{"disabled": true, "seconds": {seconds}}}"#);
            let (status, answered) = call(&router, put_switch(&body)).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{seconds}: {answered}"
            );
            assert!(
                answered.contains(&seconds.to_string()) && answered.contains("86400"),
                "the refusal names what was asked for and the bound: {answered}"
            );
        }
        // Both ends of the range are inside it. Zero and a day and a second are the two the code
        // gets wrong when the comparison is the wrong one. Found by review.
        for seconds in [1_u64, 86400] {
            let body = format!(r#"{{"disabled": true, "seconds": {seconds}}}"#);
            let (status, answered) = call(&router, put_switch(&body)).await;
            assert_eq!(status, StatusCode::OK, "{seconds}: {answered}");
            let answered: serde_json::Value = serde_json::from_str(&answered).unwrap();
            assert_eq!(answered["state"], "off");
            assert_eq!(answered["remaining_seconds"], seconds);
        }
        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body, r#"{"state":"off","enabled":true,"in_force":"off"}"#,
            "an untimed disable stands"
        );
    }

    /// A body this route cannot use is refused, and the refusal says which part.
    ///
    /// The misspelled field is the case this route is stricter than the rest of the API for. A
    /// body read leniently leaves `seconds` unset, and unset means off until an enable, so a typo
    /// turns a ten-minute disable into an unbounded one. Found by review.
    #[tokio::test]
    async fn a_switch_body_this_route_cannot_use_is_refused() {
        let (_dir, router, _) = served();

        let (status, body) =
            call(&router, put_switch(r#"{"disabled": true, "seonds": 600}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            body.contains("seonds"),
            "the refusal names the field: {body}"
        );

        // A length with an enable asks for two things at once.
        let (status, body) = call(
            &router,
            put_switch(r#"{"disabled": false, "seconds": 600}"#),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("unusable-switch"), "{body}");

        // No `disabled` at all. Read fine, and not a switch.
        let (status, body) = call(&router, put_switch("{}")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

        // Not JSON, which is the other refusal: 400 for a body nobody can read.
        let (status, body) = call(&router, put_switch("{")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // JSON, sent as something else.
        let (status, body) = call(
            &router,
            signed()
                .method("PUT")
                .uri("/api/blocking/state")
                .header("content-type", "text/plain")
                .body(Body::from(r#"{"disabled": true}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");

        // And blocking is still on after all five, because a refusal changes nothing.
        let (_, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);
    }

    /// The route writes the pointer the rest of the server reads.
    ///
    /// `main.rs` clones one `Arc<ArcSwap<Switch>>` into this state and into the pipeline, so a
    /// write here is a change the query path finds. This holds the route to writing that pointer
    /// rather than to answering as though it had. Found by review.
    #[tokio::test]
    async fn the_route_writes_the_switch_the_server_reads() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let shared = std::sync::Arc::clone(&state.switch);
        let router = crate::testing::router(state, crate::Door::Socket);
        assert_eq!(**shared.load(), tadoru_core::Switch::On);

        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(**shared.load(), tadoru_core::Switch::OffUntilRestart);

        let (status, body) =
            call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(matches!(**shared.load(), tadoru_core::Switch::OffUntil(_)));

        let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(**shared.load(), tadoru_core::Switch::On);
    }

    /// A timed disable past its deadline reads as on, on the route and in the health line.
    ///
    /// Nothing owns a timer, so the deadline passing is not an event anything acts on. Every read
    /// compares against the clock, and this test sets a deadline in the past rather than waiting
    /// for one. Found by review.
    #[tokio::test]
    async fn an_expired_timed_disable_reads_as_on() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("the process has been running for a second");
        state
            .switch
            .store(std::sync::Arc::new(tadoru_core::Switch::OffUntil(past)));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(health.get("blocking_disabled").is_none(), "{health}");
    }

    /// Changing the switch needs a caller who may write, the same as the two blocklist routes
    /// above it. Reading it takes any role, the same as `/api/blocking/sources`.
    ///
    /// Three callers, because a test that only refuses a viewer passes on a route that refuses
    /// everybody. The socket caller is the one with no credential at all, and the kernel's word is
    /// what makes them an operator. Found by review.
    #[tokio::test]
    async fn changing_the_switch_needs_more_than_a_reader() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(status, StatusCode::OK, "a viewer reads the switch");
        assert_eq!(
            body, r#"{"state":"on","enabled":true,"in_force":"on"}"#,
            "and the refusal changed nothing"
        );

        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
        assert_eq!(status, StatusCode::OK, "an operator turns it off: {body}");

        // The account behind the token is a viewer on purpose. What the server accepts here is
        // the connection, so a pass that needed the token would be the wrong pass.
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder()
            .method("PUT")
            .uri("/api/blocking/state")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"disabled": true}"#))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "the socket caller turns it off");
        assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);
    }

    /// A repeat that the ledger holds unsettled goes on to the applier, which decides it under its
    /// lock, and a settled one is answered at once.
    #[test]
    fn an_unsettled_repeat_goes_on_to_the_applier() {
        let id = config::CommandId::new("api:race").unwrap();
        let unfinished = CommandError::Unfinished {
            id: id.clone(),
            state: tadoru_core::CommandState::Received,
        };
        assert!(super::settled(Some(unfinished)).is_none());
        assert!(super::settled(None).is_none());
        let applied = CommandError::AlreadyApplied(config::Applied { id, revision: 7 });
        assert!(super::settled(Some(applied)).is_some());
    }

    /// A session in a later `Cookie` header is a credential that arrives, so it wins over the
    /// kernel's word on the socket: a viewer's session there changes nothing, though the first
    /// `Cookie` header holds another cookie alone. Review found the first header read alone, and
    /// the socket peer acting as the local operator.
    #[tokio::test]
    async fn a_session_in_a_later_cookie_header_wins_over_the_socket() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let jar = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"].as_str().unwrap().to_owned();
        let mut request = Request::builder()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .header("cookie", "theme=dark")
            .header("cookie", &jar)
            .header("x-csrf-token", &csrf)
            .body(Body::from(r#"{"udp_workers": 4}"#))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    }

    /// A session cookie with no value is a credential that arrived, so a peer of the socket that
    /// sends it is refused with 401 rather than taken for the local operator. Review found the name
    /// alone passed over.
    #[tokio::test]
    async fn a_bare_session_cookie_wins_over_the_socket() {
        let (_dir, state, _manager, _token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .header("cookie", "tadoru_session")
            .body(Body::from(r#"{"udp_workers": 4}"#))
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// A build with no refresh task behind it says so rather than answering an empty list.
    ///
    /// An empty list is a server with no sources configured, and "nothing keeps them current" is a
    /// different thing. A caller that could not tell them apart would report a server with no lists
    /// as a server with no blocking.
    #[tokio::test]
    async fn the_sources_route_says_when_nothing_keeps_them_current() {
        let (_dir, router, _) = served();
        let (status, body) = call(
            &router,
            signed()
                .uri("/api/blocking/sources")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("blocking-not-running"), "{body}");
    }

    /// A read answers from the snapshot, which is what the server is running.
    #[tokio::test]
    async fn a_read_answers_what_is_running() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);

        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["live"], true);
        assert_eq!(health["revision"], 1);
        assert!(health.get("blocking_disabled").is_none(), "{health}");
    }

    /// The state names the switch, the setting and blocking in force, for each pair of the
    /// switch and the setting. Blocking is in force where both say on. The setting false can only
    /// come from a revision once the key reads, so this pair is built here by hand.
    ///
    /// Breaks it: give `in_force` the switch alone, or drop `enabled` from the body.
    #[test]
    fn the_state_names_the_switch_the_setting_and_blocking_in_force() {
        let now = std::time::Instant::now();
        let until = tadoru_core::Switch::OffUntil(now + std::time::Duration::from_secs(600));
        for (switch, enabled, want) in [
            (
                tadoru_core::Switch::On,
                true,
                r#"{"state":"on","enabled":true,"in_force":"on"}"#,
            ),
            (
                tadoru_core::Switch::On,
                false,
                r#"{"state":"on","enabled":false,"in_force":"off"}"#,
            ),
            (
                until,
                true,
                r#"{"state":"off","remaining_seconds":600,"enabled":true,"in_force":"off"}"#,
            ),
            (
                tadoru_core::Switch::OffUntilRestart,
                false,
                r#"{"state":"off","enabled":false,"in_force":"off"}"#,
            ),
        ] {
            let body = serde_json::to_string(&blocking_state_of(switch, enabled, now)).unwrap();
            assert_eq!(body, want, "{switch:?}, enabled {enabled}");
        }
    }

    /// The field of the health is there while blocking is not in force: the switch off, or the
    /// setting false. It is absent only where both say on.
    ///
    /// Breaks it: test the switch alone for the field.
    #[test]
    fn the_health_field_is_there_while_blocking_is_not_in_force() {
        let now = std::time::Instant::now();
        let on = tadoru_core::Switch::On;
        let off = tadoru_core::Switch::OffUntilRestart;
        assert!(blocking_disabled_of(on, true, now).is_none());
        let by_setting = blocking_disabled_of(on, false, now).expect("the setting is false");
        assert_eq!(
            (by_setting.state, by_setting.enabled, by_setting.in_force),
            (BlockingSwitch::On, false, BlockingSwitch::Off),
            "the field says which state keeps blocking off"
        );
        let by_switch = blocking_disabled_of(off, true, now).expect("the switch is off");
        assert_eq!(
            (by_switch.state, by_switch.enabled, by_switch.in_force),
            (BlockingSwitch::Off, true, BlockingSwitch::Off)
        );
        assert!(blocking_disabled_of(off, false, now).is_some());
    }

    /// The health and the state route report the switch on and off alike with and without the
    /// task of the lists. The field `blocking_disabled` does not depend on `blocking`, which is
    /// there only with the task.
    ///
    /// Breaks it: build `blocking_disabled` inside the field `blocking`, or only where it is there.
    #[tokio::test]
    async fn the_reports_of_the_switch_do_not_depend_on_the_task_of_the_lists() {
        for with_task in [false, true] {
            let (_dir, mut state, _manager, _token) = crate::testing::served();
            if with_task {
                state.blocking = Some(Blocking {
                    held: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                        blocklist::Sources::empty(),
                    )),
                    records: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
                        blocklist::record::Records::new(),
                    )),
                    refreshing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    refresher: None,
                });
            }
            let router = crate::testing::router(state, crate::Door::Socket);
            let health = |body: &str| -> serde_json::Value { serde_json::from_str(body).unwrap() };

            let (status, body) = call(&router, get("/api/health")).await;
            assert_eq!(status, StatusCode::OK);
            let on = health(&body);
            assert_eq!(on.get("blocking").is_some(), with_task, "{on}");
            assert!(
                on.get("blocking_disabled").is_none(),
                "task {with_task}: {on}"
            );
            let (_, body) = call(&router, get("/api/blocking/state")).await;
            assert_eq!(body, r#"{"state":"on","enabled":true,"in_force":"on"}"#);

            let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, r#"{"state":"off","enabled":true,"in_force":"off"}"#);

            let (_, body) = call(&router, get("/api/health")).await;
            let off = health(&body);
            assert_eq!(off.get("blocking").is_some(), with_task, "{off}");
            assert_eq!(
                off["blocking_disabled"].to_string(),
                r#"{"enabled":true,"in_force":"off","state":"off"}"#,
                "task {with_task}"
            );
        }
    }

    /// Each pair of the setting `enabled` of the running revision and the switch: what the state
    /// route and the health give, with no task of the lists. An enable while the setting is false
    /// answers `200` with `enabled: false` and `in_force: off`, and the health keeps the field.
    ///
    /// Breaks it: read `enabled` from anything but the running revision, or build the field of the
    /// health from the switch alone.
    #[tokio::test]
    async fn each_pair_of_the_setting_and_the_switch_reports_what_is_in_force() {
        for enabled in [true, false] {
            let (_dir, state, _manager, _token) = crate::testing::served();
            let file = config::blocking::Blocking::from_text(
                &format!("enabled = {enabled}\n"),
                std::path::Path::new("/etc/tadoru/blocking.toml"),
            )
            .expect("a checked file");
            state.live.publish(config::Snapshot::new(
                2,
                config::Node::default(),
                config::Server::default(),
                file,
                config::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                std::sync::Arc::default(),
            ));
            assert!(state.blocking.is_none(), "no task of the lists");
            let router = crate::testing::router(state, crate::Door::Socket);
            let health = || async {
                let (status, body) = call(&router, get("/api/health")).await;
                assert_eq!(status, StatusCode::OK);
                let health: serde_json::Value = serde_json::from_str(&body).unwrap();
                health.get("blocking_disabled").map(ToString::to_string)
            };

            let (status, body) = call(&router, get("/api/blocking/state")).await;
            assert_eq!(status, StatusCode::OK);
            let (on, field) = match enabled {
                true => (r#"{"state":"on","enabled":true,"in_force":"on"}"#, None),
                false => (
                    r#"{"state":"on","enabled":false,"in_force":"off"}"#,
                    Some(r#"{"enabled":false,"in_force":"off","state":"on"}"#),
                ),
            };
            assert_eq!(body, on, "enabled = {enabled}");
            assert_eq!(health().await.as_deref(), field, "enabled = {enabled}");

            let (status, body) = call(&router, put_switch(r#"{"disabled": true}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                body,
                format!(r#"{{"state":"off","enabled":{enabled},"in_force":"off"}}"#)
            );
            assert_eq!(
                health().await,
                Some(format!(
                    r#"{{"enabled":{enabled},"in_force":"off","state":"off"}}"#
                )),
                "enabled = {enabled}"
            );

            // The enable turns the switch on, and the setting decides what is in force.
            let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, on, "an enable, enabled = {enabled}");
            assert_eq!(health().await.as_deref(), field, "enabled = {enabled}");
        }
    }

    /// A timed disable that ended while the setting is false reads `state: on` and stays off in
    /// force, on the route and in the health.
    ///
    /// Breaks it: give `in_force` the switch alone.
    #[tokio::test]
    async fn a_timed_disable_that_ended_while_the_setting_is_false_stays_off_in_force() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let file = config::blocking::Blocking::from_text(
            "enabled = false\n",
            std::path::Path::new("/etc/tadoru/blocking.toml"),
        )
        .expect("a checked file");
        state.live.publish(config::Snapshot::new(
            2,
            config::Node::default(),
            config::Server::default(),
            file,
            config::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        ));
        let past = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .expect("the process has been running for a second");
        state
            .switch
            .store(std::sync::Arc::new(tadoru_core::Switch::OffUntil(past)));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (_, body) = call(&router, get("/api/blocking/state")).await;
        assert_eq!(body, r#"{"state":"on","enabled":false,"in_force":"off"}"#);
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["blocking_disabled"]["in_force"], "off", "{health}");
        assert_eq!(health["blocking_disabled"]["state"], "on", "{health}");
    }

    /// The health line says nothing about the switch while it is on, and says so once it is
    /// off, the same fact `GET /api/blocking/state` gives a caller who asks it directly.
    #[tokio::test]
    async fn the_health_line_says_when_blocking_is_off() {
        let (_dir, router, _) = served();
        // The write is read rather than discarded. A version of this test threw the status away,
        // so a route that refused every disable still passed it. Found by review.
        let (status, body) =
            call(&router, put_switch(r#"{"disabled": true, "seconds": 600}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, body) = call(&router, get("/api/health")).await;
        assert_eq!(status, StatusCode::OK);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["blocking_disabled"]["state"], "off");
        let left = health["blocking_disabled"]["remaining_seconds"]
            .as_u64()
            .expect("a number of seconds left");
        assert!(left > 0 && left <= 600, "{health}");

        // The same fact the route gives a caller who asks about the switch directly.
        let (_, body) = call(&router, get("/api/blocking/state")).await;
        let direct: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(direct["state"], "off");

        // And the field goes away again, rather than staying with `state: "on"` inside it.
        let (status, body) = call(&router, put_switch(r#"{"disabled": false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(health.get("blocking_disabled").is_none(), "{health}");
    }

    /// One setting changed, and the rest of the file left alone. The comments are
    /// what a program writing the whole file back would lose.
    #[tokio::test]
    async fn a_patch_changes_one_setting_and_keeps_the_comments() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 6"), "{text}");
        assert!(text.contains("#: server.toml"), "the comments went: {text}");
    }

    /// A setting the server cannot use is a problem document naming the field, not
    /// a bare 400. A web interface has to know which field to put the message
    /// next to.
    #[tokio::test]
    async fn a_value_the_server_refuses_names_the_setting() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":900}"#)).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["setting"], "max_retries");
        assert!(
            problem["detail"].as_str().unwrap().contains("0 to 10"),
            "{body}"
        );
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "a refused change became a revision"
        );
    }

    /// A stale `If-Match` is a conflict carrying the current revision, and the
    /// file is unchanged.
    #[tokio::test]
    async fn a_stale_if_match_is_a_conflict() {
        let (_dir, router, manager) = served();
        let first = crate::entity_tag::tag_of_for_tests(&manager, 1);
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        let running = manager.generations().current().unwrap().unwrap();

        let (status, body) = call(&router, patch_against(&first, r#"{"max_retries":5}"#)).await;

        assert_eq!(status, StatusCode::CONFLICT);
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["current_revision"], running);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(running),
            "the conflicting change was applied"
        );
    }

    /// A `PATCH` of `/api/server` with `body`, written against the entity tag `tag`.
    fn patch_against(tag: &str, body: &str) -> Request<Body> {
        signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("if-match", tag)
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    /// A tag of the running revision with another record, as a tag from before a restore that
    /// brought the revision number back, is the conflict of a stale tag, for each digit of its
    /// record, and nothing is applied. The applier decides it under its lock.
    #[tokio::test]
    async fn a_tag_of_another_record_is_a_conflict() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let start = tag.find('.').unwrap() + 1;
        for position in start..start + 32 {
            let mut other = tag.clone().into_bytes();
            other[position] = if other[position] == b'0' { b'1' } else { b'0' };
            let other = String::from_utf8(other).unwrap();
            // A key of its own for each, so each is a command of its own and not the repeat of
            // the refusal before it.
            let mut request = patch_against(&other, r#"{"max_retries":5}"#);
            request.headers_mut().insert(
                "idempotency-key",
                format!("digit-{position}").parse().unwrap(),
            );
            let (status, body) = call(&router, request).await;
            assert_eq!(status, StatusCode::CONFLICT, "{other}: {body}");
            assert!(body.contains("stale-revision"), "{body}");
            assert!(body.contains("written against If-Match"), "{body}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A change with no key against a tag of another record is refused, and the same change
    /// against the tag of a read then applies: the two are two commands, because the identifier of
    /// a change with no key names its tags and not the revision alone. The test over the socket
    /// found the second refused as the repeat of the first.
    #[tokio::test]
    async fn a_refused_tag_does_not_answer_the_change_against_a_new_read() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let mut other = tag.clone().into_bytes();
        let last = other.len() - 2;
        other[last] = if other[last] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        let (status, body) = call(&router, patch_against(&other, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("stale-revision"), "{body}");
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A bare revision, as an older server gave it, is the conflict of a stale tag even where it is
    /// the running revision, and nothing is applied.
    #[tokio::test]
    async fn a_bare_revision_is_a_conflict() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch_against("\"1\"", r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["current_revision"], 1);
        assert!(body.contains("names no record"), "{body}");
        // Without its quotes it is no entity tag at all, so it does not read.
        let (status, body) = call(&router, patch_against("1", r#"{"max_retries":5}"#)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A repeated idempotency key applies once, and the second answer is the
    /// first. That is what a client retrying after a timeout is asking for.
    #[tokio::test]
    async fn a_repeated_idempotency_key_applies_once() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "the-same-change")
                .body(Body::from(r#"{"latency_alpha":42}"#))
                .unwrap()
        };

        let (first_status, first) = call(&router, keyed()).await;
        let (second_status, second) = call(&router, keyed()).await;

        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(second_status, StatusCode::OK);
        assert_eq!(first, second, "the retry got a different answer");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "it applied twice"
        );
    }

    /// A rollback is a new revision with the old content.
    #[tokio::test]
    async fn a_rollback_restores_an_older_revision() {
        let (_dir, router, manager) = served();
        call(&router, patch(r#"{"max_retries":7}"#)).await;

        let request = signed()
            .method("POST")
            .uri("/api/revisions/1/rollback")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 3, "a rollback moved a number backwards");
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(!text.contains("max_retries = 7"), "{text}");
    }

    /// The history says what was applied, what refused, and where each came from.
    #[tokio::test]
    async fn the_history_shows_what_happened() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK);
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();

        assert!(
            history
                .iter()
                .any(|row| row["origin"] == "api" && row["state"] == "activated"),
            "{body}"
        );
        assert!(
            history
                .iter()
                .any(|row| row["state"] == "failed" && row["problem"].is_string()),
            "the refusal is not in the history: {body}"
        );
    }

    /// A first adoption that the build refused, and the next one that it took, are both in the
    /// history: the refused one with its reason, and the one that runs as revision 2, with names of
    /// their own.
    #[tokio::test]
    async fn the_history_holds_a_refused_adoption_and_the_one_after_it() {
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        hold.refuse_adoption
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (_dir, state, manager, _, _writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, hold);
        assert_eq!(manager.generations().current().unwrap(), Some(2));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK);
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let rows: Vec<(u64, &str, &str)> = history
            .iter()
            .map(|row| {
                (
                    row["revision"].as_u64().unwrap(),
                    row["state"].as_str().unwrap(),
                    row["origin"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            rows,
            vec![(2, "activated", "filesystem"), (1, "failed", "filesystem")],
            "{body}"
        );
        assert!(
            history[1]["problem"]
                .as_str()
                .is_some_and(|problem| problem.contains("holds no console")),
            "{body}"
        );
        assert_ne!(history[0]["command"], history[1]["command"], "{body}");
    }

    /// The history lists the revisions however many changes of records came after them, because
    /// it takes the rows with a revision before its limit. Review found the route filtering after
    /// the limit, which a page of changes of records through the API would have emptied.
    #[tokio::test]
    async fn the_history_keeps_its_revisions_under_changes_of_records() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        for at in 0..250 {
            let id = tadoru_core::CommandId::new(format!("record-{at}")).unwrap();
            ledger
                .record_without_revision(
                    &id,
                    &api,
                    "add a record",
                    &["example-test"],
                    i64::MAX / 2 + at,
                )
                .unwrap();
        }
        drop(ledger);

        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let history: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert!(
            history
                .iter()
                .any(|row| row["origin"] == "api" && row["state"] == "activated"),
            "{body}"
        );
        assert!(history.iter().all(|row| row["revision"].is_u64()), "{body}");
    }

    /// The revisions of one page of the history, newest first, with the status of the answer.
    async fn revisions_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
        let (status, body) = call(router, get(&format!("/api/revisions{query}"))).await;
        if status != StatusCode::OK {
            return (status, Vec::new());
        }
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let revisions = rows.iter().map(|row| row["revision"].as_u64().unwrap());
        (status, revisions.collect())
    }

    /// The pages cover the list once: 450 revisions, refused ones among them, come in pages of
    /// 200, 200 and 50 by `before`, each once and newest first, and then an empty page. A revision
    /// that lands between two reads moves no row of the next page.
    #[tokio::test]
    async fn the_pages_cover_the_history_once() {
        let (dir, router, _) = served();
        let (_, first) = revisions_of(&router, "?limit=1000").await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        let record = |name: String| {
            let id = tadoru_core::CommandId::new(name).unwrap();
            ledger.record(&id, &api, "a change", 100).unwrap();
            id
        };
        for at in first.len()..450 {
            let id = record(format!("change-{at}"));
            if at % 7 == 0 {
                let refused = tadoru_core::CommandState::Failed;
                ledger
                    .set_state(&id, refused, Some("refused"), 101)
                    .unwrap();
            }
        }

        let (status, page) = revisions_of(&router, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page.len(), 200, "the default is 200 rows");
        let mut seen = Vec::new();
        let mut before = None;
        let mut lengths = Vec::new();
        // Bounded, so a cursor that does not move fails here rather than looping.
        for _ in 0..10 {
            let query = before.map_or("?limit=200".to_owned(), |before: u64| {
                format!("?limit=200&before={before}")
            });
            let (status, page) = revisions_of(&router, &query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            if page.is_empty() {
                break;
            }
            lengths.push(page.len());
            before = page.last().copied();
            seen.extend(page);
        }
        assert_eq!(lengths, [200, 200, 50]);
        assert_eq!(seen, (1..=450).rev().collect::<Vec<u64>>());

        let (_, top) = revisions_of(&router, "?limit=200").await;
        record("one-more".to_owned());
        let next = format!("?limit=200&before={}", top.last().unwrap());
        let (_, next) = revisions_of(&router, &next).await;
        assert_eq!(
            next,
            (51..=250).rev().collect::<Vec<u64>>(),
            "a new row moved the page"
        );
        let (_, newest) = revisions_of(&router, "?limit=1").await;
        assert_eq!(newest, [451], "control: the new row is on the first page");
    }

    /// A page that does not read is a problem document, not the plain text 400 of the extractor.
    /// Control: the bounds themselves read.
    #[tokio::test]
    async fn a_bad_page_of_the_history_is_a_problem() {
        let (_dir, router, _) = served();
        for query in [
            "?limit=0",
            "?limit=1001",
            "?limit=x",
            "?before=x",
            "?before=-1",
            "?limit=1&limit=2",
        ] {
            let response = router
                .clone()
                .oneshot(get(&format!("/api/revisions{query}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            assert_eq!(kind, "application/problem+json", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{query}");
        }
        for query in [
            "?limit=1",
            "?limit=1000",
            "?before=0",
            "?before=18446744073709551615",
        ] {
            let (status, _) = revisions_of(&router, query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
        }
    }

    /// The `seq` of each row of one page of the account history, newest first, with the status.
    async fn seqs_of(router: &Router, query: &str) -> (StatusCode, Vec<u64>) {
        let (status, body) = call(router, get(&format!("/api/accounts/history{query}"))).await;
        if status != StatusCode::OK {
            return (status, Vec::new());
        }
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        (
            status,
            rows.iter()
                .map(|row| row["seq"].as_u64().unwrap())
                .collect(),
        )
    }

    /// The pages of the account history cover each change once by `seq`, and a change written
    /// between two reads moves no row of the next page.
    #[tokio::test]
    async fn the_pages_cover_the_account_history_once() {
        let (_dir, state, _, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let account = auth.accounts().unwrap().remove(0);
        let actor = state::Actor::nobody("test");
        let token = |id: String| state::Token {
            id,
            verifier: String::from("hashed"),
            kind: state::TokenKind::Api,
            label: None,
            account: Some(account.id.clone()),
            created_at: 100,
            expires_at: None,
            spent_at: None,
        };
        let (_, first) = seqs_of(&router, "?limit=1000").await;
        for n in first.len()..250 {
            auth.put_token(&token(format!("t{n}")), Some(&actor), 100)
                .unwrap();
        }

        let (status, page) = seqs_of(&router, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page.len(), 200, "the default is 200 rows");
        let mut seen = Vec::new();
        let mut before = None;
        let mut lengths = Vec::new();
        for _ in 0..10 {
            let query = before.map_or("?limit=100".to_owned(), |before: u64| {
                format!("?limit=100&before={before}")
            });
            let (status, page) = seqs_of(&router, &query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
            if page.is_empty() {
                break;
            }
            lengths.push(page.len());
            before = page.last().copied();
            seen.extend(page);
        }
        assert_eq!(lengths, [100, 100, 50]);
        let newest = seen[0];
        assert_eq!(seen, (1..=newest).rev().collect::<Vec<u64>>());

        let (_, top) = seqs_of(&router, "?limit=100").await;
        auth.put_token(&token("late".to_owned()), Some(&actor), 100)
            .unwrap();
        let next = format!("?limit=100&before={}", top.last().unwrap());
        let (_, next) = seqs_of(&router, &next).await;
        assert_eq!(
            next,
            (newest - 199..=newest - 100).rev().collect::<Vec<u64>>()
        );
        let (_, latest) = seqs_of(&router, "?limit=1").await;
        assert_eq!(
            latest,
            [newest + 1],
            "control: the new row is on the first page"
        );
    }

    /// A page of the account history that does not read is a problem document. Control: the
    /// bounds themselves read.
    #[tokio::test]
    async fn a_bad_page_of_the_account_history_is_a_problem() {
        let (_dir, router, _) = served();
        for query in [
            "?limit=0",
            "?limit=1001",
            "?limit=x",
            "?before=x",
            "?before=-1",
            "?limit=1&limit=2",
        ] {
            let response = router
                .clone()
                .oneshot(get(&format!("/api/accounts/history{query}")))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            assert_eq!(kind, "application/problem+json", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{query}");
        }
        for query in ["?limit=1", "?limit=1000"] {
            let (status, _) = seqs_of(&router, query).await;
            assert_eq!(status, StatusCode::OK, "{query}");
        }
        let (status, none) = seqs_of(&router, "?before=0").await;
        assert_eq!((status, none), (StatusCode::OK, Vec::new()));
        let (_, all) = seqs_of(&router, "").await;
        assert!(!all.is_empty());
        let past = format!("?before={}", all[0] + 1);
        for query in ["?before=18446744073709551615", past.as_str()] {
            let (status, page) = seqs_of(&router, query).await;
            assert_eq!((status, &page), (StatusCode::OK, &all), "{query}");
        }
    }

    /// One row runs: after two applied revisions and a refused change, the newest applied one is
    /// the one row with `running` true. A rollback with its tag in `If-Match` applies, and with
    /// the tag of the revision before it answers 409.
    #[tokio::test]
    async fn one_row_of_the_history_runs() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        let running: Vec<&serde_json::Value> =
            rows.iter().filter(|row| row["running"] == true).collect();
        assert_eq!(running.len(), 1, "{body}");
        assert_eq!(running[0]["revision"], 3, "{body}");
        let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["running"], false, "{body}");
        assert!(rows.iter().all(|row| row["running"].is_boolean()), "{body}");
        let tag = |revision: u64| {
            let row = rows.iter().find(|row| row["revision"] == revision).unwrap();
            row["tag"].as_str().unwrap().to_owned()
        };
        let rollback = |tag: String| {
            signed()
                .method("POST")
                .uri("/api/revisions/1/rollback")
                .header("if-match", tag)
                .body(Body::empty())
                .unwrap()
        };
        let (status, body) = call(&router, rollback(tag(2))).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = call(&router, rollback(tag(3))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `running` follows the live revision, not the newest activated row: a newer row that says
    /// `activated` while nothing published it, as a crash between the flip and the publish can
    /// leave, is not the one that runs.
    #[tokio::test]
    async fn running_is_the_live_revision_and_not_the_newest_activated_row() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let id = tadoru_core::CommandId::new("unpublished".to_owned()).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        ledger.record(&id, &api, "a change", 100).unwrap();
        let activated = tadoru_core::CommandState::Activated;
        ledger.set_state(&id, activated, None, 101).unwrap();
        drop(ledger);
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(rows[0]["revision"], 3, "{body}");
        assert_eq!(rows[0]["state"], "activated", "{body}");
        assert_eq!(rows[0]["running"], false, "{body}");
        let running: Vec<&serde_json::Value> =
            rows.iter().filter(|row| row["running"] == true).collect();
        assert_eq!(running.len(), 1, "{body}");
        assert_eq!(running[0]["revision"], 2, "{body}");
    }

    /// Where the running row is not on the page, no row of the page says `running`.
    #[tokio::test]
    async fn a_page_without_the_running_row_has_none_running() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let (status, body) = call(&router, get("/api/revisions?before=2")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        assert_eq!(rows.len(), 1, "{body}");
        assert_eq!(rows[0]["running"], false, "{body}");
        let (_, body) = call(&router, get("/api/revisions?limit=1")).await;
        assert!(body.contains(r#""running":true"#), "control: {body}");
    }

    /// The rows of the newest page of the history, by revision.
    async fn history_by_revision(
        router: &Router,
    ) -> std::collections::BTreeMap<u64, serde_json::Value> {
        let (status, body) = call(router, get("/api/revisions?limit=1000")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
        rows.into_iter()
            .map(|row| (row["revision"].as_u64().unwrap(), row))
            .collect()
    }

    /// The revisions of `rows` whose `restorable` is true, newest first.
    fn restorable_of(rows: &std::collections::BTreeMap<u64, serde_json::Value>) -> Vec<u64> {
        let restorable = rows.iter().filter(|(_, row)| row["restorable"] == true);
        restorable.map(|(revision, _)| *revision).rev().collect()
    }

    /// `restorable` follows the disk: after 12 applied revisions, the 10 below the running one read
    /// true, and the running one and the older ones, whose directories the prune deleted, read
    /// false. A directory deleted by hand reads false at the next read, and a rollback to it
    /// answers 422. Control: the row below it, whose directory stays, reads true.
    #[tokio::test]
    async fn restorable_follows_the_kept_generations() {
        let (dir, router, _) = served();
        for at in 0..12 {
            let (status, body) = call(
                &router,
                patch(&format!(r#"{{"max_retries":{}}}"#, 7 + at % 2)),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let rows = history_by_revision(&router).await;
        let running = *rows
            .iter()
            .find(|(_, row)| row["running"] == true)
            .unwrap()
            .0;
        assert!(running >= 13, "12 revisions and the first: {running}");
        assert!(rows.values().all(|row| row["restorable"].is_boolean()));
        let below: Vec<u64> = (running - 10..running).rev().collect();
        assert_eq!(restorable_of(&rows), below);

        let gone = running - 4;
        let directory = dir.path().join("state/generations").join(gone.to_string());
        std::fs::remove_dir_all(directory).unwrap();
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&gone]["restorable"], false);
        assert_eq!(rows[&(gone - 1)]["restorable"], true, "control");
        let rollback = signed()
            .method("POST")
            .uri(format!("/api/revisions/{gone}/rollback"))
            .header("if-match", rows[&running]["tag"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, rollback).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains(&format!("generations/{gone}")), "{body}");
    }

    /// A kept directory replaced by a symbolic link to a copy of itself reads `restorable` false,
    /// and a rollback to it answers 422: the rollback opens the directory as the server opens a
    /// path, with `O_NOFOLLOW`, and does not read the copy that the link points at. The difference
    /// of it answers 404, as for a revision that is not kept, and the revision that ran still runs.
    /// Control: the row below it, a directory, reads true.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_generation_that_is_a_link_is_not_restorable() {
        let (dir, router, _) = served();
        for retries in [3, 4, 5] {
            let (status, body) =
                call(&router, patch(&format!(r#"{{"max_retries":{retries}}}"#))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let rows = history_by_revision(&router).await;
        let running = *rows
            .iter()
            .find(|(_, row)| row["running"] == true)
            .unwrap()
            .0;
        let linked = running - 1;
        assert_eq!(rows[&linked]["restorable"], true, "before the link");
        let store = dir.path().join("state/generations");
        let directory = store.join(linked.to_string());
        let copy = dir.path().join("copy");
        std::fs::rename(&directory, &copy).unwrap();
        std::os::unix::fs::symlink(&copy, &directory).unwrap();

        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&linked]["restorable"], false, "{:?}", rows[&linked]);
        assert_eq!(rows[&(linked - 1)]["restorable"], true, "control");
        let difference = format!("/api/revisions/{linked}/difference");
        let (status, body) = call(&router, get(&difference)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        let rollback = signed()
            .method("POST")
            .uri(format!("/api/revisions/{linked}/rollback"))
            .header("if-match", rows[&running]["tag"].as_str().unwrap())
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, rollback).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
        assert!(
            problem["detail"]
                .as_str()
                .unwrap()
                .contains("symbolic link"),
            "{body}"
        );
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&running]["running"], true, "{:?}", rows[&running]);
        assert_eq!(
            rows.values().filter(|row| row["running"] == true).count(),
            1
        );
    }

    /// A listing of `generations/` that fails answers 500 `storage`, not a page where every row
    /// reads `restorable` false. Control: the same read with the mode back answers 200.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_listing_of_the_kept_generations_that_fails_answers_500() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        let store = dir.path().join("state/generations");
        let mode = std::fs::metadata(&store).unwrap().permissions();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&store).is_ok() {
            // Running as root. Nothing here can be asserted.
            std::fs::set_permissions(&store, mode).unwrap();
            return;
        }
        let response = router.clone().oneshot(get("/api/revisions")).await.unwrap();
        std::fs::set_permissions(&store, mode).unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["type"], "/problems/storage", "{problem}");
        assert_eq!(
            problem["title"],
            "The kept configurations could not be listed"
        );
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// Each row names what it changed, a refused one too, by file and setting. A row whose ledger
    /// holds nothing for it, as a row from before migration 16, has no `changed` key, not `null`.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn each_row_names_what_it_changed() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let rows = history_by_revision(&router).await;
        let named = serde_json::json!({"files": [
            {"file": "server.toml", "change": "replaced", "settings": ["max_retries"]}
        ]});
        let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["changed"], named, "{refused:?}");
        let running = rows.values().find(|row| row["running"] == true).unwrap();
        assert_eq!(running["changed"], named, "{running:?}");

        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        ledger
            .lock_for_tests()
            .execute("UPDATE commands SET changes = NULL", [])
            .unwrap();
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!body.contains("changed"), "{body}");
    }

    /// The state and the record of a row decide too: a kept row that says `failed` reads false,
    /// and the same row at `received`, with its record, reads true. A row with a directory and no
    /// record reads false, and so does a refused change, which made no generation.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn restorable_needs_a_record_and_a_row_that_did_not_fail() {
        let (dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":3}"#)).await;
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let rows = history_by_revision(&router).await;
        let refused = rows.values().find(|row| row["state"] == "failed").unwrap();
        assert_eq!(refused["restorable"], false);
        assert_eq!(rows[&2]["restorable"], true, "control: {:?}", rows[&2]);

        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let id = tadoru_core::CommandId::new(rows[&2]["command"].as_str().unwrap().to_owned());
        let id = id.unwrap();
        let set = |state| ledger.set_state(&id, state, None, 200).unwrap();
        set(tadoru_core::CommandState::Failed);
        assert_eq!(history_by_revision(&router).await[&2]["restorable"], false);
        set(tadoru_core::CommandState::Received);
        assert_eq!(history_by_revision(&router).await[&2]["restorable"], true);

        // The record decides too: one that does not parse, and the record of revision 3 on the row
        // of revision 2, each read false. Control: its own record back reads true.
        let own = ledger.by_revision(2).unwrap().unwrap().generation.unwrap();
        let other = ledger.by_revision(3).unwrap().unwrap().generation.unwrap();
        for (record, restorable) in [
            (b"not a record".to_vec(), false),
            (other, false),
            (own, true),
        ] {
            ledger.stage_again_for_tests(&id, &record);
            let rows = history_by_revision(&router).await;
            assert_eq!(rows[&2]["state"], "staged");
            assert_eq!(rows[&2]["restorable"], restorable, "{:?}", rows[&2]);
        }

        let bare = tadoru_core::CommandId::new("no-record".to_owned()).unwrap();
        let api = tadoru_core::ChangeOrigin::Api {
            user: "admin".into(),
        };
        ledger.record(&bare, &api, "a change", 300).unwrap();
        let rows = history_by_revision(&router).await;
        let newest = *rows.keys().next_back().unwrap();
        std::fs::create_dir(
            dir.path()
                .join("state/generations")
                .join(newest.to_string()),
        )
        .unwrap();
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&newest]["state"], "received");
        assert_eq!(rows[&newest]["restorable"], false);
    }

    /// A rollback agrees with `restorable`. A change that fails after its stage, with a pointer
    /// that cannot be written, leaves a kept row with its record that says `failed`. It reads
    /// `restorable` false, and a rollback to it answers 422 with the words "failed, so a rollback
    /// cannot reach it". So does a change refused before its stage. Control: the same kept row at
    /// `received` reads true, and the rollback to it applies.
    #[tokio::test]
    async fn a_rollback_to_a_failed_row_is_refused_as_restorable_says() {
        use std::sync::atomic::Ordering;
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        let (dir, state, _, _, writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
        drop(writer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let pointer = dir.path().join("state/generations/current");
        hold.pointer_in_the_way.store(true, Ordering::SeqCst);
        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "the pointer cannot be written: {body}"
        );
        assert!(
            !hold.pointer_in_the_way.load(Ordering::SeqCst),
            "the check ran"
        );
        std::fs::remove_dir_all(&pointer).unwrap();
        std::fs::write(&pointer, "2\n").unwrap();
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let staged = ledger.by_revision(3).unwrap().unwrap();
        assert_eq!(staged.state, tadoru_core::CommandState::Failed);
        assert!(staged.generation.is_some(), "the stage recorded it");
        assert!(
            dir.path().join("state/generations/3").is_dir(),
            "the stage kept it"
        );
        let id = staged.id;
        let rollback = |revision: u64, tag: &str| {
            signed()
                .method("POST")
                .uri(format!("/api/revisions/{revision}/rollback"))
                .header("if-match", tag)
                .body(Body::empty())
                .unwrap()
        };
        let rows = history_by_revision(&router).await;
        let tag = |rows: &std::collections::BTreeMap<u64, serde_json::Value>| {
            let running = rows.values().find(|row| row["running"] == true).unwrap();
            running["tag"].as_str().unwrap().to_owned()
        };
        let refused = *rows
            .iter()
            .find(|(revision, row)| **revision != 3 && row["state"] == "failed")
            .unwrap()
            .0;
        for revision in [3, refused] {
            assert_eq!(rows[&revision]["state"], "failed", "{:?}", rows[&revision]);
            assert_eq!(
                rows[&revision]["restorable"], false,
                "{:?}",
                rows[&revision]
            );
            let running = tag(&history_by_revision(&router).await);
            let (status, body) = call(&router, rollback(revision, &running)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
            assert_eq!(problem["title"], "The configuration would not be valid");
            assert_eq!(
                problem["detail"],
                format!("revision {revision} failed, so a rollback cannot reach it")
            );
            assert_eq!(problem["setting"], "payload", "{body}");
            assert_eq!(problem["file"], format!("generations/{revision}"), "{body}");
        }

        // Control: the same row at `received` reads true, and the rollback to it applies. A
        // change comes first, so the rollback is not the one that the same tag already refused.
        ledger
            .set_state(&id, tadoru_core::CommandState::Received, None, 300)
            .unwrap();
        call(&router, patch(r#"{"max_retries":5}"#)).await;
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
        let (status, body) = call(&router, rollback(3, &tag(&rows))).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// A change refused past its stage, whose `failed` the ledger did not take, keeps its row at
    /// `staged`. Its revision never ran, so the row reads `restorable` false, and the difference
    /// and the rollback answer the 422 of a row that failed. Control: a change that ran, whose
    /// `activated` the ledger did not take, stays at `staged` too. Once a later change overtakes it,
    /// it reads true, and the rollback to it applies, as before.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_row_whose_refusal_was_not_written_is_not_restorable() {
        use std::sync::atomic::Ordering;
        let hold = std::sync::Arc::new(crate::testing::Hold::default());
        let (dir, state, _, _, writer) =
            crate::testing::served_holding(tadoru_core::Role::Admin, std::sync::Arc::clone(&hold));
        drop(writer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let ledger = state::ControlStore::open(&dir.path().join("state")).unwrap();
        let refuse = |to: &str| {
            let sql = format!(
                "CREATE TRIGGER refuse_{to} BEFORE UPDATE OF state ON commands \
                 WHEN NEW.state = '{to}' \
                 BEGIN SELECT RAISE(ABORT, 'the write of {to} fails, for a test'); END"
            );
            ledger.lock_for_tests().execute(&sql, []).unwrap();
        };
        let allow = |to: &str| {
            let sql = format!("DROP TRIGGER refuse_{to}");
            ledger.lock_for_tests().execute(&sql, []).unwrap();
        };
        let (status, body) = call(&router, patch(r#"{"max_retries":3}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // Revision 3 runs, and its row stays at `staged`.
        refuse("activated");
        call(&router, patch(r#"{"max_retries":4}"#)).await;
        allow("activated");
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
        assert_eq!(rows[&3]["running"], true, "{:?}", rows[&3]);

        // Revision 4 is refused after its stage, and its row stays at `staged`.
        let pointer = dir.path().join("state/generations/current");
        refuse("failed");
        hold.pointer_in_the_way.store(true, Ordering::SeqCst);
        let (status, body) = call(&router, patch(r#"{"max_retries":5}"#)).await;
        allow("failed");
        assert_ne!(
            status,
            StatusCode::OK,
            "the pointer cannot be written: {body}"
        );
        assert!(
            !hold.pointer_in_the_way.load(Ordering::SeqCst),
            "the check ran"
        );
        std::fs::remove_dir_all(&pointer).unwrap();
        std::fs::write(&pointer, "3\n").unwrap();
        let unwritten = ledger.by_revision(4).unwrap().unwrap();
        assert_eq!(unwritten.state, tadoru_core::CommandState::Staged);
        assert!(unwritten.generation.is_some(), "the stage recorded it");
        assert!(
            !dir.path().join("state/generations/4").exists(),
            "the generation that never ran is deleted"
        );

        // Revision 5 overtakes both.
        let (status, body) = call(&router, patch(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows = history_by_revision(&router).await;
        assert_eq!(rows[&5]["running"], true, "{:?}", rows[&5]);
        assert_eq!(rows[&4]["state"], "staged", "{:?}", rows[&4]);
        assert_eq!(rows[&4]["restorable"], false, "{:?}", rows[&4]);
        assert_eq!(rows[&3]["state"], "staged", "{:?}", rows[&3]);
        assert_eq!(rows[&3]["restorable"], true, "control: {:?}", rows[&3]);
        let tag = rows[&5]["tag"].as_str().unwrap().to_owned();

        let refused = |body: &str| {
            let problem: serde_json::Value = serde_json::from_str(body).unwrap();
            assert_eq!(problem["type"], "/problems/invalid-configuration", "{body}");
            assert_eq!(
                problem["detail"], "revision 4 failed, so a rollback cannot reach it",
                "{body}"
            );
            assert_eq!(problem["file"], "generations/4", "{body}");
            assert_eq!(problem["setting"], "payload", "{body}");
        };
        let (status, body) = call(&router, get("/api/revisions/4/difference")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        refused(&body);
        let rollback = |revision: u64| {
            signed()
                .method("POST")
                .uri(format!("/api/revisions/{revision}/rollback"))
                .header("if-match", tag.as_str())
                .body(Body::empty())
                .unwrap()
        };
        let (status, body) = call(&router, rollback(4)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        refused(&body);

        // Control: the rollback to the revision that ran applies.
        let (status, body) = call(&router, rollback(3)).await;
        assert_eq!(status, StatusCode::OK, "control: {body}");
    }

    /// A `PUT` is the file's text, and it replaces the whole file. So what the
    /// body leaves out goes back to the default, comments included. That is the
    /// difference from `PATCH`, and it is why a client that means to change one
    /// setting uses the other one.
    #[tokio::test]
    async fn a_put_replaces_the_whole_file() {
        let (_dir, router, manager) = served();
        call(&router, patch(r#"{"max_retries":9}"#)).await;

        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .header("content-type", "text/plain")
            .body(Body::from("latency_alpha = 30\n"))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("latency_alpha = 30"), "{text}");
        assert!(
            !text.contains("max_retries"),
            "the replaced setting stayed: {text}"
        );
    }

    /// Text that is not a config file is refused with the line, which is the part
    /// a person needs to fix it.
    #[tokio::test]
    async fn a_put_of_text_that_is_not_a_config_file_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .body(Body::from("this is not TOML at all"))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(problem["line"].is_number(), "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A, then B, then A again is three changes. The derived identifier carries
    /// the revision that is running, so the last one is not read as a repeat of
    /// the first. Without that, the third change silently did not happen.
    #[tokio::test]
    async fn the_same_change_twice_with_another_in_between_applies_three_times() {
        let (_dir, router, manager) = served();

        let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let (middle, _) = call(&router, patch(r#"{"max_retries":5}"#)).await;
        let (last, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(
            (first, middle, last),
            (StatusCode::OK, StatusCode::OK, StatusCode::OK)
        );

        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 4, "the third change was read as a repeat: {body}");
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 4"), "{text}");
    }

    /// Without a key and without `If-Match`, the same change sent twice applies
    /// twice. The server cannot tell a retry from somebody asking for the same
    /// thing again, and the header is how a client says which it is. What it must
    /// not do is answer the second one as though it were the first, which is what
    /// the test above is about.
    #[tokio::test]
    async fn the_same_change_twice_makes_one_revision() {
        let (_dir, router, manager) = served();
        let (first, _) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let (second, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;

        assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
        // The second one changed nothing, so it spent no revision number. Not because of
        // the identifier, which differs without a key: because the content it would
        // write is the content that is running. The answer
        // names the revision holding the change either way, which is what a retry after
        // a timeout needs to read.
        assert!(
            body.contains("\"revision\":2"),
            "the second answer does not name the revision that holds the change: {body}"
        );
        let revision = manager.generations().current().unwrap().unwrap();
        assert_eq!(revision, 2);
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(text.contains("max_retries = 4"), "{text}");

        // A different change is a change, and it is the next revision.
        call(&router, patch(r#"{"max_retries":5}"#)).await;
        assert_eq!(manager.generations().current().unwrap(), Some(3));
    }

    /// With `If-Match`, a retry of a change that was applied gets the first
    /// attempt's answer rather than a second application. The revision is in the
    /// derived identifier, so the two attempts are one command. That is the
    /// protection a client gets without choosing a key.
    #[tokio::test]
    async fn with_if_match_a_retry_cannot_apply_twice() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let against = || patch_against(&tag, r#"{"max_retries":4}"#);

        let (first, first_body) = call(&router, against()).await;
        let (second, second_body) = call(&router, against()).await;

        assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
        assert_eq!(first_body, second_body, "the retry got a different answer");
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A body this server cannot read answers with a problem document.
    ///
    /// Every failure a handler raises is `application/problem+json`,
    /// and an extractor's refusal used to be the exception: a bare status and a line of
    /// text, which a client matching on the problem type cannot use. Found by review.
    #[tokio::test]
    async fn an_unreadable_body_is_a_problem_document() {
        let (_dir, router, _manager) = served();

        // A route with no credential, refused by the extractor.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unreadable-body"), "{body}");

        // The same route with no content type at all.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .body(Body::from(r#"{"user":"a","password":"b"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(body.contains("wrong-content-type"), "{body}");

        // A route that needs a credential says 401 first, and says nothing about the
        // body: a caller told their content type is wrong has learned the route is there.
        let (status, body) = call(
            &router,
            Request::builder()
                .method("POST")
                .uri("/api/accounts")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("unreadable-body"), "{body}");

        // With a credential, the same body names what is wrong with it.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(body.contains("unreadable-body"), "{body}");
        assert!(
            body.contains("role"),
            "the detail does not name the field: {body}"
        );

        // And a `PUT` of a file, with bytes that are not text. A `PUT` takes any
        // content type, and this one is refused for its bytes rather than its label.
        let (status, body) = call(
            &router,
            signed()
                .method("PUT")
                .uri("/api/server")
                .body(Body::from(vec![0xff, 0xfe, 0xfd]))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unreadable-body"), "{body}");

        // A `PATCH` of the same file takes JSON, so it needs the type that says so.
        // The route declares this answer, and review found the declaration true of
        // every other JSON route and not of this one.
        let (status, body) = call(
            &router,
            signed()
                .method("PATCH")
                .uri("/api/server")
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(body.contains("wrong-content-type"), "{body}");
    }

    /// A keyed change is recorded even when it writes what is already there.
    ///
    /// A key promises exact replay, and a command that was never recorded cannot keep
    /// that promise: after the content moved on, the same key would apply rather than
    /// answer with the first outcome. So the no-op rule is asked for by a caller without
    /// a key, and a keyed request spends its revision.
    /// Found by review.
    #[tokio::test]
    async fn a_keyed_change_is_recorded_even_when_it_changes_nothing() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .uri("/api/server")
                .header("idempotency-key", "the-same-key")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap()
        };

        let (first, first_body) = call(&router, keyed()).await;
        assert_eq!(first, StatusCode::OK);
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // The same value again, under the same key: the first outcome, from the ledger.
        let (second, second_body) = call(&router, keyed()).await;
        assert_eq!(second, StatusCode::OK);
        assert_eq!(first_body, second_body, "the replay got a different answer");
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // And again after the content moved away. The ledger still answers, because the
        // key is what the command is filed under.
        call(&router, patch(r#"{"max_retries":9}"#)).await;
        assert_eq!(manager.generations().current().unwrap(), Some(3));
        let (third, third_body) = call(&router, keyed()).await;
        assert_eq!(third, StatusCode::OK);
        assert_eq!(
            third_body, first_body,
            "a replay after the content moved applied instead of answering"
        );
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(3),
            "the replay spent a revision"
        );
    }

    /// One key cannot answer for two different changes. A client that reuses a key
    /// by mistake used to be told its second change was applied when the first one
    /// was.
    #[tokio::test]
    async fn one_key_does_not_answer_for_another_change() {
        let (_dir, router, manager) = served();
        let keyed = |body: &str| {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "reused")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        call(&router, keyed(r#"{"max_retries":4}"#)).await;
        let (status, body) = call(&router, keyed(r#"{"max_retries":6}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let revision = manager.generations().current().unwrap().unwrap();
        let text = String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned();
        assert!(
            text.contains("max_retries = 6"),
            "the second change was lost: {text}"
        );
    }

    /// An empty key is refused rather than treated as no key, because a client
    /// sending one believes it is protected and it would not be.
    #[tokio::test]
    async fn an_empty_idempotency_key_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("PATCH")
            .header("content-type", "application/json")
            .uri("/api/server")
            .header("idempotency-key", "   ")
            .body(Body::from(r#"{"max_retries":4}"#))
            .unwrap();

        let (status, _) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A read carries the revision it answered from, which is the value the client
    /// sends back in `If-Match`. Without it a client has to read the revision from
    /// somewhere else, and that races with whatever is changing the configuration.
    #[tokio::test]
    async fn a_read_carries_the_revision_as_an_entity_tag() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let record = tag.trim_matches('"').strip_prefix("1.").unwrap();
        assert_eq!(record.len(), 32, "{tag}");
        for path in ["/api/server", "/api/node", "/api/blocking", "/api/clients"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(
                response.headers().get("etag").unwrap(),
                tag.as_str(),
                "{path} answered without the revision it answered from and its record"
            );
        }
        // A read of state that moves with no new revision carries no tag.
        for path in ["/api/health", "/api/blocking/sources"] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.headers().get("etag"), None, "{path}");
        }

        // And the tag a read gives is a tag a change is accepted against.
        let (status, body) = call(&router, patch_against(&tag, r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// `name` of `node.toml` has no default in the file, so a read answers null for it, as for
    /// `root_hints`. A write through the command path names the node, and a name that breaks the
    /// rule is refused with the setting named.
    #[tokio::test]
    async fn the_name_of_the_node_reads_null_until_a_write_names_it() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.info = Some(std::sync::Arc::new(crate::info::Process {
            version: "0.1.0",
            build: None,
            started: crate::info::Started::now(),
            host_name: Some("host-a".to_owned()),
            update: None,
        }));
        let router = crate::testing::router(state, crate::Door::Socket);
        let node = |body: &str| {
            signed()
                .method("PATCH")
                .uri("/api/node")
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap()
        };
        let (status, body) = call(&router, get("/api/node")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read.get("name"), Some(&serde_json::Value::Null), "{body}");

        let (status, body) = call(&router, node(r#"{"name": "dns 1"}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("is not a name of a node"), "{body}");
        let (_, body) = call(&router, get("/api/info")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["node"], "host-a", "{body}");

        let (status, body) = call(&router, node(r#"{"name": "dns1"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&router, get("/api/node")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["name"], "dns1", "{body}");
        let (_, body) = call(&router, get("/api/info")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["node"], "dns1", "{body}");
    }

    /// `Applied` and `GET /api/info` name each setting of the running revision that waits for a
    /// restart, against what the process serves, and leave the list out while none waits. A repeat
    /// of a keyed change answers the list of now too.
    #[tokio::test]
    async fn a_change_names_what_waits_for_a_restart() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.info = Some(std::sync::Arc::new(crate::info::Process {
            version: "0.1.0",
            build: None,
            started: crate::info::Started::now(),
            host_name: None,
            update: None,
        }));
        // What a process that started with the running revision serves, with one UDP worker on
        // each address.
        let node = state.live.snapshot().node.clone();
        state.serving = Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            tadoru_core::Serving {
                metrics: node.metrics_listen(),
                udp_workers: node.listen().iter().map(|at| (at.address(), 1)).collect(),
                devices: tadoru_core::ListenList::ALL
                    .into_iter()
                    .flat_map(|list| {
                        node.listen_list(list)
                            .iter()
                            .map(move |at| ((list, at.address()), at.device().cloned()))
                    })
                    .collect(),
                clock_grace: node.clock_grace(),
                telemetry: Some(node.telemetry_served()),
            },
        )));
        let router = crate::testing::router(state, crate::Door::Socket);
        let change = |body: &str, key: Option<&str>| {
            let mut request = signed()
                .method("PATCH")
                .uri("/api/node")
                .header("content-type", "application/json");
            if let Some(key) = key {
                request = request.header("idempotency-key", key);
            }
            request.body(Body::from(body.to_owned())).unwrap()
        };
        let waiting = |body: &str| {
            let read: serde_json::Value = serde_json::from_str(body).unwrap();
            read.get("waits_for_restart").cloned()
        };

        // The running revision asks for one worker per core, so the first change asks for the one
        // worker that runs.
        let (status, body) = call(&router, change(r#"{"udp_workers": 1}"#, None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), None, "the count that runs: {body}");

        let (status, body) = call(&router, change(r#"{"name": "dns1"}"#, None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            waiting(&body),
            None,
            "a change that applies at once: {body}"
        );
        let (_, body) = call(&router, get("/api/info")).await;
        assert_eq!(waiting(&body), None, "{body}");

        let more = r#"{"udp_workers": 2}"#;
        let named = Some(serde_json::json!(["udp_workers"]));
        let (status, body) = call(&router, change(more, Some("one"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), named, "{body}");
        let (status, body) = call(&router, change(more, Some("one"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(waiting(&body), named, "a repeat: {body}");
        let (_, body) = call(&router, get("/api/info")).await;
        assert_eq!(waiting(&body), named, "{body}");
        let (_, body) = call(&router, get("/api/health")).await;
        assert!(!body.contains("waits_for_restart"), "{body}");
    }

    /// The row of the running revision in `/api/revisions` carries the tag that a read of the
    /// configuration carries, and a change against it applies. A refused change has no tag.
    #[tokio::test]
    async fn the_running_row_carries_the_tag_of_a_read() {
        let (_dir, router, _manager) = served();
        call(&router, patch(r#"{"max_retries":900}"#)).await;
        let response = router.clone().oneshot(get("/api/server")).await.unwrap();
        let read = response.headers()["etag"].to_str().unwrap().to_owned();
        let (status, body) = call(&router, get("/api/revisions")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rows: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = rows.as_array().unwrap();
        let running = rows.iter().find(|row| row["revision"] == 1).unwrap();
        assert_eq!(running["tag"], read.as_str(), "{body}");
        let refused = rows.iter().find(|row| row["state"] == "failed").unwrap();
        assert!(refused.get("tag").is_none(), "{body}");
        let (status, body) = call(&router, patch_against(&read, r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The health answer carries no entity tag on any door, with a credential and without one: its
    /// body moves with no new revision.
    #[tokio::test]
    async fn health_carries_no_tag_on_any_door() {
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let (_dir, state, _manager, token) = crate::testing::served();
            let router = crate::testing::router(state, door);
            for credential in [None, Some(format!("Bearer {token}"))] {
                let mut request = Request::builder().uri("/api/health");
                if let Some(credential) = &credential {
                    request = request.header("authorization", credential);
                }
                let response = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK, "{door:?} {credential:?}");
                assert_eq!(response.headers().get("etag"), None, "{door:?}");
            }
        }
    }

    /// A keyed change that applied gets its first answer from a retry of its key, whatever tag the
    /// retry sends: the ledger answers a repeat before the tag is compared.
    #[tokio::test]
    async fn a_keyed_retry_gets_its_first_answer_whatever_its_tag() {
        let (_dir, router, manager) = served();
        let tag = crate::entity_tag::tag_of_for_tests(&manager, 1);
        let keyed = |tag: &str| {
            let mut request = patch_against(tag, r#"{"max_retries":4}"#);
            request
                .headers_mut()
                .insert("idempotency-key", "the-one".parse().unwrap());
            request
        };
        let (first, first_body) = call(&router, keyed(&tag)).await;
        assert_eq!(first, StatusCode::OK, "{first_body}");
        for retry in ["\"1\"", "W/\"1\"", tag.as_str()] {
            let (status, body) = call(&router, keyed(retry)).await;
            assert_eq!((status, &body), (first, &first_body), "{retry}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// A read answers the change once it is applied, which is the whole promise of
    /// reading from the snapshot rather than from the files.
    #[tokio::test]
    async fn a_read_answers_the_change_that_was_applied() {
        let (_dir, router, _) = served();
        call(&router, patch(r#"{"max_retries":6}"#)).await;

        let (status, body) = call(&router, get("/api/server")).await;
        assert_eq!(status, StatusCode::OK);
        let settings: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(settings["max_retries"], 6, "{body}");

        let (_, health) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&health).unwrap();
        assert_eq!(health["revision"], 2);
    }

    /// A refusal reaches `/health`, so a monitoring system sees that something
    /// tried to change the configuration and the server would not have it.
    #[tokio::test]
    async fn health_reports_the_last_refusal() {
        let (_dir, router, _) = served();
        let (_, before) = call(&router, get("/api/health")).await;
        assert!(!before.contains("last_failure"), "{before}");

        call(&router, patch(r#"{"max_retries":900}"#)).await;

        let (_, after) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&after).unwrap();
        assert!(
            health["last_failure"]["problem"]
                .as_str()
                .unwrap_or_default()
                .contains("0 to 10"),
            "{after}"
        );
        assert_eq!(health["revision"], 1, "a refusal moved the revision");
    }

    /// The health answer gives each entry of `listen` as `node.toml` writes it back, with the
    /// port that an entry left out, and with its device after `@` on Linux, where a device reads.
    /// Elsewhere the entry with a device is refused with 422 under its setting, and the answer
    /// keeps the list before it.
    #[tokio::test]
    async fn health_gives_each_listen_entry_as_written() {
        let (_dir, router, _) = served();
        let node = |body: &str| {
            signed()
                .method("PATCH")
                .uri("/api/node")
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap()
        };
        let listen = |health: &str| {
            let health: serde_json::Value = serde_json::from_str(health).unwrap();
            health["listen"].clone()
        };
        let (status, body) = call(
            &router,
            node(r#"{"listen": ["192.0.2.1", "[2001:db8::1]:53", "[fe80::1%7]:5353"]}"#),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let wanted = serde_json::json!(["192.0.2.1:5300", "[2001:db8::1]:53", "[fe80::1%7]:5353"]);
        let (_, health) = call(&router, get("/api/health")).await;
        assert_eq!(listen(&health), wanted, "{health}");
        let (_, written) = call(&router, get("/api/node")).await;
        assert_eq!(listen(&written), wanted, "{written}");

        let (status, body) = call(&router, node(r#"{"listen": ["192.0.2.1:53@eth0"]}"#)).await;
        if cfg!(target_os = "linux") {
            assert_eq!(status, StatusCode::OK, "{body}");
            let wanted = serde_json::json!(["192.0.2.1:53@eth0"]);
            let (_, health) = call(&router, get("/api/health")).await;
            assert_eq!(listen(&health), wanted, "{health}");
            let (_, written) = call(&router, get("/api/node")).await;
            assert_eq!(listen(&written), wanted, "{written}");
        } else {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(problem["setting"], "listen", "{body}");
            assert_eq!(
                problem["detail"],
                "\"192.0.2.1:53@eth0\" names the device \"eth0\", and a listener binds to a \
                 device on Linux alone. Remove the device to listen on 192.0.2.1:53",
                "{body}"
            );
            let (_, health) = call(&router, get("/api/health")).await;
            assert_eq!(listen(&health), wanted, "{health}");
        }
    }

    /// A zone whose journal does not read is stopped by the replay of the start, and the health
    /// answer names it with its state and its reason.
    #[tokio::test]
    async fn health_names_a_zone_that_the_start_stopped() {
        let (dir, state, manager, _) = crate::testing::served();
        let live = std::sync::Arc::clone(&state.live);
        let file = |name: &str, content: &str| Payload::CreateFile {
            path: PathBuf::from(format!("zones/lab-test/{name}")),
            content: content.into(),
        };
        let add = Command {
            id: tadoru_core::CommandId::new("add-zone").unwrap(),
            origin: config::ChangeOrigin::Api {
                user: "admin".into(),
            },
            revision: None,
            payload: Payload::Batch(vec![
                file("zone.toml", "name = \"lab.test\"\nkind = \"primary\"\n"),
                file(
                    "records.zone",
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.0.2.1\n",
                ),
            ]),
        };
        manager.submit(add, 200).unwrap();
        let journal = dir.path().join("state/zones/lab-test/updates.jnl");
        std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
        std::fs::write(&journal, [0xaa; 200]).unwrap();
        let snapshot = manager.snapshot_of(live.revision()).unwrap();
        manager
            .replay_and_publish(snapshot, |snapshot| {
                live.publish(snapshot);
                Ok::<(), CommandError>(())
            })
            .unwrap();

        let router = crate::testing::router(state, crate::Door::Socket);
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["zones"][0]["zone"], "lab-test", "{body}");
        assert_eq!(health["zones"][0]["state"], "stopped", "{body}");
        assert!(
            health["zones"][0]["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty()),
            "{body}"
        );
    }

    /// The `zones` list names each zone with its state and its reason, in order, and the answer
    /// leaves it out where it is empty.
    #[tokio::test]
    async fn health_names_each_zone_that_takes_no_update() {
        let listed = zone_health(vec![
            (
                "example-test",
                config::ZoneState::Stopped,
                std::sync::Arc::from("damaged"),
            ),
            (
                "other-test",
                config::ZoneState::AtFiles,
                std::sync::Arc::from("unmarked"),
            ),
            (
                "third-test",
                config::ZoneState::Unsettled,
                std::sync::Arc::from("did not finish"),
            ),
        ]);
        let json = serde_json::to_value(&listed).unwrap();
        assert_eq!(
            json,
            serde_json::json!([
                {"zone": "example-test", "state": "stopped", "reason": "damaged"},
                {"zone": "other-test", "state": "at_files", "reason": "unmarked"},
                {"zone": "third-test", "state": "unsettled", "reason": "did not finish"},
            ])
        );
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/health")).await;
        assert!(!body.contains("\"zones\""), "{body}");
    }

    /// Every method the schema documents is a method the router accepts, and every
    /// other method on those paths is refused. The path list above cannot catch a
    /// route added with a method nobody documented, and this does.
    #[tokio::test]
    async fn the_schema_and_the_router_agree_about_methods() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();

        for path in PATHS {
            let documented = document["paths"][path]
                .as_object()
                .expect("a documented path")
                .keys()
                .map(|method| method.to_uppercase())
                .collect::<Vec<String>>();

            for method in [
                "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
            ] {
                // axum answers HEAD wherever it answers GET, without an entry of
                // its own. A test that did not know that would call the router
                // wrong rather than the schema.
                let expected = if method == "HEAD" {
                    documented.contains(&String::from("GET"))
                } else {
                    documented.contains(&method.to_string())
                };
                let request = signed()
                    .method(method)
                    .uri(path.replace("{revision}", "1"))
                    .body(Body::empty())
                    .unwrap();
                let status = router.clone().oneshot(request).await.unwrap().status();
                let refused = status == StatusCode::METHOD_NOT_ALLOWED;

                assert_eq!(
                    expected, !refused,
                    "{method} {path} is served and documented differently"
                );
            }
        }
    }

    /// `ROUTES` and the operations of the OpenAPI document match, method and path, in both
    /// directions. A second method on a path that is already there changes nothing in `PATHS`,
    /// so this is the test that holds such a method to a row of what it needs.
    #[tokio::test]
    async fn every_operation_of_the_schema_has_a_row_of_what_it_needs() {
        let (_dir, router, _) = served();
        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();

        let mut documented: Vec<(String, String)> = Vec::new();
        for (path, operations) in document["paths"].as_object().expect("paths") {
            for method in operations.as_object().expect("operations").keys() {
                documented.push((method.to_uppercase(), path.clone()));
            }
        }
        let rows: Vec<(String, String)> = crate::guard::ROUTES
            .iter()
            .map(|route| (route.method.to_string(), String::from(route.path)))
            .collect();
        for operation in &documented {
            assert!(
                rows.contains(operation),
                "{operation:?} is documented and has no row"
            );
        }
        for row in &rows {
            assert!(
                documented.contains(row),
                "{row:?} has a row and is not documented"
            );
        }
    }

    /// Every 405 carries `Allow` with the methods that the path takes, `OPTIONS` included,
    /// on an open path and on a protected one (RFC 9110 section 15.5.6). The methods that the
    /// path takes come from the router itself: each method that does not answer 405.
    #[tokio::test]
    async fn every_405_names_the_methods_of_its_path() {
        let (_dir, router, _) = served();
        let all = [
            "GET", "HEAD", "PATCH", "PUT", "POST", "DELETE", "TRACE", "CONNECT", "OPTIONS",
        ];
        // `PATHS` holds `/api/accounts/history`, a fixed path that also matches the template
        // `/api/accounts/{account}`, and an empty `{id}` reaches its route too.
        let mut paths: Vec<String> = PATHS
            .iter()
            .map(|path| path.replace('{', "x").replace('}', ""))
            .collect();
        paths.push(String::from("/api/zones//records"));
        for path in &paths {
            let mut answers = Vec::new();
            for method in all {
                let request = signed()
                    .method(method)
                    .uri(path.as_str())
                    .body(Body::empty())
                    .unwrap();
                answers.push((method, router.clone().oneshot(request).await.unwrap()));
            }
            let taken: Vec<&str> = answers
                .iter()
                .filter(|(_, answer)| answer.status() != StatusCode::METHOD_NOT_ALLOWED)
                .map(|(method, _)| *method)
                .collect();
            for (method, answer) in &answers {
                if answer.status() != StatusCode::METHOD_NOT_ALLOWED {
                    continue;
                }
                // RFC 9110 gives `Allow` no order, so the two are compared as sets.
                let mut allow: Vec<&str> = answer
                    .headers()
                    .get("allow")
                    .map(|value| value.to_str().unwrap().split(", ").collect())
                    .unwrap_or_default();
                allow.sort_unstable();
                let mut expected = taken.clone();
                expected.sort_unstable();
                assert_eq!(allow, expected, "{method} {path}");
            }
        }
    }

    /// The answer of the probe of the door: which door the request came through.
    pub(super) async fn the_door(crate::FromDoor(door): crate::FromDoor) -> String {
        format!("{door:?}")
    }

    /// The real router of each door inserts that door into every request, over any door that the
    /// request already carries. A 405 through it reads the door too, and answers.
    #[tokio::test]
    async fn the_router_of_each_door_names_its_door() {
        let (_dir, state, _, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let mut request = Request::builder()
                .uri("/api/door")
                .body(Body::empty())
                .unwrap();
            // A door that something before the router put in, which the router replaces.
            request.extensions_mut().insert(crate::Door::Socket);
            let answer = router.clone().oneshot(request).await.unwrap();
            let body = axum::body::to_bytes(answer.into_body(), 64).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&body), format!("{door:?}"));

            let request = Request::builder()
                .method("OPTIONS")
                .uri("/api/server")
                .body(Body::empty())
                .unwrap();
            let answer = router.oneshot(request).await.unwrap();
            assert_eq!(answer.status(), StatusCode::METHOD_NOT_ALLOWED, "{door:?}");
        }
    }

    /// A router built without the layer of its door answers 500 to a handler that reads the
    /// door, and never reads as the socket.
    #[tokio::test]
    async fn a_request_with_no_door_fails_closed() {
        async fn door(crate::FromDoor(door): crate::FromDoor) -> String {
            format!("{door:?}")
        }
        let doorless: Router = Router::new().route("/door", axum::routing::get(door));
        let answer = doorless
            .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let with = Router::new()
            .route("/door", axum::routing::get(door))
            .layer(axum::Extension(crate::Door::Api));
        let answer = with
            .oneshot(Request::builder().uri("/door").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"Api");
    }

    /// A replay of a change that was refused says it was refused, and carries the
    /// reason. The audit row records the reason and not the status the first
    /// attempt was given, so this is deliberately not that status.
    #[tokio::test]
    async fn a_replay_of_a_refused_change_says_it_was_refused() {
        let (_dir, router, manager) = served();
        let keyed = || {
            signed()
                .method("PATCH")
                .header("content-type", "application/json")
                .uri("/api/server")
                .header("idempotency-key", "the-bad-one")
                .body(Body::from(r#"{"max_retries":900}"#))
                .unwrap()
        };

        let (first, first_body) = call(&router, keyed()).await;
        assert_eq!(first, StatusCode::UNPROCESSABLE_ENTITY, "{first_body}");

        let (again, body) = call(&router, keyed()).await;
        assert_eq!(again, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(problem["type"], "/problems/already-refused");
        assert!(
            problem["detail"].as_str().unwrap().contains("0 to 10"),
            "{body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// Two clients sending the same change against the same revision at the same
    /// time are one command. They asked for one thing and both are told it is
    /// applied, which is the answer both wanted.
    #[tokio::test]
    async fn two_clients_asking_for_one_change_get_one_revision() {
        let (_dir, router, manager) = served();
        let send = || {
            let router = router.clone();
            async move { call(&router, patch(r#"{"max_retries":4}"#)).await }
        };

        let (left, right) = tokio::join!(send(), send());
        assert_eq!(left.0, StatusCode::OK, "{}", left.1);
        assert_eq!(right.0, StatusCode::OK, "{}", right.1);
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(2),
            "one change became two revisions"
        );
    }

    /// Without credentials, nothing but liveness and the schema answers. A
    /// management interface that answers a stranger is the failure this whole file
    /// exists to prevent.
    #[tokio::test]
    async fn a_request_without_credentials_is_refused() {
        let (_dir, router, manager) = served();
        let bare = |method: &str, path: &str| {
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::from(r#"{"max_retries":4}"#))
                .unwrap()
        };

        for (method, path) in [
            ("GET", "/api/server"),
            ("GET", "/api/node"),
            ("GET", "/api/revisions"),
            ("GET", "/api/tokens"),
            ("PATCH", "/api/server"),
            ("PUT", "/api/node"),
            ("POST", "/api/tokens"),
            ("POST", "/api/revisions/1/rollback"),
            ("DELETE", "/api/tokens/abc"),
            ("GET", "/api/accounts"),
            ("POST", "/api/accounts"),
            ("PATCH", "/api/accounts/alice"),
            ("DELETE", "/api/accounts/alice"),
            ("GET", "/api/accounts/history"),
            ("GET", "/api/clients"),
        ] {
            let (status, body) = call(&router, bare(method, path)).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path} answered a stranger: {body}"
            );
        }

        // Liveness and the schema are open, because a monitoring system has to be
        // able to ask whether the server is up.
        for path in ["/api/health", "/api/openapi.json"] {
            let request = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(call(&router, request).await.0, StatusCode::OK, "{path}");
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A token that does not exist, or one whose account is gone, is not a way in.
    /// The account and what proves it are one row, so a token that names a row which
    /// is not there names nobody.
    #[tokio::test]
    async fn a_token_that_names_nobody_is_refused() {
        let (_dir, router, _) = served();
        let with = |token: &str| {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };

        assert_eq!(
            call(&router, with("nosuch.0011223344")).await.0,
            StatusCode::UNAUTHORIZED
        );
        // The right identifier and the wrong secret is refused as well, which is
        // what the stored hash is for.
        let (id, _) = crate::testing::TOKEN.split_once('.').unwrap();
        assert_eq!(
            call(&router, with(&format!("{id}.0011223344"))).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    /// A viewer reads and changes nothing, and the refusal is 403: the caller is
    /// known and not allowed, which a 404 would hide.
    #[tokio::test]
    async fn a_viewer_cannot_change_a_setting() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (read, _) = call(&router, get("/api/server")).await;
        assert_eq!(read, StatusCode::OK, "a viewer reads");

        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(
            problem["detail"].as_str().unwrap().contains("viewer"),
            "{body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// An operator changes settings and not who exists. That is the whole
    /// difference between the two roles.
    #[tokio::test]
    async fn an_operator_cannot_change_who_exists() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (setting, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(setting, StatusCode::OK, "{body}");

        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"viewer"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // And reading who exists is an administrator's business too: a role is a
        // fact about somebody else.
        assert_eq!(
            call(&router, get("/api/accounts")).await.0,
            StatusCode::FORBIDDEN
        );
        // The setting change was a revision. The refused account change was not one
        // at all, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(2));
    }

    /// An administrator adds somebody. The new account has no password, and adding
    /// it is not a configuration change.
    #[tokio::test]
    async fn an_administrator_adds_somebody() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"name":"bob","role":"viewer","display":"Bob"}"#,
            ))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let made: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(made["role"], "viewer");
        assert_eq!(made["can_log_in"], false);
        assert!(!made["id"].as_str().unwrap().is_empty());

        let (_, read) = call(&router, get("/api/accounts")).await;
        let accounts: serde_json::Value = serde_json::from_str(&read).unwrap();
        let bob = accounts
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "bob")
            .expect("bob is listed");
        assert_eq!(bob["display"], "Bob");
        // Nothing a read answers with proves an identity.
        for word in ["password", "argon2", "verifier"] {
            assert!(!read.contains(word), "{word} is in the answer: {read}");
        }

        // And no revision, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(1));

        // The change is in the accounts' own history instead.
        let (_, history) = call(&router, get("/api/accounts/history")).await;
        assert!(history.contains("\"action\":\"create\""), "{history}");
        assert!(history.contains("\"name\":\"bob\""), "{history}");
    }

    /// A role the server does not know is refused, so a typo cannot decide what
    /// somebody may do.
    #[tokio::test]
    async fn a_role_that_does_not_exist_is_refused() {
        let (_dir, router, manager) = served();
        let request = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"superuser"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;

        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("superuser"), "{body}");
        assert!(
            body.contains("admin"),
            "the refusal lists the roles: {body}"
        );
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// A token is shown once, works, and stops working when it is revoked.
    #[tokio::test]
    async fn a_token_is_shown_once_and_revoked_by_deletion() {
        let (_dir, router, _) = served();

        let request = signed()
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"label":"a script"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let token = created["token"].as_str().expect("the token").to_string();
        let id = created["id"].as_str().expect("the identifier").to_string();

        // It works.
        let with_new = || {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(call(&router, with_new()).await.0, StatusCode::OK);

        // The list carries the label and never the token.
        let (_, listed) = call(&router, get("/api/tokens")).await;
        assert!(listed.contains("a script"), "{listed}");
        assert!(
            !listed.contains(&token),
            "the list carried the token itself"
        );

        // And revoking it stops it at once.
        let request = signed()
            .method("DELETE")
            .uri(format!("/api/tokens/{id}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, request).await.0, StatusCode::NO_CONTENT);
        assert_eq!(call(&router, with_new()).await.0, StatusCode::UNAUTHORIZED);
    }

    /// The setup token creates the first administrator, once. The second attempt
    /// fails, the identity is in `users.toml`, the verifier is not, and the file in
    /// the state root is gone.
    #[tokio::test]
    async fn the_setup_token_works_once() {
        let (dir, state, manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let redeem = |token: String| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token,
                        "user": "alice",
                        "password": "a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let (status, body) = call(&router, redeem(token.expose().to_string())).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let identity: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(identity["user"], "alice");
        assert_eq!(identity["role"], "admin");

        // Once. A spent token is gone rather than something to retry.
        let (again, body) = call(&router, redeem(token.expose().to_string())).await;
        assert_eq!(again, StatusCode::UNAUTHORIZED, "{body}");

        // The identity and the verifier are one row, and one transaction made both.
        // Nothing about the account is in the configuration.
        let account = auth.account_named("alice").unwrap().expect("the account");
        assert_eq!(account.role, Role::Admin);
        assert!(account.can_log_in());
        let revision = manager.generations().current().unwrap().unwrap();
        let files = manager.files_of(revision).unwrap();
        assert!(
            !files.contains_key(&PathBuf::from("users.toml")),
            "the configuration carries an account file"
        );

        // And the first account's own history says where it came from.
        let history = auth.account_changes(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].actor, state::AccountChange::SETUP);
        assert_eq!(history[0].name, "alice");

        // And the file in the state root goes with the token.
        assert!(
            !crate::setup::path(&dir.path().join("state")).exists(),
            "the setup token file stayed"
        );
    }

    /// Two requests carrying one valid token make one administrator, not two.
    ///
    /// Both pass the token check, because that check is a read. The identity is
    /// written under the write path's lock, and the second one finds the first
    /// already there. Without that check the loser answered a refusal and left an
    /// administrator in `users.toml` that nobody has a credential for. Found by
    /// review.
    #[tokio::test]
    async fn two_requests_with_one_token_make_one_administrator() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // Both at once, which is the case the lock is for. Sequential requests are
        // refused by the spent token alone and prove nothing about the race.
        let alice = {
            let (router, token) = (router.clone(), token.clone());
            tokio::spawn(async move { call(&router, redeem_as(&token, "alice")).await })
        };
        let bob = {
            let (router, token) = (router.clone(), token.clone());
            tokio::spawn(async move { call(&router, redeem_as(&token, "bob")).await })
        };
        let (alice, bob) = (alice.await.unwrap(), bob.await.unwrap());

        // Exactly one of them wins, whichever got the lock first.
        let winners = [&alice, &bob]
            .iter()
            .filter(|(status, _)| *status == StatusCode::OK)
            .count();
        assert_eq!(winners, 1, "alice: {alice:?}, bob: {bob:?}");

        // And only the winner has an account. The loser answered a refusal, and one
        // transaction is what makes that true rather than a lock alone.
        let made = ["alice", "bob"]
            .iter()
            .filter(|name| auth.account_named(name).unwrap().is_some())
            .count();
        assert_eq!(made, 1, "two accounts were made from one token");
    }

    /// An administrator who can already log in refuses a setup, even with a usable
    /// token. Both halves are the condition: the role and a credential.
    #[tokio::test]
    async fn setup_is_refused_once_somebody_can_administer() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let store = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // An administrator who can log in: the role, and a verifier a password can
        // really be checked against. Text that is not one was enough while the store
        // asked whether a row existed, and it stands for the opposite now: a row
        // nobody can log in as is what a setup token mends. Found by review.
        let verifier =
            tadoru_core::hash_password(&tadoru_core::Secret::new("a long enough passphrase"))
                .unwrap();
        store
            .create_account(
                "alice",
                Role::Admin,
                None,
                Some(&verifier),
                &state::Actor::nobody("test"),
                1000,
            )
            .unwrap();

        let (status, body) = call(&router, redeem_as(&token, "bob")).await;
        assert_ne!(status, StatusCode::OK, "{body}");
        assert!(
            store.account_named("bob").unwrap().is_none(),
            "bob was made anyway"
        );
    }

    /// And the recovery path still works: a name holding the role with no credential
    /// is a server nobody can administer, which is exactly when a fresh token is
    /// written. Refusing on the role alone made that token useless. Found by review,
    /// and this test is what would have caught it.
    #[tokio::test]
    async fn setup_still_works_when_the_administrator_cannot_log_in() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let store = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // The role, and nothing that proves it. This is the demoted-administrator
        // state that `setup::ensure` writes a token for.
        let alice = store
            .create_account(
                "alice",
                Role::Admin,
                None,
                None,
                &state::Actor::nobody("test"),
                1000,
            )
            .unwrap();
        assert!(!alice.can_log_in());

        let (status, body) = call(&router, redeem_as(&token, "bob")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let bob = store.account_named("bob").unwrap().expect("bob");
        assert_eq!(bob.role, Role::Admin);
        assert!(bob.can_log_in());
    }

    /// `GET /api/setup` on every door, through the real router: a usable token, a missing one,
    /// and an administrator. It needs no credential, a wrong one changes nothing and counts no
    /// failure, and the answer is not kept by a cache.
    #[tokio::test]
    async fn the_setup_state_is_open_on_every_door() {
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let (dir, state, _manager, token) = crate::testing::fresh();
            let attempts = std::sync::Arc::clone(&state.attempts);
            let router = crate::testing::router(state, door);
            let read = |credential: Option<(&str, String)>| {
                let mut request = Request::builder().uri("/api/setup");
                if let Some((name, value)) = credential {
                    request = request.header(name, value);
                }
                request.body(Body::empty()).unwrap()
            };
            let answer = |request: Request<Body>| {
                let router = router.clone();
                async move {
                    let answer = router.oneshot(request).await.unwrap();
                    let cache = answer.headers().get(header::CACHE_CONTROL).cloned();
                    let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20);
                    let body = String::from_utf8(bytes.await.unwrap().to_vec()).unwrap();
                    (body, cache)
                }
            };
            let usable = String::from(r#"{"needed":true,"token_usable":true}"#);
            let no_store = Some(axum::http::HeaderValue::from_static("no-store"));
            assert_eq!(answer(read(None)).await, (usable.clone(), no_store.clone()));
            let bearer = format!("Bearer {}", crate::testing::TOKEN);
            let wrong = [
                ("authorization", bearer),
                ("cookie", String::from("tadoru_session=gone.not-a-secret")),
            ];
            for credential in wrong {
                let (body, _) = answer(read(Some(credential.clone()))).await;
                assert_eq!(body, usable, "{door:?} {credential:?}");
            }
            assert_eq!(attempts.count("id testtoken"), (0, 0), "{door:?}");
            assert_eq!(attempts.count("cred 192.0.2.9"), (0, 0), "{door:?}");

            // A missing token is not usable, and the answer names no path.
            let file = crate::setup::path(&dir.path().join("state"));
            let kept = std::fs::read(&file).unwrap();
            std::fs::remove_file(&file).unwrap();
            let (body, _) = answer(read(None)).await;
            assert_eq!(body, r#"{"needed":true,"token_usable":false}"#, "{door:?}");
            // Back as the store writes it, at mode 0600, so the token is usable again.
            let mut restore = std::fs::OpenOptions::new();
            restore.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut restore, crate::setup::FILE_MODE);
            std::io::Write::write_all(&mut restore.open(&file).unwrap(), &kept).unwrap();
            let (body, _) = answer(read(None)).await;
            assert_eq!(body, usable, "{door:?}");

            let (status, body) = call(&router, redeem_as(&token, "alice")).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {body}");
            let (body, cache) = answer(read(None)).await;
            assert_eq!((body.as_str(), cache), (r#"{"needed":false}"#, no_store));
        }
    }

    /// `token_usable` is the question of the next start, not of a redemption. A token whose file
    /// somebody widened is one the next start replaces, and until then it still redeems.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_widened_token_is_not_usable_and_still_redeems() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, state, _manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let root = dir.path().join("state");
        let router = crate::testing::router(state, crate::Door::Socket);
        let widened = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(crate::setup::path(&root), widened).unwrap();
        let answer = crate::setup::status(&root, &auth, UnixSeconds::new(now_seconds())).unwrap();
        assert_eq!(
            serde_json::to_value(answer).unwrap(),
            serde_json::json!({"needed": true, "token_usable": false})
        );
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// Wrong setup tokens whose identifier reads like the key of a login count under a key of
    /// their own, so they cannot lock alice out of the logins from her uid. Found by review.
    #[tokio::test]
    async fn a_setup_token_cannot_spend_the_logins_of_a_uid() {
        let (_dir, state, _manager, _token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        for _ in 0..10 {
            let forged = tadoru_core::Secret::new(String::from("uid:1000 alice.not-the-secret"));
            let (status, body) = call(&router, redeem_as(&forged, "alice")).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
        let mut login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "alice", "password": "a wrong passphrase"}).to_string(),
            ))
            .unwrap();
        login.extensions_mut().insert(crate::Peer { uid: 1000 });
        let (status, body) = call(&router, login).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// Every protected row of `ROUTES` answers 401 through the real router with no credential,
    /// and no open row does. A change answers it with its body unread, which only the guard does.
    #[tokio::test]
    async fn every_protected_row_answers_401_with_no_credential() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        for route in crate::guard::ROUTES {
            let path: String = route
                .path
                .split('/')
                .map(|part| if part.starts_with('{') { "x" } else { part })
                .collect::<Vec<_>>()
                .join("/");
            // A change carries a body that says whether anybody read it. Its handler would read it
            // before its own check, so only the guard can answer it unread. A read has no body, so
            // for a read this holds the weaker rule: no route serves without a credential.
            let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let request = Request::builder()
                .method(route.method.clone())
                .uri(path.as_str())
                .header("content-type", "application/json")
                .header("content-length", 16)
                .body(Body::new(Watched {
                    read: std::sync::Arc::clone(&read),
                    left: if route.body > 0 { 16 } else { 0 },
                }))
                .unwrap();
            let (status, body) = call(&router, request).await;
            if route.needs == crate::guard::Needs::Open {
                assert_ne!(status, StatusCode::UNAUTHORIZED, "{} {path}", route.method);
            } else {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{} {path}: {body}",
                    route.method
                );
                assert!(
                    !read.load(std::sync::atomic::Ordering::SeqCst),
                    "{} {path} read its body before the guard",
                    route.method
                );
            }
        }
    }

    /// A body that says whether anybody read it.
    struct Watched {
        read: std::sync::Arc<std::sync::atomic::AtomicBool>,
        left: usize,
    }

    impl hyper::body::Body for Watched {
        type Data = hyper::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            this.read.store(true, std::sync::atomic::Ordering::SeqCst);
            let left = std::mem::take(&mut this.left);
            std::task::Poll::Ready(
                (left > 0).then(|| Ok(hyper::body::Frame::data(vec![b' '; left].into()))),
            )
        }
    }

    /// 8 MiB to a write route with no credential is 401, and with the token of a viewer 403. The
    /// server reads the head alone for both. An operator's small body is read, which proves the
    /// probe.
    #[tokio::test]
    async fn the_role_comes_before_the_body() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let size = crate::MAX_BODY;
        let send = |token: Option<String>| {
            let router = router.clone();
            async move {
                let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let mut request = Request::builder()
                    .method("PATCH")
                    .uri("/api/server")
                    .header("content-type", "application/json")
                    .header("content-length", size);
                if let Some(token) = token {
                    request = request.header("authorization", format!("Bearer {token}"));
                }
                let body = Body::new(Watched {
                    read: std::sync::Arc::clone(&read),
                    left: size,
                });
                let (status, _) = call(&router, request.body(body).unwrap()).await;
                (status, read.load(std::sync::atomic::Ordering::SeqCst))
            }
        };
        assert_eq!(send(None).await, (StatusCode::UNAUTHORIZED, false));
        assert_eq!(send(Some(viewer)).await, (StatusCode::FORBIDDEN, false));

        let (_dir, state, _manager, operator) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        let read = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = Request::builder()
            .method("PATCH")
            .uri("/api/server")
            .header("content-type", "application/json")
            .header("content-length", 1024)
            .header("authorization", format!("Bearer {operator}"))
            .body(Body::new(Watched {
                read: std::sync::Arc::clone(&read),
                left: 1024,
            }))
            .unwrap();
        let (status, _) = call(&router, request).await;
        assert!(read.load(std::sync::atomic::Ordering::SeqCst), "{status}");
    }

    /// Every answer of every door carries the headers of an API answer: a read, a refusal, a
    /// path nobody serves, on the socket and on a TCP door.
    #[tokio::test]
    async fn every_answer_carries_the_headers_of_the_api() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api] {
            let router = crate::testing::router(state.clone(), door);
            for (path, signed_in) in [
                ("/api/health", false),
                ("/api/server", true),
                ("/api/server", false),
                ("/api/nothing", false),
            ] {
                let mut request = Request::builder().uri(path);
                if signed_in {
                    request = request
                        .header("authorization", format!("Bearer {}", crate::testing::TOKEN));
                }
                let answer = router
                    .clone()
                    .oneshot(request.body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let headers = answer.headers();
                for (name, value) in [
                    ("cache-control", "no-store"),
                    (
                        "content-security-policy",
                        "default-src 'none'; frame-ancestors 'none'",
                    ),
                    ("x-content-type-options", "nosniff"),
                    ("referrer-policy", "no-referrer"),
                    ("cross-origin-resource-policy", "same-origin"),
                ] {
                    assert_eq!(
                        headers.get(name).and_then(|value| value.to_str().ok()),
                        Some(value),
                        "{door:?} {path} {}: {name}",
                        answer.status()
                    );
                }
            }
        }
    }

    /// On a TCP door, `/api/health` with no credential is `Liveness` alone, a credential that
    /// proves nobody is 401 and clears a dead cookie, and a credential of any role gets the whole
    /// report. The socket gives the whole report to every caller.
    #[tokio::test]
    async fn health_on_a_tcp_door_reads_the_credential() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let health = |headers: &[(&str, String)]| {
            let mut request = Request::builder().uri("/api/health");
            for (name, value) in headers {
                request = request.header(*name, value.as_str());
            }
            request.body(Body::empty()).unwrap()
        };
        let tcp = crate::testing::router(state.clone(), crate::Door::Api);
        let (status, body) = call(&tcp, health(&[])).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"live":true}"#)
        );

        let (status, body) = call(
            &tcp,
            health(&[("authorization", format!("Bearer {viewer}"))]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"revision\""), "{body}");

        let (status, _) = call(
            &tcp,
            health(&[("authorization", String::from("Bearer gone.not-a-secret"))]),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let dead = tcp
            .clone()
            .oneshot(health(&[(
                "cookie",
                String::from("tadoru_session=gone.not-a-secret"),
            )]))
            .await
            .unwrap();
        assert_eq!(dead.status(), StatusCode::UNAUTHORIZED);
        let cleared = dead
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert_eq!(
            cleared,
            "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        );

        let socket = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&socket, health(&[])).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("\"revision\""), "{body}");
    }

    /// The cookie goes only where the session is what proved nobody. A live session beside a
    /// wrong bearer token stays, and so does a session refused with 429. A session cookie that
    /// does not read as one is dead too, and goes. Health on a TCP door counts its failures, so
    /// the eleventh wrong token is 429, and the door of the console reads as the door of the API.
    #[tokio::test]
    async fn health_clears_a_cookie_only_when_the_session_proved_nobody() {
        let (_dir, state, _manager, viewer) = crate::testing::served_as(Role::Viewer);
        let tcp = crate::testing::router(state.clone(), crate::Door::Api);
        let health = |method: &str, headers: &[(&str, &str)]| {
            let mut request = Request::builder().method(method).uri("/api/health");
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            request.body(Body::empty()).unwrap()
        };
        let cleared = |answer: &axum::response::Response| {
            answer
                .headers()
                .get("set-cookie")
                .and_then(|value| value.to_str().ok())
                == Some("tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
        };
        let kept = |answer: &axum::response::Response| answer.headers().get("set-cookie").is_none();

        // A live session, from a login.
        let login = tcp
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/session")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let live = login
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap()
            .to_string();
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[
                    ("cookie", &live),
                    ("authorization", "Bearer gone.not-a-secret"),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(kept(&answer), "a wrong token took the live session with it");

        // An `Authorization` that is not a bearer token is not in front of the cookie.
        let basic = ("authorization", "Basic eDp5");
        let answer = tcp
            .clone()
            .oneshot(health("GET", &[basic, ("cookie", &live)]))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[basic, ("cookie", "tadoru_session=gone.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(cleared(&answer));

        // Another cookie with a byte that is not ASCII neither hides the session nor stands for
        // one.
        let mut beside = health("GET", &[]);
        beside.headers_mut().insert(
            "cookie",
            axum::http::HeaderValue::from_bytes(format!("{live}; x=d\u{e4}rk").as_bytes()).unwrap(),
        );
        let answer = tcp.clone().oneshot(beside).await.unwrap();
        assert_eq!(
            answer.status(),
            StatusCode::OK,
            "the live session was not read"
        );
        let mut alone = health("GET", &[]);
        alone.headers_mut().insert(
            "cookie",
            axum::http::HeaderValue::from_bytes("x=d\u{e4}rk".as_bytes()).unwrap(),
        );
        let (status, body) = call(&tcp, alone).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"live":true}"#)
        );

        for unreadable in [
            "tadoru_session=garbage",
            "tadoru_session=",
            "tadoru_session",
        ] {
            let answer = tcp
                .clone()
                .oneshot(health("GET", &[("cookie", unreadable)]))
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{unreadable}");
            assert!(cleared(&answer), "{unreadable} stayed");
        }

        for _ in 0..10 {
            let answer = tcp
                .clone()
                .oneshot(health(
                    "GET",
                    &[("cookie", "tadoru_session=spent.not-a-secret")],
                ))
                .await
                .unwrap();
            assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        }
        let answer = tcp
            .clone()
            .oneshot(health(
                "GET",
                &[("cookie", "tadoru_session=spent.not-a-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(kept(&answer), "a 429 proves nothing about the session");

        let head = tcp
            .clone()
            .oneshot(health(
                "HEAD",
                &[("cookie", "tadoru_session=gone.other-secret")],
            ))
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::UNAUTHORIZED);
        assert!(cleared(&head), "a HEAD clears a dead cookie too");
        let (status, body) = call(
            &tcp,
            health("HEAD", &[("authorization", &format!("Bearer {viewer}"))]),
        )
        .await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, ""),
            "a HEAD has no body"
        );
        let console = crate::testing::router(state, crate::Door::Console);
        let (status, body) = call(&console, health("GET", &[])).await;
        assert_eq!(
            (status, body.as_str()),
            (StatusCode::OK, r#"{"live":true}"#)
        );
    }

    /// A dead session cookie stands in the way of no open route: the schema, a setup and a
    /// login answer as they do without it, and the login sets a new session.
    #[tokio::test]
    async fn a_dead_cookie_stands_in_the_way_of_no_open_route() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Api);
        let dead = "tadoru_session=gone.not-a-secret";
        let with = |request: axum::http::request::Builder, cookie: bool| {
            if cookie {
                request.header("cookie", dead)
            } else {
                request
            }
        };
        let json = |method: &str, uri: &str, body: serde_json::Value, cookie: bool| {
            with(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json"),
                cookie,
            )
            .body(Body::from(body.to_string()))
            .unwrap()
        };
        for cookie in [false, true] {
            let schema = with(Request::builder().uri("/api/openapi.json"), cookie)
                .body(Body::empty())
                .unwrap();
            assert_eq!(call(&router, schema).await.0, StatusCode::OK);
            // A real setup, on a fresh server each time, so a guard that read the dead cookie
            // first would refuse the one that carries it.
            let (_fresh, fresh, _manager, token) = crate::testing::fresh();
            let fresh = crate::testing::router(fresh, crate::Door::Api);
            let setup = json(
                "POST",
                "/api/setup",
                serde_json::json!({"token": token.expose(), "user": "alice", "password": "a long enough passphrase"}),
                cookie,
            );
            let (status, body) = call(&fresh, setup).await;
            assert_eq!(status, StatusCode::OK, "{cookie}: {body}");
        }
        let login = router
            .clone()
            .oneshot(json(
                "POST",
                "/api/session",
                serde_json::json!({"user": "tester", "password": "a long enough passphrase"}),
                true,
            ))
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let session = login
            .headers()
            .get("set-cookie")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert!(
            session.starts_with("tadoru_session=") && !session.starts_with("tadoru_session=;"),
            "{session:?}"
        );
    }

    /// Over TCP only the role counts: every route that takes the socket's word answers 401 on a
    /// TCP door with no credential, even with the word of the kernel in the request.
    #[tokio::test]
    async fn the_socket_word_counts_for_nothing_over_tcp() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            for route in crate::guard::ROUTES.iter().filter(|route| route.socket) {
                let path: String = route
                    .path
                    .split('/')
                    .map(|part| if part.starts_with('{') { "x" } else { part })
                    .collect::<Vec<_>>()
                    .join("/");
                let mut request = Request::builder()
                    .method(route.method.clone())
                    .uri(path.as_str())
                    .body(Body::empty())
                    .unwrap();
                request.extensions_mut().insert(crate::Local {
                    uid: 998,
                    pid: None,
                });
                let (status, body) = call(&router, request).await;
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{door:?} {} {path}: {body}",
                    route.method
                );
            }
        }
    }

    /// A login over a TCP door sets the cookie with `Secure`, and a logout clears it with the same
    /// flags and `Max-Age=0`. On the socket the cookie carries no `Secure`. The expected headers are
    /// written out, so they do not come from the code that writes them.
    #[tokio::test]
    async fn the_cookie_is_secure_on_a_tcp_door_alone() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        for (door, secure) in [
            (crate::Door::Api, true),
            (crate::Door::Console, true),
            (crate::Door::Socket, false),
        ] {
            let router = crate::testing::router(state.clone(), door);
            let login = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/session")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({"user": "tester", "password": "a long enough passphrase"})
                                .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::OK, "{door:?}");
            let set = login.headers()["set-cookie"].to_str().unwrap().to_string();
            let flags = if secure {
                " Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
            } else {
                " Path=/api; HttpOnly; SameSite=Strict; Max-Age=28800"
            };
            let (value, rest) = set.split_once(';').unwrap();
            assert_eq!(rest, flags, "{door:?}: {set}");
            let (id, secret) = value
                .strip_prefix("tadoru_session=")
                .unwrap()
                .split_once('.')
                .unwrap();
            assert!(
                id.len() == 12
                    && secret.len() == 64
                    && (id.bytes().chain(secret.bytes())).all(|byte| byte.is_ascii_hexdigit()),
                "{set}"
            );
            let csrf = serde_json::from_slice::<serde_json::Value>(
                &axum::body::to_bytes(login.into_body(), 1 << 16)
                    .await
                    .unwrap(),
            )
            .unwrap()["csrf"]
                .as_str()
                .unwrap()
                .to_string();
            let cookie = set.split(';').next().unwrap().to_string();
            let out = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri("/api/session")
                        .header("cookie", &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(out.status(), StatusCode::NO_CONTENT, "{door:?}");
            let cleared = if secure {
                "tadoru_session=; Path=/api; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            } else {
                "tadoru_session=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0"
            };
            assert_eq!(out.headers()["set-cookie"], cleared, "{door:?}");
        }
    }

    /// One request to `router`: its status, the headers named, and the body as JSON, or `null`.
    async fn answered(
        router: &Router,
        request: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let answer = router.clone().oneshot(request).await.unwrap();
        let (status, headers) = (answer.status(), answer.headers().clone());
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, headers, body)
    }

    /// A reload reads the session back, on every door: the read with the cookie alone answers what
    /// the login answered, its forgery token makes a change, and a logout ends the read. Both
    /// answers that carry the token are kept by no cache, and no answer admits another origin.
    #[tokio::test]
    async fn a_reload_reads_the_session_back() {
        let (_dir, state, _manager, _) = crate::testing::served();
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let evil = ("origin", "https://evil.example");
            let login = Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .header(evil.0, evil.1)
                .body(Body::from(
                    r#"{"user": "tester", "password": "a long enough passphrase"}"#,
                ))
                .unwrap();
            let (status, logged_in, identity) = answered(&router, login).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {identity}");
            let jar = logged_in["set-cookie"].to_str().unwrap();
            let cookie = jar.split(';').next().unwrap().to_string();
            let read = |cookie: &str| {
                Request::builder()
                    .uri("/api/session")
                    .header("cookie", cookie)
                    .header(evil.0, evil.1)
                    .body(Body::empty())
                    .unwrap()
            };
            let (status, headers, back) = answered(&router, read(&cookie)).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {back}");
            assert_eq!(back, identity, "{door:?}");
            let lifetime = back["expires_at"].as_i64().unwrap() - now_seconds();
            assert!((auth::SESSION_LIFETIME - 5..=auth::SESSION_LIFETIME).contains(&lifetime));
            // The answer names the account and its session, and no part of the cookie.
            let session_id = cookie.trim_start_matches("tadoru_session=");
            let session_id = session_id.split('.').next().unwrap();
            assert!(!back.to_string().contains(session_id), "{door:?} {back}");
            let (_, settings, _) = answered(
                &router,
                Request::builder()
                    .uri("/api/server")
                    .header("cookie", &cookie)
                    .header(evil.0, evil.1)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            for (what, headers) in [("login", &logged_in), ("read", &headers)] {
                assert_eq!(headers["cache-control"], "no-store", "{door:?} {what}");
                assert_eq!(headers["vary"], "Cookie", "{door:?} {what}");
            }
            for headers in [&logged_in, &headers, &settings] {
                assert!(
                    !headers.contains_key("access-control-allow-origin")
                        && !headers.contains_key("access-control-allow-credentials"),
                    "{door:?} {headers:?}"
                );
            }

            let change = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("content-type", "application/json")
                .header("cookie", &cookie)
                .header("x-csrf-token", back["csrf"].as_str().unwrap())
                .body(Body::from(r#"{"max_retries":6}"#))
                .unwrap();
            let (status, _, body) = answered(&router, change).await;
            assert_eq!(status, StatusCode::OK, "{door:?} {body}");

            let out = Request::builder()
                .method("DELETE")
                .uri("/api/session")
                .header("cookie", &cookie)
                .header("x-csrf-token", back["csrf"].as_str().unwrap())
                .body(Body::empty())
                .unwrap();
            assert_eq!(answered(&router, out).await.0, StatusCode::NO_CONTENT);
            let (status, _, body) = answered(&router, read(&cookie)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{door:?} {body}");
        }
    }

    /// The read of the session refuses everything that is not a live session cookie: no
    /// credential, a cookie the server does not know, a session past its end, and a bearer token,
    /// which gets 400. The socket proves nobody for it, though it does for `GET /api/server`.
    #[tokio::test]
    async fn the_session_read_takes_a_live_session_cookie_alone() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let tester = state.auth.account_named("tester").unwrap().unwrap();
        let (presented, ended) = tadoru_core::Presented::generate();
        let now = now_seconds();
        let row = state::Session {
            id: presented.id.clone(),
            verifier: tadoru_core::hash_token(&presented.secret),
            account: tester.id.clone(),
            csrf: String::from("the-forgery-token"),
            created_at: now - auth::SESSION_LIFETIME,
            expires_at: now,
        };
        let verifier = tester.verifier.clone().unwrap();
        assert!(state.auth.start_session(&row, &verifier).unwrap());
        let ended = format!("tadoru_session={}", ended.expose());
        let bearer = format!("Bearer {}", crate::testing::TOKEN);
        for door in [crate::Door::Socket, crate::Door::Api, crate::Door::Console] {
            let router = crate::testing::router(state.clone(), door);
            let read = |path: &str, credential: Option<(&str, &str)>| {
                let mut request = Request::builder().uri(path);
                if let Some((name, value)) = credential {
                    request = request.header(name, value);
                }
                let mut request = request.body(Body::empty()).unwrap();
                request.extensions_mut().insert(crate::Local {
                    uid: 998,
                    pid: None,
                });
                request
            };
            for (credential, want) in [
                (None, StatusCode::UNAUTHORIZED),
                (
                    Some(("cookie", "tadoru_session=gone.not-a-secret")),
                    StatusCode::UNAUTHORIZED,
                ),
                (Some(("cookie", ended.as_str())), StatusCode::UNAUTHORIZED),
                (
                    Some(("authorization", bearer.as_str())),
                    StatusCode::BAD_REQUEST,
                ),
            ] {
                let (status, _, body) = answered(&router, read("/api/session", credential)).await;
                assert_eq!(status, want, "{door:?} {credential:?} {body}");
                assert!(body.get("csrf").is_none(), "{door:?} {body}");
            }
            // The control: the same request on the socket reads the settings.
            let (status, _, body) = answered(&router, read("/api/server", None)).await;
            let want = match door {
                crate::Door::Socket => StatusCode::OK,
                crate::Door::Api | crate::Door::Console => StatusCode::UNAUTHORIZED,
            };
            assert_eq!(status, want, "{door:?} {body}");
        }
    }

    /// The answer of `POST /api/setup` starts no session, so it carries no forgery token and no
    /// end.
    #[tokio::test]
    async fn the_setup_answer_has_no_session() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, _, body) = answered(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body.get("csrf").is_none() && body.get("expires_at").is_none(),
            "{body}"
        );
    }

    /// Trust the TCP peer of the test router, `192.0.2.9`, as a proxy of `api_trust`.
    fn trust_the_test_peer(manager: &config::ConfigManager) {
        let path = manager.roots().config.path.join("node.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new("trust-the-peer").unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: PathBuf::from("node.toml"),
                        content: format!("api_trust = [\"192.0.2.0/24\"]\n{text}"),
                    },
                },
                300,
            )
            .unwrap();
    }

    /// A read of `/api/server` with a token that this server does not know, and `forwarded` in
    /// `X-Forwarded-For`.
    fn guess_through(forwarded: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .uri("/api/server")
            .header("authorization", "Bearer guess.not-a-secret");
        if let Some(forwarded) = forwarded {
            request = request.header("x-forwarded-for", forwarded);
        }
        request.body(Body::empty()).unwrap()
    }

    /// Two requests of one trusted proxy, with two client addresses, count under two keys of the
    /// address, and none under the proxy. A header from a peer outside `api_trust` changes
    /// nothing: its failure counts under the peer.
    #[tokio::test]
    async fn the_client_of_a_trusted_proxy_keys_its_failures() {
        let (_dir, state, manager, _) = crate::testing::served();
        let attempts = std::sync::Arc::clone(&state.attempts);
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (status, _) = call(&router, guess_through(Some("198.51.100.1"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            attempts.count("cred 192.0.2.9"),
            (1, 0),
            "an untrusted peer is the client"
        );
        assert_eq!(
            attempts.count("cred 198.51.100.1"),
            (0, 0),
            "its header counted"
        );

        trust_the_test_peer(&manager);
        for client in ["198.51.100.1", "203.0.113.7, 198.51.100.2"] {
            let (status, _) = call(&router, guess_through(Some(client))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{client}");
        }
        assert_eq!(attempts.count("cred 198.51.100.1"), (1, 0));
        assert_eq!(
            attempts.count("cred 198.51.100.2"),
            (1, 0),
            "the last entry is the proxy's"
        );
        assert_eq!(
            attempts.count("cred 203.0.113.7"),
            (0, 0),
            "an earlier entry counted"
        );
        assert_eq!(
            attempts.count("cred 192.0.2.9"),
            (1, 0),
            "the proxy counted the clients"
        );
    }

    /// A trusted proxy that names no single client answers 400 `proxy-header`, before anything
    /// reads a credential.
    #[tokio::test]
    async fn a_trusted_proxy_with_no_single_client_is_400() {
        let (_dir, state, manager, _) = crate::testing::served();
        trust_the_test_peer(&manager);
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        for forwarded in [
            None,
            Some("198.51.100.1:443"),
            Some("[2001:db8::1]"),
            Some("a.example"),
        ] {
            let (status, body) = call(&router, guess_through(forwarded)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{forwarded:?}: {body}");
            assert!(body.contains("proxy-header"), "{body}");
            for secret in ["192.0.2", "x-forwarded-for", "X-Forwarded-For"] {
                assert!(!body.contains(secret), "the answer names {secret}: {body}");
            }
        }
        let attempts = std::sync::Arc::clone(&state.attempts);
        let (status, _) = call(&router, guess_through(Some("::ffff:198.51.100.1"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            attempts.count("cred 198.51.100.1"),
            (1, 0),
            "a mapped address is its IPv4 address"
        );
    }

    /// Write `api_trust = <list>` into the `node.toml` of `manager`, as the command `id`.
    fn trust_list(manager: &config::ConfigManager, id: &str, list: &str) {
        let path = manager.roots().config.path.join("node.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let kept: String = text
            .lines()
            .filter(|line| !line.starts_with("api_trust"))
            .map(|line| format!("{line}\n"))
            .collect();
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(id).unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: PathBuf::from("node.toml"),
                        content: format!("api_trust = {list}\n{kept}"),
                    },
                },
                300,
            )
            .unwrap();
    }

    /// A deny entry that holds the TCP peer `192.0.2.9` takes it out of `api_trust`:
    /// whatever its client header says, a valid address, the mapped form, a malformed entry or
    /// none, its request is the request of a client, never 400 `proxy-header`, and each failure
    /// counts under the peer. Control: a deny entry of a neighbour leaves the peer a proxy, and
    /// its header names the client again.
    #[tokio::test]
    async fn a_denied_proxy_is_its_own_client() {
        let (_dir, state, manager, _) = crate::testing::served();
        let attempts = std::sync::Arc::clone(&state.attempts);
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        trust_list(
            &manager,
            "deny-the-peer",
            r#"["192.0.2.0/24", "!192.0.2.9"]"#,
        );
        let headers = [
            Some("198.51.100.1"),
            Some("::ffff:198.51.100.2"),
            Some("198.51.100.3:443"),
            None,
        ];
        for forwarded in headers {
            let (status, body) = call(&router, guess_through(forwarded)).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{forwarded:?}: {body}");
        }
        assert_eq!(
            attempts.count("cred 192.0.2.9"),
            (4, 0),
            "the denied peer is the client"
        );
        for client in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
            assert_eq!(
                attempts.count(&format!("cred {client}")),
                (0, 0),
                "{client}"
            );
        }

        trust_list(
            &manager,
            "deny-a-neighbour",
            r#"["192.0.2.0/24", "!192.0.2.10"]"#,
        );
        let (status, _) = call(&router, guess_through(Some("198.51.100.5"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            attempts.count("cred 198.51.100.5"),
            (1, 0),
            "the proxy named it"
        );
        assert_eq!(
            attempts.count("cred 192.0.2.9"),
            (4, 0),
            "the proxy counted it"
        );
        let (status, body) = call(&router, guess_through(None)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    /// A `PATCH` of `api_trust` whose allow entries hold every public IPv4 address gets 422, a
    /// deny entry inside or not, and the list of before stays.
    #[tokio::test]
    async fn a_patch_of_a_whole_family_with_a_deny_entry_is_refused() {
        let (_dir, router, _manager) = served();
        let request = signed()
            .method("PATCH")
            .uri("/api/node")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"api_trust": ["0.0.0.0/0", "!192.168.0.0/16"]}"#,
            ))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("api_trust"), "{body}");
        assert!(
            body.contains("allow entries together hold every public IPv4 address"),
            "{body}"
        );
        let (status, body) = call(&router, get("/api/node")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["api_trust"], serde_json::json!([]), "{body}");
    }

    /// The failures of a credential that `/api/health` reads on a TCP door count under the
    /// client of the door.
    #[tokio::test]
    async fn health_counts_its_failures_under_the_client() {
        let (_dir, state, manager, _) = crate::testing::served();
        trust_the_test_peer(&manager);
        let attempts = std::sync::Arc::clone(&state.attempts);
        let router = crate::testing::router(state, crate::Door::Api);
        let request = Request::builder()
            .uri("/api/health")
            .header("authorization", "Bearer guess.not-a-secret")
            .header("x-forwarded-for", "198.51.100.4")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, request).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(attempts.count("cred 198.51.100.4"), (1, 0));
    }

    /// A request of a TCP door with no TCP peer fails closed: the accept loop gives every request
    /// one, so a router without it is a defect.
    #[tokio::test]
    async fn a_tcp_request_with_no_peer_fails_closed() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::router(state, crate::Door::Api);
        let (status, body) = call(&router, get("/api/server")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(body.contains("no-peer"), "{body}");
    }

    /// A login of `user` with `password` through the test peer, which names `client`.
    fn log_in_through(client: &str, user: &str, password: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .header("x-forwarded-for", client)
            .body(Body::from(
                serde_json::json!({"user": user, "password": password}).to_string(),
            ))
            .unwrap()
    }

    /// Ten wrong passwords for alice from one client lock her name for that client alone: another
    /// client behind the same proxy still logs in.
    #[tokio::test]
    async fn the_logins_of_one_client_leave_another_open() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let socket = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        trust_the_test_peer(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        for _ in 0..10 {
            let wrong = log_in_through("198.51.100.1", "alice", "a wrong passphrase");
            let (status, body) = call(&router, wrong).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
        let right = "a long enough passphrase";
        let (status, _) = call(&router, log_in_through("198.51.100.1", "alice", right)).await;
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the guesser is locked"
        );
        let (status, body) = call(&router, log_in_through("198.51.100.2", "alice", right)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "another client is locked too: {body}"
        );
    }

    /// A failed login logs at `info` with the door, the client and the name, and never the
    /// password. The first 429 of a key in its window logs one `warn`, without the name, and each
    /// 429 counts with its door and its class.
    #[tokio::test]
    async fn a_failed_login_logs_and_a_refusal_counts() {
        let (kept, _logging) = crate::testing::capture();
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let metrics = recorder.handle();
        // A runtime of one thread, so every task of the test sees this recorder.
        let _recorder = metrics::set_default_local_recorder(&recorder);

        let (_dir, state, manager, token) = crate::testing::fresh();
        let socket = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        trust_the_test_peer(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        for expected in [StatusCode::UNAUTHORIZED; 10]
            .into_iter()
            .chain([StatusCode::TOO_MANY_REQUESTS; 2])
        {
            let wrong = log_in_through("198.51.100.1", "alice", "a wrong passphrase");
            let (status, body) = call(&router, wrong).await;
            assert_eq!(status, expected, "{body}");
        }

        let logged = kept.text();
        let failed: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("a login failed"))
            .collect();
        assert_eq!(failed.len(), 10, "{logged}");
        for needle in ["INFO", "door=Api", "client=198.51.100.1", "user=\"alice\""] {
            assert!(failed[0].contains(needle), "{needle}: {logged}");
        }
        let warned: Vec<&str> = logged
            .lines()
            .filter(|line| line.contains("reached its limit"))
            .collect();
        assert_eq!(warned.len(), 1, "one line for a flood: {logged}");
        assert!(
            warned[0].contains("WARN")
                && warned[0].contains("class=login")
                && warned[0].contains("refusal=\"attempts\""),
            "{logged}"
        );
        assert!(!warned[0].contains("alice"), "{logged}");
        assert!(!logged.contains("a wrong passphrase"), "{logged}");
        let rendered = metrics.render();
        let refused = r#"dns_api_attempts_refused_total{door="api",class="login"} 2"#;
        assert!(rendered.contains(refused), "{rendered}");
    }

    /// A login name is the caller's, so the line of a failed login never holds it: it names the
    /// stored account where the login found one, and "an unknown name" where it found none. Each
    /// typed name holds a sentinel: a newline that would forge a line, an escape of a terminal, a
    /// name of 10 KiB, a wide character and the override of the direction of text. The line is
    /// there for each, so the capture reads it. The control: the stored name of an account with a
    /// wrong password. Break: the typed name in the line.
    #[tokio::test]
    async fn a_failed_login_names_no_typed_name() {
        for json in [false, true] {
            let (kept, _logging) = crate::testing::capture_as(json);
            let (_dir, state, _manager, token) = crate::testing::fresh();
            let socket = crate::testing::router(state.clone(), crate::Door::Socket);
            let (status, body) = call(&socket, redeem_as(&token, "alice")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let router = crate::testing::router(state, crate::Door::Api);
            let long = format!("hunter2{}", "a".repeat(10 * 1024));
            let wide = format!("hunter2{}éz", "b".repeat(63));
            let hidden = "hunter2y\u{2028}z\u{202e}w";
            for name in ["hunter2x\nINFO forged\r\u{1b}[31m", &long, &wide, hidden] {
                let (status, body) =
                    call(&router, log_in_through("198.51.100.1", name, "a guess")).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            }
            let (status, body) = call(
                &router,
                log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            let logged = kept.text();
            let failed: Vec<&str> = logged
                .lines()
                .filter(|line| line.contains("a login failed"))
                .collect();
            assert_eq!(failed.len(), 5, "{json}: {logged}");
            let (unknown, stored) = match json {
                true => (r#""user":"an unknown name""#, r#""user":"alice""#),
                false => (r#"user="an unknown name""#, r#"user="alice""#),
            };
            for line in &failed[..4] {
                assert!(line.contains(unknown), "{logged}");
            }
            assert!(failed[4].contains(stored), "{logged}");
            assert!(!logged.contains("hunter2"), "{json}: {logged}");
            assert!(!logged.contains("forged"), "{json}: {logged}");
            assert!(!logged.contains("name_len"), "{json}: {logged}");
            assert!(
                !logged.contains('\u{1b}') && !logged.contains('\r'),
                "{logged}"
            );
        }
    }

    /// On a TCP door the name of a login has a word of its own in its key, so logins of the name
    /// `setup <id>` cannot lock the setup token of that identifier. Found by review.
    #[tokio::test]
    async fn a_login_cannot_spend_the_setup_of_a_client() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        trust_the_test_peer(&manager);
        let router = crate::testing::router(state, crate::Door::Api);
        let id = tadoru_core::Presented::parse(token.expose()).unwrap().id;
        for _ in 0..10 {
            let forged = log_in_through("198.51.100.1", &format!("setup {id}"), "a guess");
            let (status, body) = call(&router, forged).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        }
        let mut setup = redeem_as(&token, "alice");
        setup
            .headers_mut()
            .insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        let (status, body) = call(&router, setup).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A handler that proves its caller again counts a failure under the client, as the guard
    /// does: the credential can end while the body arrives. Found by review.
    #[tokio::test]
    async fn the_check_of_a_handler_counts_under_the_client() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            "Bearer guess.not-a-secret".parse().unwrap(),
        );
        let client = crate::guard::Client(Some("198.51.100.5".parse().unwrap()));
        assert!(
            auth::reader(&state, &headers, client, now_seconds)
                .await
                .is_err()
        );
        assert!(
            auth::writer(&state, &headers, client, now_seconds)
                .await
                .is_err()
        );
        assert!(
            auth::self_service(&state, &headers, client, now_seconds)
                .await
                .is_err()
        );
        assert_eq!(state.attempts.count("cred 198.51.100.5"), (3, 0));
    }

    /// A setup request for one name, with the token as it is.
    fn redeem_as(token: &tadoru_core::Secret, user: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": user,
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap()
    }

    /// The `Debug` of the bodies of setup, a login and a new password shows none of their secrets:
    /// the token, the name and the password of a setup, the name and the password of a login, and
    /// both passwords of a change. Break: a derived `Debug`.
    #[test]
    fn the_debug_of_a_body_shows_no_secret() {
        let setup = Setup {
            token: String::from("hunter2-token"),
            user: String::from("hunter2-user"),
            password: String::from("hunter2-password"),
        };
        let login = Login {
            user: String::from("hunter2-user"),
            password: String::from("hunter2-password"),
        };
        let change = NewPassword {
            password: String::from("hunter2-new"),
            current: Some(String::from("hunter2-current")),
        };
        for shown in [
            format!("{setup:?}"),
            format!("{login:?}"),
            format!("{change:?}"),
        ] {
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains("hunter2"), "{shown}");
        }
    }

    /// A setup with a wrong token is refused in silence, so its log holds no part of the token, of
    /// the name or of the password that it sent. Two tokens: one that does not read as a token,
    /// `400`, and one with the identifier of the real token and a wrong secret, which goes through
    /// the lookup and the check of the secret, `401`. A failed login after them writes its line
    /// into the same capture, so the capture is live. Break: the body logged.
    #[tokio::test]
    async fn a_setup_with_a_wrong_token_logs_no_secret() {
        for json in [false, true] {
            setup_with_a_wrong_token(json).await;
        }
    }

    /// [`a_setup_with_a_wrong_token_logs_no_secret`] in the text form or the JSON form.
    async fn setup_with_a_wrong_token(json: bool) {
        let (kept, _logging) = crate::testing::capture_as(json);
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let socket = crate::testing::router(state, crate::Door::Socket);
        let (id, _) = token.expose().split_once('.').unwrap();
        for (sent, refused) in [
            (
                String::from("hunter2-token-that-is-wrong"),
                StatusCode::BAD_REQUEST,
            ),
            (format!("{id}.hunter2wrongsecret"), StatusCode::UNAUTHORIZED),
        ] {
            let request = Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": sent,
                        "user": "hunter2user",
                        "password": "hunter2 a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap();
            let (status, body) = call(&socket, request).await;
            assert_eq!(status, refused, "{sent}: {body}");
        }
        let (status, body) = call(
            &socket,
            log_in_through("198.51.100.1", "nobody", "a long enough guess"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let logged = kept.text();
        assert!(logged.contains("a login failed"), "{json}: {logged}");
        assert!(!logged.contains("hunter2"), "{json}: {logged}");
    }

    /// A store that fails while `POST /api/setup` reads the token answers a 500 with no cause in
    /// it, because a stranger reads it. The cause, the table `tokens` here, is in the log, and
    /// the token and the password are not.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_reading_the_setup_token_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        state::auth::testing::break_table(&dir.path().join("state"), "tokens").unwrap();

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_setup_500(&body, &kept, "the setup token could not be read", "tokens");
        assert_log_holds_no_secret(&kept, &token);
    }

    /// The same for the write of the account: the token reads, and the table `accounts` fails
    /// inside the step that spends it.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_writing_the_credential_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_setup_500(
            &body,
            &kept,
            "the credential of the first administrator could not be written",
            "accounts",
        );
        assert_log_holds_no_secret(&kept, &token);
    }

    /// A store that fails while `POST /api/session` reads the account answers a 500 with no
    /// cause in it, the same for a name with an account and a name without one.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_reading_the_account_of_a_login_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        state::auth::testing::break_table(&dir.path().join("state"), "accounts").unwrap();

        let mut answers = Vec::new();
        for user in ["alice", "nobody"] {
            let (status, body) = call(
                &router,
                log_in_through("198.51.100.1", user, "a long enough passphrase"),
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert_fixed_login_500(
                &body,
                &kept,
                "the account of a login could not be read",
                "accounts",
            );
            let errors = kept
                .text()
                .lines()
                .filter(|line| line.contains("ERROR"))
                .count();
            assert_eq!(errors, answers.len() + 1, "one error line per login");
            answers.push(body);
        }
        assert_eq!(answers[0], answers[1], "the name changes the answer");
        assert_log_holds_no_secret(&kept, &token);
    }

    /// The same for the write of the session: the account reads and the password is right, and
    /// the table `sessions` fails.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_500_of_starting_a_session_names_no_store_error() {
        let (kept, _guard) = crate::testing::capture();
        let (dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        state::auth::testing::break_table(&dir.path().join("state"), "sessions").unwrap();

        let (status, body) = call(
            &router,
            log_in_through("198.51.100.1", "alice", "a long enough passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_fixed_login_500(
            &body,
            &kept,
            "the session of a login could not be started",
            "sessions",
        );
        assert_log_holds_no_secret(&kept, &token);
    }

    /// A verifier this build cannot read answers as a wrong password does, for a name with that
    /// account and a name without one, counts as a failed attempt, and reaches the log as an error.
    #[tokio::test]
    async fn a_damaged_verifier_answers_as_a_wrong_password() {
        let (kept, _guard) = crate::testing::capture();
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state.clone(), crate::Door::Socket);
        let (status, body) = call(&router, redeem_as(&token, "alice")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, healthy) = call(
            &router,
            log_in_through("198.51.100.1", "alice", "a wrong passphrase"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{healthy}");
        let alice = state.auth.account_named("alice").unwrap().unwrap();
        let foreign = "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CmdRSCdEBsjjJxD+iCs5E";
        state
            .auth
            .set_password(
                &alice.id,
                foreign,
                alice.verifier.as_deref(),
                &state::Actor::nobody("test"),
                100,
            )
            .unwrap();

        let mut answers = Vec::new();
        for user in ["alice", "nobody"] {
            let (status, body) = call(
                &router,
                log_in_through("198.51.100.1", user, "a long enough passphrase"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            answers.push(body);
        }
        assert_eq!(answers[0], answers[1], "the name changes the answer");
        assert_eq!(answers[0], healthy, "the damage changes the answer");
        let log = kept.text();
        let errors: Vec<&str> = log.lines().filter(|line| line.contains("ERROR")).collect();
        assert_eq!(errors.len(), 1, "only the damaged account logs one: {log}");
        assert!(
            errors[0].contains("not one this build can read")
                && errors[0].contains("account=alice"),
            "{log}"
        );
        assert!(!log.contains("a long enough passphrase"), "{log}");
        let failed = log.lines().filter(|line| line.contains("a login failed"));
        assert_eq!(failed.count(), 3, "all count as failed attempts: {log}");
    }

    #[cfg(debug_assertions)]
    fn assert_fixed_login_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
        assert!(
            body.contains("the server could not finish the login. The log of the server says why"),
            "{body}"
        );
        for leaked in ["sqlite", table, "no such table", "database"] {
            assert!(!body.contains(leaked), "{leaked} in {body}");
        }
        let log = kept.text();
        assert!(
            log.lines().any(|logged| logged.contains("ERROR")
                && logged.contains(line)
                && logged.contains(table)),
            "the error line names its cause: {log}"
        );
    }

    #[cfg(debug_assertions)]
    fn assert_fixed_setup_500(body: &str, kept: &crate::testing::Kept, line: &str, table: &str) {
        assert!(
            body.contains("the server could not finish the setup. The log of the server says why"),
            "{body}"
        );
        for leaked in ["sqlite", table, "no such table", "database"] {
            assert!(!body.contains(leaked), "{leaked} in {body}");
        }
        let log = kept.text();
        assert!(
            log.lines()
                .any(|logged| logged.contains(line) && logged.contains(table)),
            "the line of the error names its cause: {log}"
        );
    }

    #[cfg(debug_assertions)]
    fn assert_log_holds_no_secret(kept: &crate::testing::Kept, token: &tadoru_core::Secret) {
        let log = kept.text();
        assert!(!log.contains(token.expose()), "the token is in the log");
        assert!(
            !log.contains("a long enough passphrase"),
            "the password is in the log"
        );
    }

    /// Each refusal that is a 500 answers the fixed detail with no cause, and a refusal the
    /// caller caused, a name another account has, keeps its 409.
    #[test]
    fn a_refusal_of_setup_that_is_a_500_names_no_cause() {
        for (refusal, title) in [
            (
                Refusal::Store(state::StoreError::Failed {
                    operation: "redeeming a setup token",
                    problem: String::from("disk I/O at /var/lib/tadoru/auth.sqlite"),
                }),
                "The credential could not be written",
            ),
            (
                Refusal::Hashing(String::from("out of memory in argon2")),
                "The password could not be hashed",
            ),
            (
                Refusal::Damaged(String::from("bad verifier $argon2id")),
                "The stored password could not be read",
            ),
        ] {
            let problem = unwritten_setup(refusal);
            assert_eq!(problem.status, 500, "{problem:?}");
            assert_eq!(problem.kind, "/problems/storage");
            assert_eq!(problem.title, title);
            assert_eq!(
                problem.detail,
                "the server could not finish the setup. The log of the server says why"
            );
        }
        let taken = unwritten_setup(Refusal::Store(state::StoreError::Refused {
            problem: String::from("name taken"),
        }));
        assert_eq!(taken.status, 409, "{taken:?}");
        assert_eq!(taken.kind, "/problems/refused");
        assert_eq!(taken.detail, "name taken");
    }

    /// A name this server will not carry is refused before the token is spent, so
    /// a typo does not cost the installation its one token.
    #[tokio::test]
    async fn a_name_that_is_refused_does_not_spend_the_token() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let redeem = |user: &str, password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token.expose(),
                        "user": user,
                        "password": password,
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        let (status, body) = call(&router, redeem("Alice", "a long enough passphrase")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("lower case"), "{body}");

        // A password too short to be one is refused for the same reason.
        let (status, body) = call(&router, redeem("alice", "short")).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

        // And the token still works.
        let (status, body) = call(&router, redeem("alice", "a long enough passphrase")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A login gives a cookie and a forgery token. The cookie reads, and it changes
    /// something only when the forgery token comes with it.
    #[tokio::test]
    async fn a_cookie_needs_the_forgery_token_to_change_anything() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);

        let setup = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(call(&router, setup).await.0, StatusCode::OK);

        let login = Request::builder()
            .method("POST")
            .uri("/api/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"user": "alice", "password": "a long enough passphrase"})
                    .to_string(),
            ))
            .unwrap();
        let response = router.clone().oneshot(login).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get("set-cookie")
            .expect("a session cookie")
            .to_str()
            .unwrap()
            .to_string();
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        let jar = cookie.split(';').next().unwrap().to_string();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let identity: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let csrf = identity["csrf"]
            .as_str()
            .expect("a forgery token")
            .to_string();

        // A read needs no forgery token: another site cannot see the answer.
        let read = Request::builder()
            .uri("/api/server")
            .header("cookie", &jar)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, read).await.0, StatusCode::OK);

        // A change without it is refused, because a browser sends a cookie whether
        // or not the page meant to.
        let change = |csrf: Option<&str>| {
            let mut builder = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("cookie", &jar)
                .header("content-type", "application/json");
            if let Some(csrf) = csrf {
                builder = builder.header("x-csrf-token", csrf);
            }
            builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
        };

        let (refused, body) = call(&router, change(None)).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
        // Still the adopted generation. Redeeming the token made an account and not a
        // revision, because an account is not configuration.
        assert_eq!(manager.generations().current().unwrap(), Some(1));

        let (allowed, body) = call(&router, change(Some(&csrf))).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(2));

        // Logging out ends it, and the cookie stops working at once.
        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", &jar)
            .header("x-csrf-token", &csrf)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, out).await.0, StatusCode::NO_CONTENT);
        let read = Request::builder()
            .uri("/api/server")
            .header("cookie", &jar)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, read).await.0, StatusCode::UNAUTHORIZED);
    }

    /// A bearer token needs no forgery token, because a browser does not send one
    /// by itself. That is the whole reason the two are treated differently.
    #[tokio::test]
    async fn a_bearer_token_needs_no_forgery_token() {
        let (_dir, router, _) = served();
        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A wrong password and a name that does not exist take about the same time,
    /// and neither answer says which half was wrong. A faster answer for one of
    /// them tells somebody probing which names are real.
    #[tokio::test]
    async fn a_wrong_password_costs_what_a_right_one_costs() {
        let (_dir, state, _manager, token) = crate::testing::fresh();
        let router = crate::testing::router(state, crate::Door::Socket);
        let setup = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": token.expose(),
                    "user": "alice",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        assert_eq!(call(&router, setup).await.0, StatusCode::OK);

        let attempt = |user: &str, password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"user": user, "password": password}).to_string(),
                ))
                .unwrap()
        };
        let timed = |request| async {
            let at = std::time::Instant::now();
            let (status, body) = call(&router, request).await;
            (status, body, at.elapsed())
        };

        let (wrong, body, with_a_name) = timed(attempt("alice", "not the passphrase")).await;
        assert_eq!(wrong, StatusCode::UNAUTHORIZED);
        // It names both halves, which is the same as naming neither.
        assert!(body.contains("name or the password"), "{body}");

        let (unknown, other, without_one) = timed(attempt("nobody", "not the passphrase")).await;
        assert_eq!(unknown, StatusCode::UNAUTHORIZED);
        assert_eq!(body, other, "the two answers differ");

        // A wide tolerance on purpose: this is about one costing nothing, not about
        // the two being equal to the microsecond.
        let ratio = with_a_name.as_secs_f64() / without_one.as_secs_f64().max(f64::EPSILON);
        assert!(
            (0.25..=4.0).contains(&ratio),
            "a name that does not exist answered {ratio} times as fast"
        );
    }

    /// A token nobody issued creates nothing. This is the defect review found: the
    /// identity was written before the token was checked, so anybody who could
    /// reach the socket could name themselves an administrator and be told 401.
    #[tokio::test]
    async fn a_token_nobody_issued_writes_nothing() {
        let (_dir, state, manager, _token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let invented = Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "token": "abcdef.0011223344556677889900112233445566778899001122334455667788990011",
                    "user": "intruder",
                    "password": "a long enough passphrase",
                })
                .to_string(),
            ))
            .unwrap();
        let (status, body) = call(&router, invented).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(1),
            "an invented token became a revision"
        );
        assert!(
            auth.account_named("intruder").unwrap().is_none(),
            "an invented token made an account"
        );
    }

    /// A spent token cannot make a second administrator, under any name.
    #[tokio::test]
    async fn a_spent_token_cannot_make_a_second_administrator() {
        let (_dir, state, manager, token) = crate::testing::fresh();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let redeem = |user: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/setup")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "token": token.expose(),
                        "user": user,
                        "password": "a long enough passphrase",
                    })
                    .to_string(),
                ))
                .unwrap()
        };

        assert_eq!(call(&router, redeem("alice")).await.0, StatusCode::OK);

        let (status, body) = call(&router, redeem("mallory")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert!(
            auth.account_named("mallory").unwrap().is_none(),
            "a spent token made another account"
        );
        assert_eq!(auth.accounts().unwrap().len(), 1);
        // And nothing about it was a configuration change.
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// An operator can roll back, and a viewer cannot.
    ///
    /// A rollback restores configuration files, and every one of those is a file an operator can
    /// change one setting at a time, so it reaches no state an operator could not write. It used to
    /// need the role that changes who exists, because `users.toml` was one of the files it
    /// restored: rolling back was a way to restore an old role or an old password verifier without
    /// the role for either. Accounts left the configuration and that class of escalation went with
    /// them.
    #[tokio::test]
    async fn an_operator_can_roll_back_and_a_viewer_cannot() {
        let (_dir, state, manager, _) = crate::testing::served_as(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "an operator changes a setting: {body}"
        );

        let back = || {
            signed()
                .method("POST")
                .uri("/api/revisions/1/rollback")
                .body(Body::empty())
                .unwrap()
        };
        let (allowed, body) = call(&router, back()).await;
        assert_eq!(allowed, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(3));

        let (_dir, state, manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let (refused, body) = call(&router, back()).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// The last administrator who can log in cannot be demoted or removed, because
    /// the way back is a setup token rather than a file to edit.
    #[tokio::test]
    async fn the_last_administrator_cannot_be_demoted() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        // By identifier: a request names an account by the thing a rename does not move.
        let demote = |name: &str| {
            let id = auth
                .account_named(name)
                .unwrap()
                .unwrap_or_else(|| panic!("{name} has an account"))
                .id;
            signed()
                .method("PATCH")
                .uri(format!("/api/accounts/{id}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"role":"viewer"}"#))
                .unwrap()
        };

        // The harness makes two administrators who can log in, so one can step down.
        let (status, body) = call(&router, demote("keeper")).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // The last one cannot.
        let (status, body) = call(&router, demote("tester")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("last administrator"), "{body}");
        assert_eq!(
            auth.account_named("tester").unwrap().unwrap().role,
            Role::Admin,
            "the role changed anyway"
        );

        // And neither can they be removed.
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!(
                    "/api/accounts/{}",
                    auth.account_named("tester").unwrap().unwrap().id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(auth.account_named("tester").unwrap().is_some());
    }

    /// The API cannot leave a server with nobody who can administer, and it writes a
    /// setup token if something else does.
    ///
    /// The guard is in the store, inside the transaction that would do it, so two
    /// requests cannot each see the other administrator and both act. The check after
    /// a change is the second line: an account change is now the way a server loses
    /// its last administrator, so the way back in is written there rather than at the
    /// next restart. Both found by review.
    #[tokio::test]
    async fn the_api_cannot_leave_nobody_who_can_administer() {
        let (dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);
        let token = crate::setup::path(&dir.path().join("state"));
        assert!(!token.exists(), "a served harness needs no token");

        let demote = |name: &str| {
            let id = auth
                .account_named(name)
                .unwrap()
                .unwrap_or_else(|| panic!("{name} has an account"))
                .id;
            signed()
                .method("PATCH")
                .uri(format!("/api/accounts/{id}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"role":"viewer"}"#))
                .unwrap()
        };

        // One of two steps down.
        let (status, body) = call(&router, demote("keeper")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(!token.exists(), "somebody can still administer");

        // The last one cannot, over the API or by removal.
        let (status, body) = call(&router, demote("tester")).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!(
                    "/api/accounts/{}",
                    auth.account_named("tester").unwrap().unwrap().id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            auth.account_named("tester").unwrap().unwrap().role,
            Role::Admin
        );

        // And the state root has no token, because nothing was lost.
        assert!(!token.exists());
    }

    /// A session cookie is refused when the secret is wrong, when the session has
    /// ended, and when the forgery token is present and wrong.
    #[tokio::test]
    async fn a_session_is_refused_when_anything_about_it_is_wrong() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let now = now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let verifier = tester.verifier.clone().expect("the tester has a password");
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-right-one"),
                    created_at: now,
                    expires_at: now + 60,
                },
                &verifier,
            )
            .unwrap()
        );
        let router = crate::testing::router(state, crate::Door::Socket);

        let with = |cookie: String, csrf: Option<&str>| {
            let mut builder = Request::builder()
                .method("PATCH")
                .uri("/api/server")
                .header("cookie", cookie)
                .header("content-type", "application/json");
            if let Some(csrf) = csrf {
                builder = builder.header("x-csrf-token", csrf);
            }
            builder.body(Body::from(r#"{"max_retries":4}"#)).unwrap()
        };
        let good = format!("tadoru_session={}", whole.expose());

        // The right cookie and a wrong forgery token.
        let (status, body) = call(&router, with(good.clone(), Some("not-the-right-one"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // The right identifier and a wrong secret.
        let wrong = format!("tadoru_session={}.0011223344", presented.id);
        let (status, body) = call(&router, with(wrong, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        // The right cookie, the right forgery token, and the session is over. The same
        // identifier, so the cookie above is the one presented, which means the first
        // session goes before the ended one starts.
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        assert!(auth.forget_session(&presented.id).unwrap());
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-right-one"),
                    created_at: now - 120,
                    expires_at: now - 1,
                },
                &verifier,
            )
            .unwrap()
        );
        let (status, body) = call(&router, with(good, Some("the-right-one"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    }

    /// Somebody removed from `users.toml` loses their password and their tokens, so
    /// the same name added again later does not come back with the old password
    /// Removing an account takes away what proved it, in one transaction: the
    /// verifier, the tokens and the sessions.
    ///
    /// This used to be a rule that a pass applied after every configuration change,
    /// because the identity was in a file and the credential was in a database. A
    /// failure between the two left a credential that came back to life when the
    /// name was reused. There is nothing to chase now.
    #[tokio::test]
    async fn removing_an_account_takes_away_what_proved_it() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        // A second account with a password and a token of their own.
        let (status, body) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let bob = auth.account_named("bob").unwrap().expect("bob");
        auth.set_password(
            &bob.id,
            "verifier",
            None,
            &state::Actor::nobody("test"),
            100,
        )
        .unwrap();

        let (presented, whole) = tadoru_core::Presented::generate();
        auth.put_token(
            &state::Token {
                id: presented.id.clone(),
                verifier: tadoru_core::hash_token(&presented.secret),
                kind: state::TokenKind::Api,
                label: None,
                account: Some(bob.id.clone()),
                created_at: 100,
                expires_at: None,
                spent_at: None,
            },
            None,
            100,
        )
        .unwrap();
        let as_bob = || {
            Request::builder()
                .uri("/api/server")
                .header("authorization", format!("Bearer {}", whole.expose()))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::OK);

        // Now bob goes.
        let (status, body) = call(
            &router,
            signed()
                .method("DELETE")
                .uri(format!("/api/accounts/{}", bob.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
        assert!(auth.account_named("bob").unwrap().is_none());
        assert!(
            auth.token(&presented.id).unwrap().is_none(),
            "the token outlived the account"
        );

        // A name that comes back is a different account, so nothing of bob's works
        // for it. That is what the identifier is for.
        let (status, _) = call(
            &router,
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let again = auth.account_named("bob").unwrap().expect("bob again");
        assert_ne!(again.id, bob.id);
        assert!(!again.can_log_in(), "the old password came back");
        assert_eq!(call(&router, as_bob()).await.0, StatusCode::UNAUTHORIZED);
    }

    /// A path nobody serves and a method a path does not take answer with a problem
    /// document, the same as every other failure. A client that has one way of reading a
    /// failure had two before this. Found by review.
    #[tokio::test]
    async fn an_unknown_path_and_a_wrong_method_are_problem_documents() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/nothing-here")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert!(body.contains("/problems/not-found"), "{body}");

        let wrong = signed()
            .method("DELETE")
            .uri("/api/server")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, wrong).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert!(body.contains("/problems/method-not-allowed"), "{body}");
    }

    /// A name another account has is the caller's mistake, so it is a conflict.
    #[tokio::test]
    async fn a_name_another_account_has_is_a_conflict_and_not_a_failure() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Socket);

        let add = || {
            signed()
                .method("POST")
                .uri("/api/accounts")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
                .unwrap()
        };
        assert_eq!(call(&router, add()).await.0, StatusCode::CREATED);

        // 409 and not 500. A name collision reported as a server failure sends an
        // operator looking for a broken database. Found by review.
        let (status, body) = call(&router, add()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("that name"), "{body}");
    }

    /// An account an administrator added can be given a password and then log in.
    /// Changing your own needs the one being replaced.
    #[tokio::test]
    async fn a_password_makes_an_account_usable() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let accounts = std::sync::Arc::clone(&state.auth);
        let router = crate::testing::router(state, crate::Door::Socket);

        let add = signed()
            .method("POST")
            .uri("/api/accounts")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"name":"bob","role":"operator"}"#))
            .unwrap();
        assert_eq!(call(&router, add).await.0, StatusCode::CREATED);

        // An administrator sets it, without knowing a current password there is not.
        let set = |user: &str, body: serde_json::Value| {
            let who = accounts
                .account_named(user)
                .unwrap()
                .map_or_else(|| String::from("no-such-account"), |account| account.id);
            signed()
                .method("PUT")
                .uri(format!("/api/accounts/{who}/password"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let (status, body) = call(
            &router,
            set(
                "bob",
                serde_json::json!({"password": "bob's long passphrase"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

        // And bob can log in with it.
        let login = |password: &str| {
            Request::builder()
                .method("POST")
                .uri("/api/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"user": "bob", "password": password}).to_string(),
                ))
                .unwrap()
        };
        assert_eq!(
            call(&router, login("bob's long passphrase")).await.0,
            StatusCode::OK
        );

        // Nobody without an account gets one.
        let (status, body) = call(
            &router,
            set(
                "nobody",
                serde_json::json!({"password": "a long enough passphrase"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

        // And a password too short to be one is refused.
        let (status, body) = call(
            &router,
            set("bob", serde_json::json!({"password": "short"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    /// Changing your own password needs the one being replaced, so a borrowed
    /// session cannot lock its owner out of their own account.
    #[tokio::test]
    async fn changing_your_own_password_needs_the_current_one() {
        let (_dir, state, _manager, _) = crate::testing::served();
        let auth = std::sync::Arc::clone(&state.auth);
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        auth.set_password(
            &tester.id,
            &tadoru_core::hash_password(&tadoru_core::Secret::new("the first passphrase")).unwrap(),
            None,
            &state::Actor::nobody("test"),
            100,
        )
        .unwrap();
        let router = crate::testing::router(state, crate::Door::Socket);

        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let change = |body: serde_json::Value| {
            signed()
                .method("PUT")
                .uri(format!("/api/accounts/{}/password", tester.id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        let (status, body) = call(
            &router,
            change(serde_json::json!({"password": "the second passphrase"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = call(
            &router,
            change(serde_json::json!({
                "password": "the second passphrase",
                "current": "not the first passphrase",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = call(
            &router,
            change(serde_json::json!({
                "password": "the second passphrase",
                "current": "the first passphrase",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }

    /// A viewer logs out and manages their own tokens. Neither is a configuration
    /// change, and a viewer who could not log out would be one who cannot stop
    /// being logged in.
    #[tokio::test]
    async fn a_viewer_can_log_out_and_keep_their_own_tokens() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let auth = std::sync::Arc::clone(&state.auth);

        // A session for the viewer, which is what logging out ends.
        let now = now_seconds();
        let (presented, whole) = tadoru_core::Presented::generate();
        let tester = auth.account_named("tester").unwrap().expect("the tester");
        let verifier = tester.verifier.clone().expect("the tester has a password");
        assert!(
            auth.start_session(
                &state::Session {
                    id: presented.id.clone(),
                    verifier: tadoru_core::hash_token(&presented.secret),
                    account: tester.id.clone(),
                    csrf: String::from("the-forgery-token"),
                    created_at: now,
                    expires_at: now + 600,
                },
                &verifier,
            )
            .unwrap()
        );
        let router = crate::testing::router(state, crate::Door::Socket);

        let out = Request::builder()
            .method("DELETE")
            .uri("/api/session")
            .header("cookie", format!("tadoru_session={}", whole.expose()))
            .header("x-csrf-token", "the-forgery-token")
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, out).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "a viewer cannot log out: {body}"
        );
        assert!(auth.session(&presented.id).unwrap().is_none());

        let make = signed()
            .method("POST")
            .uri("/api/tokens")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"label":"a dashboard"}"#))
            .unwrap();
        let (status, body) = call(&router, make).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let created: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = created["id"].as_str().unwrap().to_string();

        let revoke = signed()
            .method("DELETE")
            .uri(format!("/api/tokens/{id}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, revoke).await.0, StatusCode::NO_CONTENT);
    }

    /// The query log answers a range, filters by client, and pages. Every role
    /// reads it, which is what `viewer` is for.
    #[tokio::test]
    async fn the_query_log_answers_a_range() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/queries")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        // Newest first, which is the order somebody reading a log wants.
        assert_eq!(rows[0]["at"], 2000);
        assert_eq!(rows[0]["name"], "two.example.");
        assert_eq!(rows[0]["source"], "forwarded");
        assert_eq!(rows[0]["kind"], "query");
        assert_eq!(answered["dropped_in_range"], 0);

        // The blocking columns of the blocked row, which the older of the two is. The origin
        // is the word the column holds rather than the number the enum is, and a row nothing
        // blocked leaves it out rather than carrying a word.
        assert_eq!(rows[1]["source"], "blocked");
        assert_eq!(rows[1]["block_origin"], "group");
        assert_eq!(rows[1]["block_group"], "kids");
        // The group of the client is on every row, the unblocked one too.
        assert_eq!(rows[0]["client_group"], "kids", "{body}");
        assert_eq!(rows[1]["client_group"], "kids", "{body}");
        assert!(rows[0]["block_origin"].is_null(), "{body}");

        // The two columns of a cloaked block. `chain` answers as a list of names rather than the
        // JSON text the column holds, so a caller reads it without a second parse. Found by
        // review, which had this route answering a column nothing asserted.
        assert_eq!(rows[1]["block_name"], "tracker.adtech.test.", "{body}");
        assert_eq!(
            rows[1]["chain"],
            serde_json::json!(["one.example.", "tracker.adtech.test."]),
            "{body}"
        );
        assert!(rows[0]["chain"].is_null(), "{body}");

        // The codes answer as a list of numbers, and a row with none as an empty list. An absent
        // field is a row nobody recorded codes for, which is a different thing.
        assert_eq!(
            rows[1]["extended_errors"],
            serde_json::json!([15]),
            "{body}"
        );
        assert_eq!(rows[0]["extended_errors"], serde_json::json!([]), "{body}");

        // The path answers as an object rather than the JSON text that the column holds, and a
        // step of the forwarding mode has no zone. The blocked row holds a text that does not
        // read, and answers no path rather than an error.
        assert_eq!(
            rows[0]["path"],
            serde_json::json!({
                "steps": [
                    {"server": "192.0.2.53:53", "protocol": "udp", "name": "two.example.",
                     "qtype": 1, "answer": "timeout", "queries": 1, "elapsed_us": 2000000,
                     "for": "answer"},
                    {"server": "192.0.2.54:853", "protocol": "tls", "zone": "example.",
                     "name": "two.example.", "qtype": 1, "answer": "answer", "queries": 2,
                     "elapsed_us": 9000, "for": "chain"}
                ],
                "left_out": 1
            }),
            "{body}"
        );
        assert!(rows[1].get("path").is_none(), "{body}");

        // The transport as its word and the AA bit, and neither on a row of an older build.
        assert_eq!(rows[0]["transport"], "https", "{body}");
        assert_eq!(rows[0]["authoritative"], false, "{body}");
        assert!(rows[1].get("transport").is_none(), "{body}");
        assert!(rows[1].get("authoritative").is_none(), "{body}");

        // A range that holds one of them.
        let (_, body) = call(&router, get("/api/queries?from=1500&to=2500")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");

        // A client that asked nothing.
        let (_, body) = call(&router, get("/api/queries?client=198.51.100.9")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(answered["rows"].as_array().unwrap().is_empty(), "{body}");

        // And a limit.
        let (_, body) = call(&router, get("/api/queries?limit=1")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answered["rows"].as_array().unwrap().len(), 1, "{body}");
    }

    /// A range that holds nothing, and a client that is not an address, are
    /// refused rather than answered with an empty list.
    #[tokio::test]
    async fn a_range_that_cannot_be_read_is_refused() {
        let (_dir, router, _) = served();

        let (status, body) = call(&router, get("/api/queries?from=2000&to=1000")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let (status, body) = call(&router, get("/api/queries?client=not-an-address")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    /// The answer of one read of the query log, as JSON.
    async fn page_of(router: &Router, path: &str) -> serde_json::Value {
        let (status, body) = call(router, get(path)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        serde_json::from_str(&body).unwrap()
    }

    /// The names of the rows of one answer, in its order.
    fn names_of(page: &serde_json::Value) -> Vec<String> {
        page["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| row["name"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    /// Each parameter of the cursor, on the two rows of the test server: ids 1 and 2, at 1000
    /// and 2000. Break: a route that drops the ceiling of
    /// `before`, or reads `limit` past the reader's bound, fails here.
    #[tokio::test]
    async fn the_query_log_answers_each_cursor_parameter() {
        let (_dir, router, _) = served();

        let first = page_of(&router, "/api/queries?limit=1").await;
        assert_eq!(first["rows"][0]["id"], 2, "{first}");
        assert_eq!(first["before"], "v1.2000.2.2", "{first}");
        assert_eq!(first["after"], "v1.2", "{first}");
        assert_eq!(first["caught_up"], true, "{first}");
        assert_eq!(first["limit"], 1, "{first}");
        assert_eq!(first["unreadable"], 0, "{first}");

        // The next older page is the last, so it has no `before`.
        let older = page_of(&router, "/api/queries?limit=1&before=v1.2000.2.2").await;
        assert_eq!(names_of(&older), ["one.example."], "{older}");
        assert_eq!(older["rows"][0]["id"], 1, "{older}");
        assert!(older.get("before").is_none(), "{older}");
        // A full last page leaves `before` out too: the reader takes one row past `limit`.
        let whole = page_of(&router, "/api/queries?limit=2").await;
        assert_eq!(names_of(&whole), ["two.example.", "one.example."]);
        assert!(whole.get("before").is_none(), "{whole}");

        // Nothing is newer than the first read, and from the start both rows are.
        let newer = page_of(&router, "/api/queries?after=v1.2").await;
        assert!(names_of(&newer).is_empty(), "{newer}");
        assert!(newer.get("before").is_none(), "{newer}");
        assert_eq!(newer["after"], "v1.2");
        assert_eq!(newer["caught_up"], true);
        let all = page_of(&router, "/api/queries?after=v1.0&limit=1").await;
        assert_eq!(names_of(&all), ["one.example."], "{all}");
        assert_eq!(all["after"], "v1.1");
        assert_eq!(all["caught_up"], false);

        // A cursor past every id of this log is from another log, so the read starts again.
        let other = page_of(&router, "/api/queries?before=v1.9000.77.77").await;
        assert_eq!(names_of(&other), ["two.example.", "one.example."]);
        let other = page_of(&router, "/api/queries?after=v1.77").await;
        // The rows of a newer read are newest first by `at` too.
        assert_eq!(names_of(&other), ["two.example.", "one.example."]);

        // `limit` reads as 1 to 1000, as the reader reads it, and the answer says which.
        for (asked, used) in [("", 1000), ("&limit=0", 1), ("&limit=5000", 1000)] {
            let page = page_of(&router, &format!("/api/queries?from=0{asked}")).await;
            assert_eq!(page["limit"], used, "{asked}: {page}");
        }
    }

    /// Both cursors in one request, and a cursor that is not one, are 400s that say which.
    #[tokio::test]
    async fn a_cursor_that_cannot_be_read_is_refused() {
        let (_dir, router, _) = served();
        for (path, kind, says) in [
            (
                "/api/queries?before=v1.2000.2.2&after=v1.2",
                "/problems/bad-request",
                "before or after, not both",
            ),
            (
                "/api/queries?before=v1.2",
                "/problems/bad-cursor",
                "before: ",
            ),
            (
                "/api/queries?before=2000",
                "/problems/bad-cursor",
                "before: ",
            ),
            (
                "/api/queries?after=v1.2000.2.2",
                "/problems/bad-cursor",
                "after: ",
            ),
            ("/api/queries?after=v1.x", "/problems/bad-cursor", "after: "),
            ("/api/queries?after=", "/problems/bad-cursor", "after: "),
        ] {
            let (status, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(problem["type"], kind, "{path}: {body}");
            assert!(
                problem["detail"]
                    .as_str()
                    .unwrap_or_default()
                    .contains(says),
                "{path}: {body}"
            );
        }
    }

    /// A walk to older rows and a poll of newer ones, through the route, while the writer adds
    /// rows: each row comes once, and a late row with an old `at` comes from the poll. Break: a
    /// `before` whose ceiling reads larger than it was starts the walk again.
    #[tokio::test]
    async fn a_walk_older_and_a_poll_newer_give_each_row_once() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a query log");
        let record = |at: i64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        for (at, name) in [
            (3000, "c.example."),
            (1500, "b.example."),
            (2500, "d.example."),
        ] {
            record(at, name);
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 5).await;

        let mut seen = Vec::new();
        let first = page_of(&router, "/api/queries?limit=2").await;
        seen.extend(names_of(&first));
        let after = first["after"].as_str().expect("after").to_string();

        // Written after the first read: one older than every row, one newer.
        record(500, "late.example.");
        record(4000, "new.example.");
        wait_for_rows(&router, 7).await;

        // A bound on the pages, so a walk that never ends fails rather than hangs.
        // A `before` read answers the `after` of the first page of its walk, though rows came
        // since, and says that more wait past it. The poll keeps its own `after`.
        let second = page_of(
            &router,
            &format!(
                "/api/queries?limit=2&before={}",
                first["before"].as_str().expect("before")
            ),
        )
        .await;
        assert_eq!(second["after"], first["after"], "{second}");
        assert_eq!(second["caught_up"], false, "{second}");

        let mut before = first["before"].as_str().map(String::from);
        let mut pages = 0;
        while let Some(cursor) = before {
            pages += 1;
            assert!(pages <= 10, "the walk does not end: {seen:?}");
            let page = page_of(&router, &format!("/api/queries?limit=2&before={cursor}")).await;
            seen.extend(names_of(&page));
            before = page["before"].as_str().map(String::from);
        }
        assert_eq!(
            seen,
            [
                "c.example.",
                "d.example.",
                "two.example.",
                "b.example.",
                "one.example."
            ]
        );

        let mut after = after;
        let mut polled = Vec::new();
        for _ in 0..10 {
            let page = page_of(&router, &format!("/api/queries?limit=1&after={after}")).await;
            polled.extend(names_of(&page));
            after = page["after"].as_str().expect("after").to_string();
            if page["caught_up"] == true {
                break;
            }
        }
        assert_eq!(polled, ["late.example.", "new.example."]);
        drop(writer);
    }

    /// The sort through the route: a walk of `before` cursors slowest first gives each row once
    /// in that order, ties newest first, and fastest first the other way round. The same `after`
    /// gives the same rows under two orders, each in its own. A cursor of another order is
    /// refused. Break: a route that reads `filtered` and drops the order, or a `before` that loses
    /// its words.
    #[tokio::test]
    async fn the_sort_walks_each_row_once_in_its_order() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
        let log = state.query_log.clone().expect("a query log");
        let record = |at: i64, elapsed_us: u64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                elapsed: std::time::Duration::from_micros(elapsed_us),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        // The two rows of the test server took 0 µs, at 1000 and 2000.
        for (at, elapsed_us, name) in [(3000, 50, "c."), (1500, 900, "b."), (2500, 50, "d.")] {
            record(at, elapsed_us, name);
        }
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 5).await;

        let walk = |order: &'static str| {
            let router = router.clone();
            async move {
                let base = format!("/api/queries?limit=2&sort=duration&order={order}");
                let mut page = page_of(&router, &base).await;
                assert_eq!(page["sort"], "duration", "{page}");
                assert_eq!(page["order"], order, "{page}");
                let mut seen = names_of(&page);
                for _ in 0..10 {
                    let Some(before) = page["before"].as_str().map(String::from) else {
                        return (seen, page["after"].as_str().expect("after").to_string());
                    };
                    assert!(
                        before.starts_with(&format!("v2.duration.{order}.")),
                        "{before}"
                    );
                    page = page_of(&router, &format!("{base}&before={before}")).await;
                    seen.extend(names_of(&page));
                }
                panic!("the walk does not end: {seen:?}");
            }
        };
        let (slowest, after) = walk("desc").await;
        assert_eq!(slowest, ["b.", "c.", "d.", "two.example.", "one.example."]);
        let (fastest, _) = walk("asc").await;
        assert_eq!(fastest, ["one.example.", "two.example.", "d.", "c.", "b."]);

        // Rows written since come with `after` under any order, each in its own.
        record(500, 10, "late.");
        record(4000, 70, "new.");
        wait_for_rows(&router, 7).await;
        let newer = page_of(
            &router,
            &format!("/api/queries?sort=duration&after={after}"),
        )
        .await;
        assert_eq!(names_of(&newer), ["new.", "late."], "{newer}");
        let newer = page_of(&router, &format!("/api/queries?order=asc&after={after}")).await;
        assert_eq!(names_of(&newer), ["late.", "new."], "{newer}");
        assert_eq!(newer["sort"], "time", "{newer}");
        assert_eq!(newer["order"], "asc", "{newer}");

        // Newest first, the answer names the order of before the sort, and its cursor is `v1`.
        let first = page_of(&router, "/api/queries?limit=1").await;
        assert_eq!(
            (&first["sort"], &first["order"]),
            (&"time".into(), &"desc".into())
        );
        let v1 = first["before"].as_str().expect("before").to_string();
        assert!(v1.starts_with("v1."), "{v1}");
        let sorted = page_of(&router, "/api/queries?limit=1&sort=duration").await;
        let v2 = sorted["before"].as_str().expect("before").to_string();
        for (path, says) in [
            (
                format!("/api/queries?sort=duration&before={v1}"),
                "of another sort",
            ),
            (format!("/api/queries?before={v2}"), "of another sort"),
            (
                format!("/api/queries?sort=duration&order=asc&before={v2}"),
                "of another sort",
            ),
            (String::from("/api/queries?sort=took"), "sort: \"took\""),
            (String::from("/api/queries?order=up"), "order: \"up\""),
        ] {
            let (status, body) = call(&router, get(&path)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
            let detail = problem["detail"].as_str().unwrap_or_default();
            assert!(detail.contains(says), "{path}: {body}");
        }
        // The same `v2` reads with its own words: after `b.`, the slowest, comes `new.`.
        let next = page_of(
            &router,
            &format!("/api/queries?limit=1&sort=duration&before={v2}"),
        )
        .await;
        assert_eq!(names_of(&next), ["new."], "{next}");

        // No credential reads no order.
        let bare = Request::builder()
            .uri("/api/queries?sort=duration")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
        drop(writer);
    }

    /// With `to` left out, a row of the current second comes in the first read and a later one in
    /// the poll. A default `to` of the start of this second, or of now, left both out, and the
    /// poll moved past them for good. Break: `to` of `now_seconds() * 1000` again.
    #[tokio::test]
    async fn rows_of_the_current_second_come_with_no_to() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a query log");
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let record = |at: i64, name: &str| {
            log.record(query_log::testing::row(query_log::QueryFacts {
                name: (Some(name.to_string()))
                    .as_deref()
                    .map(query_log::testing::name),
                ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
            }));
        };
        // Now, and two seconds on: a clock of the read that is a second behind still misses one.
        record(now, "now.example.");
        record(now + 2_000, "soon.example.");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 4).await;

        let first = page_of(&router, "/api/queries").await;
        assert_eq!(
            names_of(&first),
            [
                "soon.example.",
                "now.example.",
                "two.example.",
                "one.example."
            ],
            "{first}"
        );
        record(now + 2_001, "later.example.");
        wait_for_rows(&router, 5).await;
        let after = first["after"].as_str().expect("after");
        let poll = page_of(&router, &format!("/api/queries?after={after}")).await;
        assert_eq!(names_of(&poll), ["later.example."], "{poll}");
        assert_eq!(poll["caught_up"], true, "{poll}");
        drop(writer);
    }

    /// `transport` of a row is one of the words of `QueryTransport`, and the word of each transport
    /// is the label that the rows hold. `From` has no catch-all, so every transport has a word.
    /// Break: rename a word of the schema, and it differs from the label.
    #[test]
    fn the_words_of_a_transport_are_the_labels_the_rows_hold() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let field = &document["components"]["schemas"]["Query"]["properties"]["transport"];
        assert!(
            field
                .to_string()
                .contains("#/components/schemas/QueryTransport"),
            "{field}"
        );
        let transports = [
            tadoru_core::Transport::Udp,
            tadoru_core::Transport::Tcp,
            tadoru_core::Transport::Tls,
            tadoru_core::Transport::Https,
            tadoru_core::Transport::Quic,
            tadoru_core::Transport::Http3,
        ];
        let labels: Vec<&str> = transports.map(tadoru_core::Transport::label).to_vec();
        // The three enums of a transport of the answers: of a row of the query log, of an attempt
        // of the DNS client, and of an entry of the catalog of forwarders. Each writes `h3` for
        // HTTP/3, the word of the rows and the metrics, and not `http3`, which
        // `rename_all` makes of the variant. Break: leave out the `rename` of one.
        for schema in ["QueryTransport", "DnsClientTransport", "ForwarderTransport"] {
            let words = &document["components"]["schemas"][schema]["enum"];
            assert_eq!(*words, serde_json::json!(labels), "{schema}");
        }
        for transport in transports {
            let label = transport.label();
            assert_eq!(
                serde_json::to_value(QueryTransport::from(transport)).unwrap(),
                label
            );
            assert_eq!(
                serde_json::to_value(crate::dns_client::DnsClientTransport::from(transport))
                    .unwrap(),
                label
            );
            assert_eq!(
                serde_json::to_value(crate::forwarder_catalog::ForwarderTransport::from(
                    transport
                ))
                .unwrap(),
                label
            );
        }
    }

    /// The parameters of the query log are optional query parameters in the OpenAPI
    /// document. A handler that takes a `Result` of its query lost the `in` of them once, and the
    /// document then listed them as required path parameters. Found by review.
    #[test]
    fn the_parameters_of_the_query_log_are_optional_query_parameters() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        let names: Vec<&str> = parameters
            .iter()
            .filter_map(|parameter| parameter["name"].as_str())
            .collect();
        assert_eq!(
            names,
            [
                "from",
                "to",
                "client",
                "name",
                "subtree",
                "name_contains",
                "qtype",
                "rcode",
                "failure",
                "source",
                "policy",
                "group",
                "client_name",
                "limit",
                "sort",
                "order",
                "before",
                "after"
            ]
        );
        // `sort` and `order` are closed words, in the parameters and in the answer.
        for (name, schema) in [("sort", "QuerySort"), ("order", "QueryOrder")] {
            let reference = format!("#/components/schemas/{schema}");
            let parameter = parameters
                .iter()
                .find(|parameter| parameter["name"] == name);
            assert_eq!(parameter.unwrap()["schema"]["$ref"], reference.as_str());
            let field = &document["components"]["schemas"]["Queries"]["properties"][name];
            assert_eq!(field["$ref"], reference.as_str(), "{field}");
        }
        for parameter in &parameters {
            assert_eq!(parameter["in"], "query", "{parameter}");
            assert_ne!(parameter["required"], true, "{parameter}");
        }
    }

    /// Each filter of the query log on the two rows of the test server: a blocked query for
    /// `one.example.` at 1000 and a forwarded one for `two.example.` at 2000, both type A, NOERROR,
    /// `applied`, from `kids-tablet` of the group `kids`. The matching of each column is the test
    /// of `state`; this one holds the wiring.
    #[tokio::test]
    async fn the_query_log_reads_each_filter() {
        let (_dir, router, _) = served();
        for (query, want) in [
            ("name=TWO.Example", &["two.example."][..]),
            (
                "name=example&subtree=true",
                &["two.example.", "one.example."],
            ),
            ("name=example", &[]),
            ("name_contains=EXAMPLE", &["two.example.", "one.example."]),
            ("name_contains=two", &["two.example."]),
            ("name_contains=e.ex", &["one.example."]),
            ("name_contains=ample.", &["two.example.", "one.example."]),
            ("name_contains=zzz", &[]),
            (
                "name=example&subtree=true&name_contains=on",
                &["one.example."],
            ),
            ("qtype=A,AAAA", &["two.example.", "one.example."]),
            ("qtype=28", &[]),
            ("rcode=NOERROR", &["two.example.", "one.example."]),
            ("rcode=SERVFAIL,REFUSED", &[]),
            ("failure=true", &[]),
            ("failure=false", &["two.example.", "one.example."]),
            ("source=blocked", &["one.example."]),
            ("source=cache,forwarded", &["two.example."]),
            ("policy=applied", &["two.example.", "one.example."]),
            ("policy=bypassed,group-off", &[]),
            ("group=kids", &["two.example.", "one.example."]),
            ("group=adults", &[]),
            (
                "client_name=kids-tablet&source=forwarded",
                &["two.example."],
            ),
            ("client_name=laptop", &[]),
            ("client=192.0.2.7&name=one.example.", &["one.example."]),
        ] {
            let page = page_of(&router, &format!("/api/queries?{query}")).await;
            assert_eq!(names_of(&page), want, "{query}");
        }

        // A value that does not read is a 400 that names the words of the filter.
        for (query, says) in [
            ("source=cached", "cache, stale, synthesized"),
            ("rcode=SERVFAILED", "by number, from 0 to 4095"),
            ("subtree=true", "subtree goes with name"),
            ("name=.&subtree=true", "the root with subtree=true"),
            ("failure=maybe", "true or false"),
            (
                "qtype=1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1",
                "16 values at most",
            ),
        ] {
            let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            assert!(body.contains(says), "{query}: {body}");
        }

        // The closed words are enums of the document, written with commas.
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let parameters = document["paths"]["/api/queries"]["get"]["parameters"]
            .as_array()
            .unwrap()
            .clone();
        let source = parameters
            .iter()
            .find(|parameter| parameter["name"] == "source")
            .unwrap();
        assert_eq!(source["style"], "form", "{source}");
        assert_eq!(source["explode"], false, "{source}");
        assert_eq!(
            source["schema"]["items"]["$ref"], "#/components/schemas/QuerySource",
            "{source}"
        );
        let subtree = parameters
            .iter()
            .find(|parameter| parameter["name"] == "subtree")
            .unwrap();
        assert_eq!(subtree["schema"]["type"], "boolean", "{subtree}");
        let contains = parameters
            .iter()
            .find(|parameter| parameter["name"] == "name_contains")
            .unwrap();
        assert_eq!(contains["schema"]["type"], "string", "{contains}");
        assert_eq!(contains["schema"]["maxLength"], 255, "{contains}");
        assert_eq!(contains["schema"]["minLength"], 1, "{contains}");
        // The open lists are arrays of text, written with commas too.
        for name in ["qtype", "rcode"] {
            let list = parameters
                .iter()
                .find(|parameter| parameter["name"] == name)
                .unwrap();
            assert_eq!(list["style"], "form", "{list}");
            assert_eq!(list["explode"], false, "{list}");
            assert_eq!(list["schema"]["items"]["type"], "string", "{list}");
        }
    }

    /// A query that does not read, such as `before` sent twice, is a problem document.
    #[tokio::test]
    async fn a_query_that_does_not_read_is_a_problem() {
        let (_dir, router, _) = served();
        for path in [
            "/api/queries?before=v1.2000.2.2&before=v1.1000.1.2",
            "/api/queries?limit=many",
        ] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{path}");
        }
    }

    /// A viewer reads the log, and a stranger does not.
    #[tokio::test]
    async fn the_query_log_needs_credentials_and_any_role() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);

        assert_eq!(call(&router, get("/api/queries")).await.0, StatusCode::OK);

        let bare = Request::builder()
            .uri("/api/queries")
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(&router, bare).await.0, StatusCode::UNAUTHORIZED);
    }

    /// With no query log, the endpoint says so rather than answering an empty
    /// list. An empty answer and a log that is not running are different things.
    #[tokio::test]
    async fn no_query_log_is_not_an_empty_log() {
        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.queries = None;
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, get("/api/queries")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }

    /// How long a test of the query log routes waits for a signal. Only a hung test meets it.
    const LOG_OUTER: std::time::Duration = std::time::Duration::from_secs(60);

    /// A query log started the way the server starts it, in a state root of its own, put in
    /// place of the one the test server holds. The writer is the caller's to keep.
    fn with_started_log(
        state: &mut ApiState,
        state_root: &std::path::Path,
    ) -> query_log::Telemetry {
        let telemetry =
            query_log::TelemetryStore::start(state_root, query_log::Retention::default());
        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
        state.query_log = Some(telemetry.log.clone());
        telemetry
    }

    /// Wait until the log has left `Opening`, and say where it is.
    async fn settled(store: &query_log::TelemetryStore) -> query_log::Lifecycle {
        let began = std::time::Instant::now();
        while store.lifecycle() == query_log::Lifecycle::Opening && began.elapsed() < LOG_OUTER {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        store.lifecycle()
    }

    /// A redaction of the names, as the console sends it.
    fn redaction() -> Request<Body> {
        signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap()
    }

    /// The status and the `type` of what each route of the query log answers.
    async fn log_answers(router: &Router) -> Vec<(StatusCode, String)> {
        let mut answers = Vec::new();
        for request in [
            get("/api/queries"),
            redaction(),
            get("/api/stats/hourly"),
            get("/api/stats/top?kind=domains"),
            get("/api/stats/latency"),
        ] {
            let (status, body) = call(router, request).await;
            let kind = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default()["type"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            answers.push((status, kind));
        }
        answers
    }

    /// While the query log opens its database, each of its routes answers 503
    /// `query-log-starting` and does not wait for the open: the gate still holds it when they
    /// answer. Break: a route that answers the error of the
    /// store as `storage`, and 500.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_query_log_routes_answer_starting_while_the_log_opens() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let router = crate::testing::router(state, crate::Door::Socket);

        for (status, kind) in log_answers(&router).await {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(kind, "/problems/query-log-starting");
        }
        assert_eq!(telemetry.store.lifecycle(), query_log::Lifecycle::Opening);
        gate.release();
        drop((telemetry, writer));
    }

    /// The refusals of `name_contains` and where they come among the others: the parse of the
    /// query first, then a log that is not running (503), then the range, then the filters, and
    /// a log that still opens after them (503). Break: check the filters before the store, and
    /// the absent log answers 400.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn name_contains_is_refused_in_its_place() {
        let (_dir, router, _) = served();
        let long = format!("name_contains={}", "a".repeat(256));
        for (query, says) in [
            ("name_contains=", "name_contains takes part of a name"),
            (long.as_str(), "name_contains takes 255 characters at most"),
            ("name_contains=m%C3%BCnchen", "holds letters outside ASCII"),
            (
                "name_contains=a%20b",
                "holds a space or a control character",
            ),
            ("name_contains=a+b", "holds a space or a control character"),
            (
                "name_contains=a&name_contains=b",
                "each parameter of the query log comes once",
            ),
            ("from=2&to=1&name_contains=", "is after 1"),
        ] {
            let (status, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], "/problems/bad-request", "{query}: {body}");
            assert!(
                refused["detail"].as_str().unwrap().contains(says),
                "{query}: {body}"
            );
        }

        // No log running: 503 comes before the filter is read.
        let (_dir, mut state, _, _) = crate::testing::served();
        state.queries = None;
        let router = crate::testing::router(state, crate::Door::Socket);
        let (status, body) = call(&router, get("/api/queries?name_contains=")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/unavailable", "{body}");

        // A log that still opens: the filter is read first, so its 400 comes, and a good
        // filter gets the 503 of the open.
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        for (query, status, kind) in [
            (
                "name_contains=",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            (
                "name_contains=ads",
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/query-log-starting",
            ),
        ] {
            let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(answered, status, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], kind, "{query}: {body}");
        }
        // With both places held, the 429 comes before the 503 of the open, and a filter that
        // does not read still gets its 400.
        let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
            std::sync::Arc::clone(&scanning)
                .try_acquire_owned()
                .unwrap()
        });
        for (query, status, kind) in [
            (
                "name_contains=ads",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
            (
                "name_contains=",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            (
                "qtype=AAAA",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
            (
                "qtype=AAAAA",
                StatusCode::BAD_REQUEST,
                "/problems/bad-request",
            ),
            // A read that takes no place does not wait for one: no filter. A `name` alone takes
            // one now, since no index holds the name.
            (
                "",
                StatusCode::SERVICE_UNAVAILABLE,
                "/problems/query-log-starting",
            ),
            (
                "name=ads.example",
                StatusCode::TOO_MANY_REQUESTS,
                "/problems/busy",
            ),
        ] {
            let (answered, body) = call(&router, get(&format!("/api/queries?{query}"))).await;
            assert_eq!(answered, status, "{query}: {body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], kind, "{query}: {body}");
        }
        drop(held);
        gate.release();
        drop((telemetry, writer));
    }

    /// Which reads of `GET /api/queries` take a place, by the table of `Filter::scans`. With
    /// both places held, each read that scans waits `SCANNING_WAIT` and answers 429 `busy` with
    /// `Retry-After: 1`. Each read that takes no place answers 200 meanwhile: nothing frees a
    /// place, so it took none and waited for none. No index holds a name or a client, so `name`
    /// alone and `client` alone take a place too. Breaks: give `qtype` no place, judge `client`
    /// alone by an index that is gone, judge a
    /// `before` as the first page or an `after` by its filter alone, read `from`
    /// or `to` as no range, or refuse at once, and a row fails.
    #[tokio::test]
    async fn which_reads_take_a_place() {
        let (_dir, state, _, _) = crate::testing::served();
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let held = [(); crate::SCANNING_AT_ONCE].map(|()| {
            std::sync::Arc::clone(&scanning)
                .try_acquire_owned()
                .unwrap()
        });
        let scans = [
            "name=two.example",
            "client=192.0.2.10",
            "client=192.0.2.10&order=asc",
            "qtype=AAAA",
            "rcode=SERVFAIL",
            "failure=true",
            "source=blocked",
            "policy=bypassed",
            "group=kids",
            "client_name=laptop",
            "name_contains=two",
            "name=example&subtree=true",
            "name=two.example&client=192.0.2.10",
            "client=192.0.2.10&qtype=A",
            "sort=duration",
            "sort=duration&client=192.0.2.10",
            "sort=duration&order=asc&name=two.example",
            "after=v1.0&qtype=AAAA",
            "after=v1.0&name=absent.example",
            "after=v1.0&client=198.51.100.1",
            "after=v1.0&from=1",
            "after=v1.0&to=5",
            "after=v1.1099511627776&rcode=SERVFAIL",
            // A `before` with a ceiling below every row, made by hand, one far above them, and one
            // as a walk makes it. Each takes a place, whatever its filter.
            "before=v1.9223372036854775807.9223372036854775807.0",
            "before=v1.2000.2.9223372036854775807",
            "before=v1.2000.2.2&client=192.0.2.10",
        ];
        let waiting: Vec<_> = scans
            .iter()
            .map(|query| {
                let router = router.clone();
                let request = get(&format!("/api/queries?{query}"));
                tokio::spawn(async move {
                    let started = tokio::time::Instant::now();
                    let response = router.oneshot(request).await.unwrap();
                    (response, started.elapsed())
                })
            })
            .collect();
        for query in [
            "",
            "from=1500&to=2500",
            "after=v1.0",
            "after=v1.0&from=0",
            "after=v1.1099511627776",
            "after=v1.0&sort=duration&order=asc",
        ] {
            let path = format!("/api/queries?{query}");
            tokio::time::timeout(LOG_OUTER, page_of(&router, &path))
                .await
                .expect("a read with no place answers at once");
        }
        for (query, waiting) in scans.iter().zip(waiting) {
            let (response, waited) = tokio::time::timeout(LOG_OUTER, waiting)
                .await
                .expect("each read answers within its wait")
                .unwrap();
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS, "{query}");
            assert!(waited >= crate::SCANNING_WAIT, "{query}: {waited:?}");
            assert_eq!(response.headers()[header::RETRY_AFTER], "1", "{query}");
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let refused: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(refused["type"], "/problems/busy", "{query}");
            assert_eq!(
                refused["detail"],
                "2 reads of the query log that its indexes do not answer alone run at once, and \
                 this read got no place within 1 second. Try again in a second",
                "{query}"
            );
        }
        drop(held);
        assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
    }

    /// Counts, on this thread, the lines of the route that say a read waits for a place. A test
    /// on the runtime of one thread sees each such line of its handlers, written as the read
    /// joins the queue of the places.
    fn waits_seen() -> (
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tracing::subscriber::DefaultGuard,
    ) {
        use tracing_subscriber::layer::SubscriberExt as _;
        struct Waits(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        struct Message(bool);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 |= field.name() == "message"
                    && format!("{value:?}") == "a read of the query log waits for a place";
            }
        }
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Waits {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let mut message = Message(false);
                event.record(&mut message);
                if message.0 {
                    self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        // The second dispatcher of `capture`, so a callsite met first on another thread is
        // still asked.
        drop(crate::testing::capture());
        let seen = std::sync::Arc::default();
        let subscriber = tracing_subscriber::registry().with(Waits(std::sync::Arc::clone(&seen)));
        (seen, tracing::subscriber::set_default(subscriber))
    }

    /// Wait until `seen` reaches `count`, up to `LOG_OUTER`.
    async fn reached(seen: &std::sync::atomic::AtomicUsize, count: usize) {
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while seen.load(std::sync::atomic::Ordering::SeqCst) < count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{count} reads never waited"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The reads that wait for a place get one in the order that they came, as places are freed one
    /// at a time: an older waiter, then a page, then the count of new rows of the same filter. Each
    /// is in the queue before a place is freed, and two places held by the test between them show
    /// the order. A read that gave up left the queue and took no place, and every place comes back.
    /// Breaks: refuse at once where no place is free, and the older read answers 429. Give `qtype`
    /// no place, as an earlier change did, and the first read answers 200.
    #[tokio::test]
    async fn a_read_waits_its_turn_for_a_place() {
        let (waits, _seen) = waits_seen();
        let (_dir, state, _, _) = crate::testing::served();
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let one = std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap();
        let two = std::sync::Arc::clone(&scanning)
            .try_acquire_owned()
            .unwrap();

        let gave_up = call(&router, get("/api/queries?qtype=AAAA"));
        let (status, _) = tokio::time::timeout(LOG_OUTER, gave_up)
            .await
            .expect("the read answers within its wait");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(waits.load(std::sync::atomic::Ordering::SeqCst), 1);

        let read = |path: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, get(path)).await.0 })
        };
        // A place of the test, in the queue: polled once, it waits.
        let queued = || Box::pin(std::sync::Arc::clone(&scanning).acquire_owned());
        let zero = std::time::Duration::ZERO;
        let older = read("/api/queries?rcode=SERVFAIL");
        reached(&waits, 2).await;
        let mut between = queued();
        let polled = tokio::time::timeout(zero, between.as_mut()).await;
        assert!(polled.is_err(), "a place was free");
        let page = read("/api/queries?qtype=AAAA&limit=1");
        reached(&waits, 3).await;
        let mut last = queued();
        let polled = tokio::time::timeout(zero, last.as_mut()).await;
        assert!(polled.is_err(), "a place was free");
        let count = read("/api/queries?qtype=AAAA&after=v1.0");
        reached(&waits, 4).await;

        drop(one);
        let between = tokio::time::timeout(LOG_OUTER, between)
            .await
            .expect("the older read ends, and its place comes to the test")
            .unwrap();
        assert_eq!(older.await.unwrap(), StatusCode::OK);
        assert!(
            !page.is_finished(),
            "the page went before the place of the test"
        );
        drop(between);
        let last = tokio::time::timeout(LOG_OUTER, last)
            .await
            .expect("the page ends, and its place comes to the test")
            .unwrap();
        assert_eq!(page.await.unwrap(), StatusCode::OK);
        assert!(
            !count.is_finished(),
            "the count went before the place of the test"
        );
        drop(last);
        let counted = tokio::time::timeout(LOG_OUTER, count).await;
        assert_eq!(counted.expect("the count answers").unwrap(), StatusCode::OK);
        assert_eq!(scanning.available_permits(), 1);
        drop(two);
        assert_eq!(scanning.available_permits(), crate::SCANNING_AT_ONCE);
    }

    /// Two reads that scan hold both places while they read, on real readers that wait at the gate
    /// of the reader: one with a filter that once took no place, and one with `name_contains`. A
    /// third waits and is refused. A caller that goes away keeps its place until its read ends: the
    /// blocking read is not stopped. Breaks: drop the place before the read, and a place is free
    /// while the gate holds; give `qtype` no place, and the third read answers.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn reads_hold_their_places_while_they_read() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        let scanning = std::sync::Arc::clone(&state.scanning);
        let router = crate::testing::router(state, crate::Door::Socket);
        let gate = std::sync::Arc::new(
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::Reader).unwrap(),
        );

        let read = |path: &'static str| {
            let router = router.clone();
            tokio::spawn(async move { call(&router, get(path)).await })
        };
        let typed = read("/api/queries?qtype=AAAA");
        let named = read("/api/queries?name_contains=ads");
        // The wait of the gate blocks, so it runs off the thread that runs the handlers.
        let reached = tokio::task::spawn_blocking({
            let gate = std::sync::Arc::clone(&gate);
            move || gate.reached(LOG_OUTER)
        });
        assert!(reached.await.unwrap(), "no read reached the gate");
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while scanning.available_permits() > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a read took no place"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let third = call(&router, get("/api/queries?rcode=SERVFAIL"));
        let (status, body) = tokio::time::timeout(LOG_OUTER, third)
            .await
            .expect("the third read answers within its wait");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

        typed.abort();
        assert!(typed.await.unwrap_err().is_cancelled());
        assert_eq!(scanning.available_permits(), 0);

        // The last holder of the gate lets both reads go on.
        drop(gate);
        let (status, body) = tokio::time::timeout(LOG_OUTER, named)
            .await
            .expect("the read answers")
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
        let deadline = tokio::time::Instant::now() + LOG_OUTER;
        while scanning.available_permits() < crate::SCANNING_AT_ONCE {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the place never came back"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        drop((telemetry, writer));
    }

    /// A redaction asked while the log opens clears nothing: the rows of the start keep their
    /// names once it is open. Break: a route that waits on the queue, which answers after the
    /// open and clears the names.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_redaction_while_the_log_opens_clears_nothing() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        for at in [1_000, 2_000] {
            telemetry
                .log
                .record(query_log::testing::row(query_log::QueryFacts {
                    name: Some(query_log::testing::name("www.example.com.")),
                    ..query_log::testing::facts(at, 1, 0, query_log::Source::Forwarded)
                }));
        }
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, redaction()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/query-log-starting", "{body}");
        gate.release();
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        wait_for_rows(&router, 2).await;
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert!(
            rows.iter().all(|row| row["name"] == "www.example.com."),
            "{body}"
        );
        drop((telemetry, writer));
    }

    /// A redaction with too little room for what it can write answers 507 `no-room`, with both
    /// figures in its detail and no path of a file, and clears nothing. With room, the
    /// same redaction clears. Break: answer the refusal through `Problem::query_log`, and the
    /// status is 500.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_redaction_without_room_answers_no_room() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        telemetry
            .log
            .record(query_log::testing::row(query_log::QueryFacts {
                name: Some(query_log::testing::name("www.example.com.")),
                ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
            }));
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 1).await;
        {
            let _room =
                query_log::gate::Room::report(root.path(), query_log::gate::Reported::Free(1))
                    .unwrap();
            let (status, body) = call(&router, redaction()).await;
            assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
            let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(refused["type"], "/problems/no-room", "{body}");
            let detail = refused["detail"].as_str().unwrap();
            assert!(detail.contains("where 1 are free"), "{detail}");
            assert!(detail.contains("Nothing was cleared"), "{detail}");
            assert!(
                !detail.contains(&root.path().display().to_string()),
                "{detail}"
            );
            assert_eq!(
                telemetry.store.carrying(query_log::Column::Name).unwrap(),
                1
            );
        }
        let (status, body) = call(&router, redaction()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        drop((telemetry, writer));
    }

    /// A redaction of `client` before the log has read the privacy settings answers 503
    /// `privacy-not-read`, and the row of an earlier run keeps its client; after the first reload
    /// the same redaction clears that row. The document declares the type on the 503 of the
    /// route. Breaks: answer the refusal through `Problem::query_log`, and the status is 500.
    /// Leave out both checks of the store, and the first redaction clears the row. Leave the type
    /// out of the declaration, and the document does not name it.
    #[tokio::test]
    async fn a_redaction_of_clients_before_the_privacy_settings_answers_privacy_not_read() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        // A row with a client from an earlier run, which the next run finds waiting.
        {
            let earlier =
                query_log::TelemetryStore::open(root.path(), query_log::Retention::default())
                    .unwrap();
            earlier.store.reload(
                query_log::Retention::default(),
                query_log::Privacy::STORE_ALL,
            );
            earlier
                .log
                .record(query_log::testing::row(query_log::QueryFacts {
                    client: Some(std::net::IpAddr::from([192, 0, 2, 1])),
                    ..query_log::testing::facts(1_000, 1, 0, query_log::Source::Forwarded)
                }));
            let began = std::time::Instant::now();
            while earlier.store.carrying(query_log::Column::Client).unwrap() < 1 {
                assert!(began.elapsed() < LOG_OUTER, "the row was never written");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
        let telemetry =
            query_log::TelemetryStore::start(root.path(), query_log::Retention::default());
        state.queries = Some(std::sync::Arc::new(telemetry.store.clone()));
        state.query_log = Some(telemetry.log.clone());
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        let router = crate::testing::router(state, crate::Door::Socket);
        let clients = || {
            signed()
                .method("POST")
                .uri("/api/queries/redact")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"column":"client"}"#))
                .unwrap()
        };

        let (status, body) = call(&router, clients()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let refused: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(refused["type"], "/problems/privacy-not-read", "{body}");
        let detail = refused["detail"].as_str().unwrap();
        assert!(detail.contains("Nothing was cleared"), "{detail}");
        assert!(detail.contains("report this"), "{detail}");
        assert_eq!(
            telemetry.store.carrying(query_log::Column::Client).unwrap(),
            1
        );

        telemetry.store.reload(
            query_log::Retention::default(),
            query_log::Privacy::STORE_ALL,
        );
        let (status, body) = call(&router, clients()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let cleared: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(cleared["rows"], 1, "{body}");

        let (_, body) = call(&router, get("/api/openapi.json")).await;
        let document: serde_json::Value = serde_json::from_str(&body).unwrap();
        let declared =
            document["paths"]["/api/queries/redact"]["post"]["responses"]["503"]["description"]
                .as_str()
                .unwrap_or_default();
        assert!(declared.contains("`privacy-not-read`"), "{declared}");
        drop((telemetry, writer));
    }

    /// After an open that failed, each route of the query log answers the 503 of a log that is
    /// not running, and not a 500. The control is the same routes on a log that opened. Break:
    /// `Off` answered as `storage`, and 500.
    #[tokio::test]
    async fn the_query_log_routes_answer_unavailable_after_a_failed_open() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let opened = crate::testing::router(state.clone(), crate::Door::Socket);
        for (status, _) in log_answers(&opened).await {
            assert_eq!(status, StatusCode::OK);
        }

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(query_log::FILE),
            b"not a database, not at all",
        )
        .unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert_eq!(
            settled(&telemetry.store).await,
            query_log::Lifecycle::Failed
        );
        let router = crate::testing::router(state, crate::Door::Socket);
        for (status, kind) in log_answers(&router).await {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(kind, "/problems/unavailable");
        }
        drop((telemetry, writer));
    }

    /// The health report names the state of the query log, in each of its three states: `opening`
    /// behind a gate, `ready` once it is open, `off` after an open that failed and with no log
    /// at all. Break: `Failed` mapped to `ready`, or `Opening` to `off`.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn the_health_report_says_the_state_of_the_query_log() {
        async fn said(state: &ApiState) -> String {
            let router = crate::testing::router(state.clone(), crate::Door::Socket);
            let (status, body) = call(&router, get("/api/health")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let report: serde_json::Value = serde_json::from_str(&body).unwrap();
            report["query_log"].as_str().expect("query_log").to_owned()
        }
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        // The log of the test server is open.
        assert_eq!(said(&state).await, "ready");

        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        assert_eq!(said(&state).await, "opening");
        gate.release();
        assert_eq!(settled(&telemetry.store).await, query_log::Lifecycle::Ready);
        assert_eq!(said(&state).await, "ready");
        drop(telemetry);

        let broken = tempfile::tempdir().unwrap();
        std::fs::write(
            broken.path().join(query_log::FILE),
            b"not a database, not at all",
        )
        .unwrap();
        let failed = with_started_log(&mut state, broken.path());
        assert_eq!(settled(&failed.store).await, query_log::Lifecycle::Failed);
        assert_eq!(said(&state).await, "off");

        state.queries = None;
        assert_eq!(said(&state).await, "off");
        drop((failed, writer));
    }

    /// Turning the names off while the log opens still says that the log may carry them, with
    /// no count: the count is not known, which is not zero. Break: `Starting` counted as zero,
    /// and the row is missing.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn turning_names_off_while_the_log_opens_reports_an_unknown_count() {
        let (_dir, mut state, _manager, _, writer) =
            crate::testing::served_with_writer(Role::Admin);
        let root = tempfile::tempdir().unwrap();
        let gate =
            query_log::gate::Gate::hold(root.path(), query_log::gate::Point::BeforeOpen).unwrap();
        let telemetry = with_started_log(&mut state, root.path());
        assert!(gate.reached(LOG_OUTER));
        let router = crate::testing::router(state, crate::Door::Socket);

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still.len(), 1, "{body}");
        assert_eq!(still[0]["column"], "name");
        assert!(still[0].get("rows").is_none(), "{body}");
        gate.release();
        drop((telemetry, writer));
    }

    /// Turning a privacy setting off says how many rows still carry the value, and
    /// how to clear them. The setting alone does not erase the past.
    #[tokio::test]
    async fn turning_a_setting_off_says_what_is_still_there() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still.len(), 1, "{body}");
        assert_eq!(still[0]["column"], "name");
        assert_eq!(still[0]["rows"], 2);
        assert!(
            still[0]["clear_with"]
                .as_str()
                .unwrap_or_default()
                .contains("redact"),
            "{body}"
        );

        // A change that turns nothing off says nothing.
        let (_, body) = call(&router, patch(r#"{"max_retries":4}"#)).await;
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(applied.get("still_stored").is_none(), "{body}");
        drop(writer);
    }

    /// A redaction clears the column in the rows already written, keeps the rows,
    /// and says how many changed.
    #[tokio::test]
    async fn a_redaction_clears_the_old_rows() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let ask = |body: &str| {
            signed()
                .method("POST")
                .uri("/api/queries/redact")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        };

        let (status, body) = call(&router, ask(r#"{"column":"name"}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let done: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(done["column"], "name");
        assert_eq!(done["rows"], 2);
        assert_eq!(done["still_carried"], 0);

        // The rows are still there, without the name, and the client is untouched:
        // the two are separate decisions.
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        assert!(rows.iter().all(|row| row.get("name").is_none()), "{body}");
        assert!(
            rows.iter().all(|row| row["client"] == "192.0.2.7"),
            "{body}"
        );
        assert!(
            rows.iter().all(|row| row["client_name"] == "kids-tablet"),
            "{body}"
        );
        assert!(rows.iter().all(|row| row["via"] == "10.0.0.5"), "{body}");
        drop(writer);
    }

    /// An operator clears a column, because the log is theirs to manage. Asking for the
    /// client clears the address and the client name, which are one fact in two columns.
    #[tokio::test]
    async fn an_operator_can_clear_the_client_column() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Operator);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"client"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let done: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(done["column"], "client");
        assert_eq!(done["rows"], 2);

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.get("client").is_none()), "{body}");
        // Both columns of the one fact, because a row that kept `kids-tablet` still says
        // which machine asked.
        assert!(rows.iter().all(|row| row.get("via").is_none()), "{body}");
        assert!(
            rows.iter().all(|row| row.get("client_name").is_none()),
            "{body}"
        );
        assert!(
            rows.iter().all(|row| row.get("client_group").is_none()),
            "{body}"
        );
        // The name is a separate decision and it is still there.
        assert!(rows.iter().all(|row| row["name"].is_string()), "{body}");
        drop(writer);
    }

    /// The upstream of a forwarded row comes back in its `Query`, and `name` covers it: turning
    /// names off counts a row that holds an upstream alone as still carrying a name, and the
    /// redaction of `name` clears it. Breaks: leave the upstream out of `carrying`, and the count
    /// is 2. Leave it out of the redaction, and the row keeps it.
    #[tokio::test]
    async fn the_upstream_comes_back_and_the_name_covers_it() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        // A third row with an upstream and no name, which only the upstream makes a row that
        // carries a name.
        state
            .query_log
            .as_ref()
            .expect("a query log")
            .record(query_log::testing::row(query_log::QueryFacts {
                upstream: Some(query_log::testing::upstream("192.0.2.54:53")),
                ..query_log::testing::facts(3_000, 1, 0, query_log::Source::Forwarded)
            }));
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 3).await;

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        let upstream_of = |name: &str| {
            rows.iter()
                .find(|row| row["name"] == name)
                .and_then(|row| row.get("upstream").cloned())
        };
        assert_eq!(
            upstream_of("two.example."),
            Some(serde_json::json!("192.0.2.53:53"))
        );
        assert_eq!(upstream_of("one.example."), None, "{body}");

        let (status, body) = call(&router, patch(r#"{"store_names":false}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let still = applied["still_stored"].as_array().expect("a list");
        assert_eq!(still[0]["column"], "name");
        assert_eq!(still[0]["rows"], 3, "{body}");

        let redact = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap();
        let (status, body) = call(&router, redact).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 3, "{body}");
        assert!(
            rows.iter().all(|row| row.get("upstream").is_none()),
            "{body}"
        );
        drop(writer);
    }

    /// Keeping is the default: turning a setting off says what is still there and
    /// changes nothing about the rows.
    #[tokio::test]
    async fn keeping_is_what_happens_without_a_redaction() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        call(&router, patch(r#"{"store_names":false}"#)).await;

        let (_, body) = call(&router, get("/api/queries")).await;
        let answered: serde_json::Value = serde_json::from_str(&body).unwrap();
        let rows = answered["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 2, "{body}");
        assert!(
            rows.iter().all(|row| row["name"].is_string()),
            "turning the setting off erased the past: {body}"
        );
        drop(writer);
    }

    /// An hour counted with `store_names` off holds blocks and no names, so the list of the most
    /// blocked says `exact: false` and puts those blocks in `other`. The hour comes after
    /// `names_since`, so `names_missing` says it too.
    #[tokio::test]
    async fn top_blocked_is_not_exact_after_an_hour_counted_with_names_off() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;
        // The hour of the fixture is folded with its names, as the writer's own pass does.
        {
            let (store, log) = (store.clone(), log.clone());
            tokio::task::spawn_blocking(move || store.fold_now(&log))
                .await
                .unwrap()
                .unwrap();
        }

        call(&router, patch(r#"{"store_names":false}"#)).await;
        // A new hour, after the hour of the fixture.
        log.record(query_log::testing::row(query_log::testing::facts(
            3_600_000 + 1,
            1,
            0,
            query_log::Source::Blocked,
        )));
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(blocked["exact"], false, "{body}");
        assert_eq!(
            blocked["names"],
            serde_json::json!([
                {"key": "one.example.", "blocked": 1},
                {"key": "other", "blocked": 1}
            ]),
            "{body}"
        );
        assert_eq!(blocked["names_missing"], true, "{body}");
        drop(writer);
    }

    /// A column this build does not know is refused, and a viewer cannot clear
    /// anything.
    #[tokio::test]
    async fn a_redaction_is_checked_and_needs_a_role_that_writes() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let router = crate::testing::router(state, crate::Door::Socket);

        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"qtype"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        drop(writer);

        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        let request = signed()
            .method("POST")
            .uri("/api/queries/redact")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"column":"name"}"#))
            .unwrap();
        let (status, body) = call(&router, request).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        drop(writer);
    }

    /// The stats endpoints answer from the buckets, and a range that holds nothing
    /// or a list nobody keeps is refused.
    #[tokio::test]
    async fn the_stats_answer_from_the_buckets() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;

        // The folding is on a five-minute timer, and a test asks for it now. A pass
        // that finds nothing is not a failure: the writer's own first pass may have
        // folded these rows already.
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        // The rows of the fixture are of the first hour of 1970, so the range names it.
        let (status, body) = call(&router, get("/api/stats/hourly?from=0&to=3600000")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hours = hours.as_array().expect("hours");
        assert_eq!(hours.len(), 1, "{body}");
        assert_eq!(hours[0]["queries"], 2);
        // One of the two fixture rows is a blocked one, so the bucket counts it.
        assert_eq!(hours[0]["blocked"], 1);

        // Both rows of the fixture took 0 µs, so every figure is the band under 100 µs. The
        // hour is of 1970, so nothing is counting, and the band has its upper edge.
        let (status, body) = call(&router, get("/api/stats/latency")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let band = serde_json::json!({"from_us": 0, "to_us": 100});
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({
                "answers": 2,
                "queries": 2,
                "since": 0,
                "counting": false,
                "behind": false,
                "p50": band,
                "p95": band,
                "p99": band,
            }),
            "{body}"
        );
        // A range before every hour has no figure and no `since`.
        let (status, body) =
            call(&router, get("/api/stats/latency?from=-7200000&to=-3600000")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"answers": 0, "queries": 0, "counting": false, "behind": false}),
            "{body}"
        );

        // The names reach back to the hour of the fixture, the first hour of 1970, which is 0.
        let (status, body) = call(&router, get("/api/stats/top?kind=domains")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let top: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(top["names_since"], 0, "{body}");
        assert_eq!(top["names_missing"], false, "{body}");
        let ranked = top["ranks"].as_array().expect("a list");
        assert_eq!(ranked.len(), 2, "{body}");
        assert_eq!(
            ranked
                .iter()
                .map(|rank| rank["queries"].as_u64().unwrap_or(0))
                .sum::<u64>(),
            2
        );

        // The blocked row of the fixture is the one blocked name, and the answer is exact.
        let (status, body) = call(&router, get("/api/stats/top-blocked")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            blocked,
            serde_json::json!({
                "names": [{"key": "one.example.", "blocked": 1}],
                "exact": true,
                "names_since": 0,
                "names_missing": false
            }),
            "{body}"
        );
        // A range that holds no hour names nothing, and `names_since` is left out, not `null`.
        // Break: drop `skip_serializing_if` from either answer.
        for (path, empty) in [
            (
                "/api/stats/top?kind=clients&from=1&to=2",
                serde_json::json!({"ranks": [], "names_missing": false}),
            ),
            (
                "/api/stats/top-blocked?from=1&to=2",
                serde_json::json!({"names": [], "exact": true, "names_missing": false}),
            ),
        ] {
            let (status, body) = call(&router, get(path)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(answer, empty, "{path}: {body}");
        }
        let (status, body) = call(&router, get("/api/stats/top-blocked?limit=abc")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("\"status\":400"), "{body}");
        // A limit of 0 lists no name, and the one blocked question is in `other`.
        let (status, body) = call(&router, get("/api/stats/top-blocked?limit=0")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let blocked: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            blocked["names"],
            serde_json::json!([{"key": "other", "blocked": 1}]),
            "{body}"
        );
        let (status, body) = call(&router, get("/api/stats/top-blocked?from=2000&to=1000")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let (status, body) = call(&router, get("/api/stats/top?kind=nothing")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = call(&router, get("/api/stats/hourly?from=2000&to=1000")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        drop(writer);
    }

    /// Both top lists are an object whose list is required and whose `names_since` is not, and
    /// is never `null`. Break: drop `nullable = false` from either field.
    #[test]
    fn the_top_lists_are_objects_whose_names_since_can_be_absent() {
        use utoipa::PartialSchema as _;
        for (schema, list) in [
            (serde_json::to_value(TopList::schema()).unwrap(), "ranks"),
            (serde_json::to_value(TopBlocked::schema()).unwrap(), "names"),
        ] {
            let required = schema["required"].as_array().unwrap();
            assert!(required.contains(&serde_json::json!(list)), "{schema}");
            assert!(
                !required.contains(&serde_json::json!("names_since")),
                "{schema}"
            );
            let property = &schema["properties"]["names_since"];
            assert_eq!(property["type"], "integer", "{schema}");
            assert!(!property.to_string().contains("null"), "{property}");
        }
    }

    /// `names_missing` of a top list and of the most blocked names is always in the answer, a
    /// boolean. Break: make it optional in either.
    #[test]
    fn the_top_lists_say_always_whether_names_are_missing() {
        use utoipa::PartialSchema as _;
        for schema in [TopList::schema(), TopBlocked::schema()] {
            let schema = serde_json::to_value(schema).unwrap();
            let required = schema["required"].as_array().unwrap();
            assert!(
                required.contains(&serde_json::json!("names_missing")),
                "{schema}"
            );
            assert_eq!(
                schema["properties"]["names_missing"]["type"], "boolean",
                "{schema}"
            );
        }
    }

    /// The hour that holds now is in the answer from the rows, before any fold, and `counting`
    /// says so, in `GET /api/stats/hourly` and in `GET /api/stats/latency`. The writer folds at its
    /// first pass and then every five minutes, so the rows come after its first pass, and no fold
    /// reaches them during the test. Break: answer no live hour, and the hour is absent.
    #[tokio::test]
    async fn the_hour_that_holds_now_is_counting() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;
        tokio::time::sleep(query_log::BATCH_WAIT * 2).await;
        let now = now_seconds().saturating_mul(1000);
        for _ in 0..3 {
            log.record(query_log::testing::row(query_log::testing::facts(
                now,
                1,
                0,
                query_log::Source::Forwarded,
            )));
        }
        wait_for_rows(&router, 5).await;

        let (status, body) = call(&router, get("/api/stats/hourly")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // An hour that ended between the rows and the read is no longer the hour of now, and a fold
        // of it reads as a bucket. That proves nothing either way.
        if now_seconds().saturating_mul(1000) / HOUR_MS != now / HOUR_MS {
            return;
        }
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hour = now / HOUR_MS * HOUR_MS;
        let held = hours
            .as_array()
            .expect("hours")
            .iter()
            .find(|held| held["hour"] == hour)
            .unwrap_or_else(|| panic!("no hour {hour}: {body}"));
        assert_eq!(held["queries"], 3, "{body}");
        assert_eq!(held["counting"], true, "{body}");
        assert_eq!(held["behind"], false, "{body}");

        // The figures of the hour come from the same rows, and say that it is counting.
        let (status, body) = call(
            &router,
            get(&format!("/api/stats/latency?from={hour}&to={hour}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let figures: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(figures["answers"], 3, "{body}");
        assert_eq!(figures["queries"], 3, "{body}");
        assert_eq!(figures["since"], hour, "{body}");
        assert_eq!(figures["counting"], true, "{body}");
        assert_eq!(figures["behind"], false, "{body}");
        assert_eq!(figures["p99"]["to_us"], 100, "{body}");
        drop(writer);
    }

    /// A purge reaches the count that the statistics share at once, over HTTP. The test waits until
    /// the writer's first fold took the two rows of the fixture, an hour of 1970, so the next fold
    /// is five minutes away. Then a blocked row of `secret.example.` from 192.0.2.7 in the hour of
    /// now. `top?kind=domains`, `top-blocked` and `top?kind=clients` list it, and the count in
    /// memory lists it from the rows. After a purge of `name`, the name reads are asked at once and
    /// list no name. After a purge of `client`, the clients list no address. Each read after a
    /// purge comes within `LIVE_EVERY` of the read that filled the count. Break: void the count
    /// neither in the writer nor in `QueryLog::redact`, and the name comes back from memory.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn a_purge_reaches_the_shared_count_of_the_statistics() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let log = state.query_log.clone().expect("a writer");
        let store = state.queries.clone().expect("a query log");
        let router = crate::testing::router(state, crate::Door::Socket);
        wait_for_rows(&router, 2).await;
        let read = |path: &'static str| {
            let router = router.clone();
            async move {
                let (status, body) = call(&router, get(path)).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                body
            }
        };
        let began = std::time::Instant::now();
        while read("/api/stats/hourly?from=0&to=0").await == "[]" {
            assert!(
                began.elapsed() < LOG_OUTER,
                "the first fold never took the rows of the fixture"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        log.record(query_log::testing::row(query_log::QueryFacts {
            name: Some(query_log::testing::name("secret.example.")),
            client: Some(std::net::IpAddr::from([192, 0, 2, 7])),
            ..query_log::testing::facts(
                now_seconds().saturating_mul(1000),
                1,
                0,
                query_log::Source::Blocked,
            )
        }));
        wait_for_rows(&router, 3).await;
        let purge = |column: &str| {
            signed()
                .method("POST")
                .uri("/api/queries/redact")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"column":"{column}","purge":true}}"#
                )))
                .unwrap()
        };
        for body in [
            read("/api/stats/top?kind=domains").await,
            read("/api/stats/top-blocked").await,
        ] {
            assert!(body.contains("secret.example."), "control: {body}");
        }
        let clients = read("/api/stats/top?kind=clients").await;
        assert!(clients.contains("192.0.2.7"), "control: {clients}");
        let warmed = std::time::Instant::now();
        assert!(
            store.counted_lists("secret.example.") && store.counted_lists("192.0.2.7"),
            "control: the count in memory lists the row"
        );

        let (status, body) = call(&router, purge("name")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (domains, blocked) = tokio::join!(
            read("/api/stats/top?kind=domains"),
            read("/api/stats/top-blocked")
        );
        assert!(
            warmed.elapsed() < query_log::LIVE_EVERY,
            "control: within the count"
        );
        assert!(!domains.contains("secret"), "{domains}");
        assert!(!blocked.contains("secret"), "{blocked}");

        let warmed = std::time::Instant::now();
        assert!(
            store.counted_lists("192.0.2.7"),
            "control: the count of the reads after the purge lists the client"
        );
        let (status, body) = call(&router, purge("client")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let clients = read("/api/stats/top?kind=clients").await;
        assert!(
            warmed.elapsed() < query_log::LIVE_EVERY,
            "control: within the count"
        );
        assert!(!clients.contains("192.0.2.7"), "{clients}");
        drop(writer);
    }

    /// A query of `GET /api/stats/top` or `GET /api/stats/hourly` that does not read is the problem
    /// document that its OpenAPI text names, not the plain text 400 of the extractor, and a caller
    /// with no credentials gets the 401 first. Break: take `Query<TopOf>` as it was, and the answer
    /// is `text/plain`. A second: `Query<Hours>` as it was, the same.
    #[tokio::test]
    async fn a_bad_query_of_top_is_a_problem() {
        let (_dir, router, _) = served();
        for path in [
            "/api/stats/top?limit=abc",
            "/api/stats/top?limit=-1",
            "/api/stats/top?from=x",
            "/api/stats/top?to=1.5",
            "/api/stats/top?limit=1&limit=2",
            "/api/stats/top?kind=domains&kind=clients",
            "/api/stats/hourly?from=x",
            "/api/stats/hourly?to=1.5",
            "/api/stats/hourly?from=1&from=2",
            "/api/stats/latency?from=x",
            "/api/stats/latency?to=1.5",
            "/api/stats/latency?to=1&to=2",
            "/api/stats/latency?from=2000&to=1000",
        ] {
            let response = router.clone().oneshot(get(path)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json",
                "{path}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            let problem: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem["type"], "/problems/bad-request", "{path}");
        }
        for path in [
            "/api/stats/top?limit=abc",
            "/api/stats/hourly?from=x",
            "/api/stats/latency?from=x",
        ] {
            let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(
                call(&router, bare).await.0,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }
    }

    /// The document puts each parameter where the route reads it: a parameter of the path is a
    /// placeholder of the path, and the rest are of the query. A route that takes its query as a
    /// `Result`, to answer a problem document, hides from the document where the parameters are,
    /// so its type names it. Break: leave `parameter_in` out of `TopOf`, and `kind` is a required
    /// parameter of a path that has no placeholder for it.
    #[test]
    fn every_parameter_of_a_path_is_a_placeholder_of_it() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let paths = document["paths"].as_object().unwrap();
        for (path, operations) in paths {
            for (method, operation) in operations.as_object().unwrap() {
                let Some(parameters) = operation["parameters"].as_array() else {
                    continue;
                };
                for parameter in parameters {
                    if parameter["in"] == "path" {
                        let name = parameter["name"].as_str().unwrap();
                        assert!(
                            path.contains(&format!("{{{name}}}")),
                            "{method} {path}: {parameter}"
                        );
                    }
                }
            }
        }
        for path in [
            "/api/stats/hourly",
            "/api/stats/top",
            "/api/stats/top-blocked",
            "/api/stats/latency",
        ] {
            for parameter in document["paths"][path]["get"]["parameters"]
                .as_array()
                .unwrap()
            {
                assert_eq!(parameter["in"], "query", "{path}: {parameter}");
                assert_eq!(parameter["required"], false, "{path}: {parameter}");
            }
        }
    }

    /// Each count of an hour that migration 15 added reaches the answer under its own name, from a
    /// folded hour. No two counts of the hour are the same number, the transports and the old
    /// counts included, so an answer that swaps two fields, or reads one column for another,
    /// fails.
    #[tokio::test]
    async fn an_hour_answers_its_devices_sources_failures_and_transports() {
        use query_log::Source;
        use tadoru_core::Transport;

        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);

        // An hour of its own, away from the two rows of the fixture.
        let hour = 5 * 3_600_000_i64;
        // (source, AA bit, code, how many). A REFUSED that the server wrote is `local` without
        // the AA bit and a failure. Seven SERVFAILs fail, so the failures are those and the one
        // REFUSED. A blocked REFUSED is not a failure, and an NXDOMAIN is not either.
        let kinds = [
            (Source::Local, true, 0, 1),
            (Source::Local, false, 5, 1),
            (Source::Forwarded, false, 0, 3),
            (Source::Recursed, false, 0, 4),
            (Source::Stale, false, 2, 5),
            (Source::Synthesized, false, 2, 2),
            (Source::Synthesized, false, 3, 4),
            (Source::Cache, false, 0, 49),
            (Source::Blocked, false, 5, 16),
        ];
        // 10 to 15 of the six, and 10 questions with no transport, so the sum of the transports
        // is less than the questions.
        let transports = [
            (Some(Transport::Udp), 10),
            (Some(Transport::Tcp), 11),
            (Some(Transport::Tls), 12),
            (Some(Transport::Https), 13),
            (Some(Transport::Quic), 14),
            (Some(Transport::Http3), 15),
            (None, 10),
        ]
        .into_iter()
        .flat_map(|(transport, many)| std::iter::repeat_n(transport, many));
        let rows = kinds
            .into_iter()
            .flat_map(|(source, aa, rcode, many)| std::iter::repeat_n((source, aa, rcode), many));
        let mut written = 0;
        for (at, ((source, aa, rcode), transport)) in (0..).zip(rows.zip(transports)) {
            // Ten questions of one named client from three addresses, which is one device, and
            // the rest of no name from eight addresses, which are eight.
            let (client_name, client) = if at < 10 {
                (Some(String::from("phone")), [192, 0, 2, 1 + at % 3])
            } else {
                (None, [198, 51, 100, 1 + at % 8])
            };
            log.record(query_log::testing::row(query_log::QueryFacts {
                client: Some(std::net::IpAddr::from(client)),
                client_name: (client_name).as_deref().map(query_log::testing::client),
                name: Some(query_log::testing::name("example.com.")),
                transport,
                authoritative: Some(aa),
                ..query_log::testing::facts(hour + i64::from(at), 1, rcode, source)
            }));
            written += 1;
        }
        assert_eq!(written, 85);
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={hour}&to={hour}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hours = hours.as_array().expect("hours");
        assert_eq!(hours.len(), 1, "{body}");
        let counted = &hours[0];
        let wanted = [
            ("queries", 85),
            ("devices", 9),
            ("authoritative", 1),
            ("local", 2),
            ("forwarded", 3),
            ("recursed", 4),
            ("stale", 5),
            ("synthesized", 6),
            ("failures", 8),
            // SERVFAIL alone, as before.
            ("failed", 7),
            ("cached", 49),
            ("blocked", 16),
        ];
        let transported = [
            ("udp", 10),
            ("tcp", 11),
            ("tls", 12),
            ("https", 13),
            ("quic", 14),
            ("h3", 15),
        ];
        // The fixture holds to what it claims: two fields that share a number hide a read of one
        // for the other.
        let mut numbers: Vec<u64> = wanted
            .iter()
            .chain(&transported)
            .map(|(_, want)| *want)
            .collect();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), wanted.len() + transported.len());
        for (field, want) in wanted {
            assert_eq!(counted[field], want, "{field}: {body}");
        }
        for (field, want) in transported {
            assert_eq!(
                counted["transports"][field], want,
                "transports.{field}: {body}"
            );
        }
        assert_eq!(
            counted["transports"].as_object().map(serde_json::Map::len),
            Some(6),
            "{body}"
        );
        drop(writer);
    }

    /// An hour that an older build counted has none of the counts of migration 15, and the answer
    /// leaves each of them out rather than writing a null or a 0, which a chart reads as nobody
    /// asking.
    #[test]
    fn an_hour_of_an_older_build_leaves_out_what_it_did_not_count() {
        let old = query_log::Hourly {
            hour: 3_600_000,
            queries: 4,
            blocked: 1,
            cached: 2,
            failed: 0,
            p50_us: 10,
            p95_us: 20,
            p99_us: 30,
            devices: None,
            breakdown: None,
            qtypes: None,
            rcodes: None,
            counting: false,
            behind: false,
        };
        let answered = serde_json::to_value(Hour::from(old.clone())).unwrap();
        let mut fields: Vec<&str> = answered
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "behind", "blocked", "cached", "counting", "failed", "hour", "p50_us", "p95_us",
                "p99_us", "queries"
            ],
            "{answered}"
        );
        assert_eq!(answered["queries"], 4);

        // A count of 0 is a count, and is written: only a count that nobody made is left out.
        let zero = query_log::Hourly {
            devices: Some(0),
            breakdown: Some(query_log::Breakdown::default()),
            ..old
        };
        let answered = serde_json::to_value(Hour::from(zero)).unwrap();
        assert_eq!(answered["devices"], 0, "{answered}");
        assert_eq!(answered["forwarded"], 0, "{answered}");
        assert_eq!(answered["transports"]["quic"], 0, "{answered}");
    }

    /// `counting` and `behind` of an hour and of the figures of a range come from the read as they
    /// are, and both are always in the answer, booleans. Break: answer `behind` from `counting`,
    /// and the counted hour reads `true`. A second: make `behind` optional in either schema.
    #[test]
    fn behind_tells_an_hour_that_answers_its_bucket() {
        use utoipa::PartialSchema as _;
        let hour = |counting: bool, behind: bool| query_log::Hourly {
            hour: 3_600_000,
            queries: 1,
            blocked: 0,
            cached: 0,
            failed: 0,
            p50_us: 0,
            p95_us: 0,
            p99_us: 0,
            devices: None,
            breakdown: None,
            qtypes: None,
            rcodes: None,
            counting,
            behind,
        };
        let latency = |counting: bool, behind: bool| query_log::Latency {
            answers: 0,
            queries: 0,
            since: None,
            counting,
            behind,
            p50: None,
            p95: None,
            p99: None,
        };
        for (counting, behind) in [(true, false), (true, true), (false, false)] {
            let answered = serde_json::to_value(Hour::from(hour(counting, behind))).unwrap();
            assert_eq!(
                (&answered["counting"], &answered["behind"]),
                (&serde_json::json!(counting), &serde_json::json!(behind)),
                "{answered}"
            );
            let answered = serde_json::to_value(Latency::from(latency(counting, behind))).unwrap();
            assert_eq!(
                (&answered["counting"], &answered["behind"]),
                (&serde_json::json!(counting), &serde_json::json!(behind)),
                "{answered}"
            );
        }
        for schema in [Hour::schema(), Latency::schema()] {
            let schema = serde_json::to_value(schema).unwrap();
            let required = schema["required"].as_array().unwrap();
            assert!(required.contains(&serde_json::json!("behind")), "{schema}");
            assert_eq!(
                schema["properties"]["behind"]["type"], "boolean",
                "{schema}"
            );
        }
    }

    /// The types and the codes of an hour are keyed by the names that `dns-proto` writes. The
    /// remainder, and every key that names nothing, such as a -1 or a number past the codes that a
    /// damaged file holds, are summed under `other`, so the counts still sum to the questions.
    /// Breaks: key by the number, and `A` reads `1`; give a bad key its own number, and `-1`
    /// stands beside `other`.
    #[test]
    fn the_types_and_codes_of_an_hour_are_named() {
        let tallied = |rows: &[(i64, u64)]| -> Vec<query_log::Tallied> {
            rows.iter()
                .map(|(key, queries)| query_log::Tallied {
                    key: *key,
                    queries: *queries,
                })
                .collect()
        };
        let types = named(
            &tallied(&[(1, 5), (28, 3), (65_280, 2), (-1, 2), (70_000, 1)]),
            type_name,
        );
        let want = |rows: &[(&str, u64)]| -> BTreeMap<String, u64> {
            rows.iter()
                .map(|(key, count)| ((*key).to_owned(), *count))
                .collect()
        };
        assert_eq!(
            types,
            want(&[("A", 5), ("AAAA", 3), ("TYPE65280", 2), ("other", 3)])
        );
        let codes = named(
            &tallied(&[(0, 4), (23, 1), (2, 6), (5_000, 2), (-1, 1)]),
            code_name,
        );
        assert_eq!(
            codes,
            want(&[
                ("NOERROR", 4),
                ("RCODE23", 1),
                ("SERVFAIL", 6),
                ("other", 3)
            ])
        );
    }

    /// A folded hour answers its types and codes by name, end to end. No two counts of the two
    /// maps are the same number, so a map that reads the other list fails. 40 types in another
    /// hour give 32 names and `other`, which sum to the questions. Breaks: read the codes into
    /// `qtypes`; `LIMIT 33` in the state, and 34 keys come.
    #[tokio::test]
    async fn an_hour_answers_its_types_and_codes_by_name() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        let hour = 7 * 3_600_000_i64;
        let types = [(1_u16, 8), (28, 4), (65_280, 3)];
        let codes = [(0_u16, 9), (2, 5), (23, 1)];
        let rows = types
            .iter()
            .flat_map(|(qtype, many)| std::iter::repeat_n(*qtype, *many))
            .zip(
                codes
                    .iter()
                    .flat_map(|(rcode, many)| std::iter::repeat_n(*rcode, *many)),
            );
        for (at, (qtype, rcode)) in (0..).zip(rows) {
            log.record(query_log::testing::row(query_log::testing::facts(
                hour + at,
                qtype,
                rcode,
                query_log::Source::Forwarded,
            )));
        }
        let wide = hour + 3_600_000;
        for qtype in 1..=40_u16 {
            for at in 0..(41 - qtype) {
                log.record(query_log::testing::row(query_log::testing::facts(
                    wide + i64::from(qtype) * 100 + i64::from(at),
                    qtype,
                    0,
                    query_log::Source::Forwarded,
                )));
            }
        }
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={hour}&to={wide}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let hours = hours.as_array().expect("hours");
        assert_eq!(hours.len(), 2, "{body}");
        assert_eq!(
            hours[0]["qtypes"],
            serde_json::json!({"A": 8, "AAAA": 4, "TYPE65280": 3}),
            "{body}"
        );
        assert_eq!(
            hours[0]["rcodes"],
            serde_json::json!({"NOERROR": 9, "SERVFAIL": 5, "RCODE23": 1}),
            "{body}"
        );

        let listed = hours[1]["qtypes"].as_object().expect("the types");
        assert_eq!(listed.len(), 33, "{body}");
        // Types 33 to 40, 8 down to 1 each.
        assert_eq!(listed["other"], 36, "{body}");
        assert_eq!(listed["A"], 40, "{body}");
        assert_eq!(
            listed
                .values()
                .filter_map(serde_json::Value::as_u64)
                .sum::<u64>(),
            hours[1]["queries"].as_u64().unwrap_or_default(),
            "{body}"
        );
        drop(writer);
    }

    /// One answer of `GET /api/stats/hourly` covers 744 hours at most. Both ends are inside, so
    /// the bound counts the starts of an hour that the range holds: from the start of an hour to
    /// 743 hours later is 744 buckets and is read whole, and to 744 hours later is 745 and is
    /// refused with `range-too-long` and words that name the limit. A start one millisecond after
    /// the hour holds 744 starts up to 744 hours later, and is read. Breaks: bound the time
    /// between the ends, as the first version did, and 745 buckets come; leave out the `+ 1` of
    /// the count, and the same.
    #[tokio::test]
    async fn an_hourly_range_holds_744_hours_at_most() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        let hour = 3_600_000_i64;
        // Hours of the future, which no prune of the rows reaches, one row in each of 745.
        let start = (now_seconds().saturating_mul(1000) / hour + 1000) * hour;
        for at in 0..=744 {
            log.record(query_log::testing::row(query_log::testing::facts(
                start + at * hour,
                1,
                0,
                query_log::Source::Forwarded,
            )));
        }
        tokio::task::spawn_blocking(move || while store.fold_now(&log).unwrap().more {})
            .await
            .unwrap();

        let read = |from: i64, to: i64| {
            let router = router.clone();
            async move {
                let (status, body) = call(
                    &router,
                    get(&format!("/api/stats/hourly?from={from}&to={to}")),
                )
                .await;
                let value: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                (status, value, body)
            }
        };
        let (status, hours, body) = read(start, start + 743 * hour).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(hours.as_array().map(Vec::len), Some(744));

        let (status, problem, body) = read(start, start + 744 * hour).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(problem["type"], "/problems/range-too-long", "{body}");
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(detail.contains("744 hours (31 days) at most"), "{body}");
        assert!(detail.contains("holds 745"), "{body}");

        let (status, hours, body) = read(start + 1, start + 744 * hour).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(hours.as_array().map(Vec::len), Some(744));
        drop(writer);
    }

    /// A long range is read in parts. The 400 of `range-too-long` names where the next part
    /// starts: the start of the hour after the hour of the `to` of the part before. The test
    /// gives a `to` that is off the hour (the first part ends 30 minutes into hour 743), asks for
    /// the second part where the detail says, and finds every hour from 0 to 800 once: none
    /// omitted, none twice. Breaks: a next part named an hour and a half after the start of hour 743
    /// (one hour after the `to`) leaves out hour 744; a next part named at the start of hour 743
    /// repeats it. Both fail.
    #[tokio::test]
    async fn the_parts_of_a_long_hourly_range_meet_without_a_gap_or_a_repeat() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        let hour = 3_600_000_i64;
        let half = hour / 2;
        let start = (now_seconds().saturating_mul(1000) / hour + 1000) * hour;
        for at in 0..=800 {
            log.record(query_log::testing::row(query_log::testing::facts(
                start + at * hour,
                1,
                0,
                query_log::Source::Forwarded,
            )));
        }
        tokio::task::spawn_blocking(move || while store.fold_now(&log).unwrap().more {})
            .await
            .unwrap();
        let starts = |body: &str| -> Vec<i64> {
            let hours: serde_json::Value = serde_json::from_str(body).unwrap();
            hours
                .as_array()
                .expect("hours")
                .iter()
                .filter_map(|hour| hour["hour"].as_i64())
                .collect()
        };

        // The whole range ends off the hour, and is too long.
        let last = start + 800 * hour + half;
        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={start}&to={last}")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).unwrap();
        let detail = problem["detail"].as_str().unwrap_or_default();
        let first_to = start + 743 * hour + half;
        let next = start + 744 * hour;
        assert!(detail.contains("holds 801"), "{body}");
        assert!(
            detail.contains(&format!("start the next part at {next},")),
            "{body}"
        );
        // The first part, with a `to` that is off the hour, as a caller may choose it.
        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={start}&to={first_to}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut seen = starts(&body);
        assert_eq!(seen.len(), 744, "{body}");
        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={next}&to={last}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        seen.extend(starts(&body));
        let every: Vec<i64> = (0..=800).map(|at| start + at * hour).collect();
        assert_eq!(seen, every);
        drop(writer);
    }

    /// With no `from`, `GET /api/stats/hourly` answers the 744 hours that end with the hour of
    /// `to`: the hour 743 hours before it is in the answer, and the hours 744 and 746 hours before
    /// it are not, though their buckets are there. The test gives a fixed `to` that is not on the
    /// hour, so the clock crossing an hour cannot change the answer. Break: `from` 0 where it is
    /// left out, as before, and the read is refused for its length.
    #[tokio::test]
    async fn an_hourly_read_with_no_start_answers_the_last_31_days() {
        let (_dir, state, _manager, _, writer) = crate::testing::served_with_writer(Role::Admin);
        let store = state.queries.clone().expect("a query log");
        let log = state.query_log.clone().expect("a writer");
        let router = crate::testing::router(state, crate::Door::Socket);
        // Rows older than the 30 days that rows are kept by default, so the prune keeps them.
        store.reload(
            query_log::Retention {
                max_age: std::time::Duration::from_secs(400 * 24 * 60 * 60),
                ..query_log::Retention::default()
            },
            query_log::Privacy::STORE_ALL,
        );
        let hour = 3_600_000_i64;
        // A fixed `to` half an hour into an hour in the past, so the clock cannot move it.
        let now = now_seconds().saturating_mul(1000);
        let to = now - now.rem_euclid(hour) - 10 * hour + hour / 2;
        for (back, qtype) in [(1, 1), (743, 28), (744, 2), (746, 15)] {
            log.record(query_log::testing::row(query_log::testing::facts(
                to - back * hour,
                qtype,
                0,
                query_log::Source::Forwarded,
            )));
        }
        tokio::task::spawn_blocking(move || store.fold_now(&log))
            .await
            .unwrap()
            .unwrap();

        let floor = |at: i64| at - at.rem_euclid(hour);
        let (status, body) = call(&router, get(&format!("/api/stats/hourly?to={to}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let hours: serde_json::Value = serde_json::from_str(&body).unwrap();
        let starts: Vec<i64> = hours
            .as_array()
            .expect("hours")
            .iter()
            .filter_map(|hour| hour["hour"].as_i64())
            .collect();
        assert_eq!(starts, [floor(to - 743 * hour), floor(to - hour)], "{body}");

        let old = floor(to - 746 * hour);
        let (status, body) = call(
            &router,
            get(&format!("/api/stats/hourly?from={old}&to={old}")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains(&format!("\"hour\":{old}")), "{body}");
        drop(writer);
    }

    /// A viewer reads the stats, a stranger does not, and a server with no query log
    /// says so rather than answering an empty list.
    #[tokio::test]
    async fn the_stats_need_credentials_and_a_log() {
        let (_dir, state, _manager, _) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Socket);
        for path in [
            "/api/stats/hourly",
            "/api/stats/top",
            "/api/stats/top-blocked",
            "/api/stats/latency",
        ] {
            assert_eq!(call(&router, get(path)).await.0, StatusCode::OK, "{path}");
            let bare = Request::builder().uri(path).body(Body::empty()).unwrap();
            assert_eq!(
                call(&router, bare).await.0,
                StatusCode::UNAUTHORIZED,
                "{path}"
            );
        }

        let (_dir, mut state, _manager, _) = crate::testing::served();
        state.queries = None;
        let router = crate::testing::router(state, crate::Door::Socket);
        assert_eq!(
            call(&router, get("/api/stats/hourly")).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            call(&router, get("/api/stats/top-blocked")).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            call(&router, get("/api/stats/latency")).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// A body that is not an object of settings is refused before anything is
    /// submitted.
    #[tokio::test]
    async fn a_body_that_is_not_settings_is_refused() {
        let (_dir, router, manager) = served();
        for body in [
            "[1,2,3]",
            "{}",
            "not json at all",
            r#"{"forwarders":{"a":1}}"#,
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{body} was accepted: {answer}"
            );
        }
        assert_eq!(manager.generations().current().unwrap(), Some(1));
    }

    /// The text of `server.toml` in the revision that runs.
    fn server_text(manager: &config::ConfigManager) -> String {
        let revision = manager.generations().current().unwrap().unwrap();
        String::from_utf8_lossy(
            &manager.files_of(revision).unwrap()[&PathBuf::from("server.toml")].0,
        )
        .into_owned()
    }

    /// `null` takes a setting out of `server.toml`, a key of `[zones]` too, and puts back the
    /// commented line of the default file where the setting was, with the prose above it. The read
    /// then gives the default, and the header of `[zones]` stays. A second `null` finds nothing to
    /// take out and spends no revision. A setting with no default, `root_hints`, goes, and the
    /// read gives `null`: the default file documents it in prose alone, so no line comes back.
    #[tokio::test]
    async fn a_null_puts_the_default_back_with_its_commented_line() {
        let (_dir, router, manager) = served();
        let shipped = server_text(&manager);
        let set = r#"{"max_retries": 4, "zones.retry": 60, "root_hints": ["192.0.2.53"]}"#;
        let (status, body) = call(&router, patch(set)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let unset = r#"{"max_retries": null, "zones.retry": null, "root_hints": null}"#;
        let (status, body) = call(&router, patch(unset)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let revision = manager.generations().current().unwrap();
        let text = server_text(&manager);
        assert_eq!(text, shipped.replace("\n# [zones]\n", "\n[zones]\n"));
        assert!(
            text.contains("#: Between 0 and 10.\n\n# max_retries = 2\n"),
            "{text}"
        );
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["max_retries"], 2, "{body}");
        assert_eq!(read["zones"]["retry"], 900, "{body}");
        assert!(read["root_hints"].is_null(), "{body}");
        let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A `null` beside comments that do not read as TOML once the `#` is off takes the setting
    /// out and keeps both comments, and the read gives the default. The comments of a valid file
    /// that a `PUT` took, `# max_retries = =` and `# max_retries.a = 1`, panicked the edit of this
    /// `PATCH` in `toml_edit` 0.23.10, and the answer was a 500 (`config::toml_text`).
    #[tokio::test]
    async fn a_null_beside_comments_that_do_not_read_puts_the_default_back() {
        let (_dir, router, manager) = served();
        let comments = "# max_retries = =\n# max_retries.a = 1\n";
        put_server(&router, &format!("max_retries = 3\n{comments}")).await;
        let held = manager.generations().current().unwrap().unwrap();
        let (status, body) = call(&router, patch(r#"{"max_retries": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(server_text(&manager), comments);
        assert_eq!(manager.generations().current().unwrap(), Some(held + 1));
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["max_retries"], 2, "{body}");
    }

    /// A `null` and a value in one body are one revision, and a refusal of either leaves both
    /// undone. A `null` of a key that `server.toml` cannot hold is the 422 of an unknown key, a
    /// `null` of `zones` is a 422 whether the file holds it or not, and a `null`
    /// inside an array is a 400 that names it.
    #[tokio::test]
    async fn a_null_and_a_value_are_one_revision() {
        let (_dir, router, manager) = served();
        let (status, body) = call(&router, patch(r#"{"minimum_ttl": 60}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = manager.generations().current().unwrap();
        let held = server_text(&manager);
        for (body, refused) in [
            (
                r#"{"max_retries": 99, "minimum_ttl": null}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"max_retries": 4, "nosuch": null}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"forwarders": ["192.0.2.1", null]}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, refused, "{body}: {answer}");
        }
        let (_, answer) = call(&router, patch(r#"{"forwarders": ["192.0.2.1", null]}"#)).await;
        assert!(answer.contains("holds null"), "{answer}");
        // A table of the file is refused whole, also where the file does not hold it.
        let (status, answer) = call(&router, patch(r#"{"zones": null}"#)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("is a table"), "{answer}");
        let (_, answer) = call(&router, patch(r#"{"nosuch": null}"#)).await;
        let problem: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(problem["setting"], "nosuch", "{answer}");
        assert!(answer.contains("unknown field"), "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), before);
        let (status, body) =
            call(&router, patch(r#"{"max_retries": 4, "minimum_ttl": null}"#)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let applied: serde_json::Value = serde_json::from_str(&body).unwrap();
        let revision = manager.generations().current().unwrap();
        assert_eq!(applied["revision"].as_u64(), revision, "{body}");
        let text = server_text(&manager);
        // Both changes in the one revision after the one that held `minimum_ttl = 60`.
        assert_eq!(
            text,
            held.replace("\nminimum_ttl = 60\n", "\n# minimum_ttl = 0\n")
                .replace("\n# max_retries = 2\n", "\nmax_retries = 4\n")
        );
    }

    /// A `PUT` of `server.toml` with this text, which must apply.
    async fn put_server(router: &Router, text: &str) {
        let request = signed()
            .method("PUT")
            .uri("/api/server")
            .header("content-type", "text/plain")
            .body(Body::from(text.to_string()))
            .unwrap();
        let (status, body) = call(router, request).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// A list of forwards replaces the `[[forward]]` blocks of `server.toml`. The list that the
    /// read gave, with each default filled in, keeps the bytes and spends no revision. A new list
    /// writes blocks with `suffix` first and no line for a key at its default, keeps the comment
    /// above each block by place as the count stays and shrinks, and reads back as sent. With a
    /// scalar, it is one revision. An empty list and `null` take every block out.
    #[tokio::test]
    async fn a_list_of_forwards_replaces_the_blocks() {
        let (_dir, router, manager) = served();
        let text = "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"a.lan\"\n# in a\n\
                    to = [\"192.0.2.1\"]\n\n# second\n[[forward]]\nsuffix = \"b.lan\"\n\
                    to = [\"192.0.2.2\"] # in b\n";
        put_server(&router, text).await;
        let held = server_text(&manager);
        let revision = manager.generations().current().unwrap();
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["forward"][0]["dnssec"], "validate", "{body}");
        let same = serde_json::json!({ "forward": read["forward"] }).to_string();
        let (status, answer) = call(&router, patch(&same)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);

        let two = r#"{"forward": [{"to": ["192.0.2.3"], "dnssec": "validate", "suffix": "c.lan"},
                                  {"suffix": "d.lan", "to": ["192.0.2.4"], "dnssec": "insecure"}]}"#;
        let (status, answer) = call(&router, patch(two)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(
            server_text(&manager),
            "max_retries = 4\n\n# first\n[[forward]]\nsuffix = \"c.lan\"\nto = [\"192.0.2.3\"]\n\n\
             # second\n[[forward]]\nsuffix = \"d.lan\"\nto = [\"192.0.2.4\"]\ndnssec = \"insecure\"\n"
        );
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(read["forward"][0]["suffix"], "c.lan.", "{body}");
        assert_eq!(read["forward"][1]["dnssec"], "insecure", "{body}");

        let one = r#"{"max_retries": 5, "forward": [{"suffix": "e.lan", "to": ["192.0.2.5"]}]}"#;
        let before = manager.generations().current().unwrap().unwrap();
        let (status, answer) = call(&router, patch(one)).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(manager.generations().current().unwrap(), Some(before + 1));
        assert_eq!(
            server_text(&manager),
            "max_retries = 5\n\n# first\n[[forward]]\nsuffix = \"e.lan\"\nto = [\"192.0.2.5\"]\n"
        );
        for empty in [r#"{"forward": []}"#, r#"{"forward": null}"#] {
            let (status, answer) = call(&router, patch(one)).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            let (status, answer) = call(&router, patch(empty)).await;
            assert_eq!(status, StatusCode::OK, "{empty}: {answer}");
            let text = server_text(&manager);
            assert_eq!(text, "max_retries = 5\n\n# first\n", "{empty}");
        }
    }

    /// A list of negative trust anchors that the read gave goes back as no change, though the read
    /// spells `until` in UTC as a string and the file wrote it as a TOML date. A new `until` more
    /// than 7 days ahead is a 422, and the file stays.
    #[tokio::test]
    async fn a_list_of_anchors_read_back_is_no_change() {
        let (_dir, router, manager) = served();
        let ahead = |days: u64| {
            let at = std::time::SystemTime::now() + std::time::Duration::from_secs(days * 86_400);
            file_io::moment::to_datetime(at).to_string()
        };
        let text = format!(
            "[[negative_trust_anchor]]\nsuffix = \"broken.example\"\nuntil = {}\n",
            ahead(1)
        );
        put_server(&router, &text).await;
        let held = server_text(&manager);
        let revision = manager.generations().current().unwrap();
        let (_, body) = call(&router, get("/api/server")).await;
        let read: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            read["negative_trust_anchor"][0]["suffix"], "broken.example.",
            "{body}"
        );
        let same = serde_json::json!({ "negative_trust_anchor": read["negative_trust_anchor"] });
        let (status, answer) = call(&router, patch(&same.to_string())).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);
        let far = serde_json::json!({ "negative_trust_anchor":
            [{"suffix": "broken.example", "until": ahead(8)}] });
        let (status, answer) = call(&router, patch(&far.to_string())).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert!(answer.contains("7 days"), "{answer}");
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), revision);
    }

    /// A list of objects is refused where the file cannot take it, and refused whole: an unknown
    /// key of an entry is a 422 that names `forward`, a nested object and a list that mixes objects
    /// with values are a 400, 33 forwards are a 422, and a list of objects for `rebind_allow` is a
    /// 400. A bad entry beside a scalar leaves both undone, and no revision is spent.
    #[tokio::test]
    async fn a_bad_list_of_forwards_is_refused_whole() {
        let (_dir, router, manager) = served();
        let held = server_text(&manager);
        let before = manager.generations().current().unwrap();
        let many: Vec<serde_json::Value> = (0..33)
            .map(|at| serde_json::json!({"suffix": format!("s{at}.lan"), "to": ["192.0.2.1"]}))
            .collect();
        let many = serde_json::json!({ "forward": many }).to_string();
        for (body, refused) in [
            (
                r#"{"max_retries": 5, "forward": [{"suffix": "a.lan", "to": ["192.0.2.1"], "nosuch": 1}]}"#,
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, 3]}"#,
                StatusCode::BAD_REQUEST,
            ),
            (many.as_str(), StatusCode::UNPROCESSABLE_ENTITY),
            (
                r#"{"rebind_allow": [{"suffix": "a.lan"}]}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, refused, "{body}: {answer}");
            if status == StatusCode::UNPROCESSABLE_ENTITY {
                assert!(answer.contains("forward"), "{answer}");
            }
        }
        let (_, answer) = call(&router, patch(r#"{"rebind_allow": [{"a": 1}]}"#)).await;
        assert!(answer.contains("takes no tables"), "{answer}");
        // A key of an entry is named by its place, and a null inside its list says so.
        for (body, said) in [
            (
                r#"{"forward": [{"suffix": "a.lan", "to": ["192.0.2.1"]}, {"suffix": "b.lan", "to": ["192.0.2.1", null]}]}"#,
                "forward[1].to holds null in its list",
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": {"a": 1}}]}"#,
                "forward[0].to was sent as a value this body cannot carry",
            ),
            (
                r#"{"forward": [{"suffix": "a.lan", "to": [18446744073709551615]}]}"#,
                "forward[0].to was sent as a value this body cannot carry",
            ),
        ] {
            let (status, answer) = call(&router, patch(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
            assert!(answer.contains(said), "{body}: {answer}");
        }
        assert_eq!(server_text(&manager), held);
        assert_eq!(manager.generations().current().unwrap(), before);
    }

    /// The health answer lists each frozen zone, and notes a zone frozen for more than a day,
    /// because a freeze that was forgotten refuses the updates of a DHCP server with no other sign.
    /// A zone frozen now carries no note. The route needs no credential, so the entry names no time
    /// and no serial. A zone that the list names in another state and that is frozen too keeps
    /// that one entry, with the note.
    #[tokio::test]
    async fn health_lists_the_frozen_zones() {
        let (_dir, state, manager) =
            crate::zones::tests::four_zones_state(tadoru_core::Role::Operator);
        let live = std::sync::Arc::clone(&state.live);
        let router = crate::testing::router(state, crate::Door::Socket);
        let freeze = Request::builder()
            .method("POST")
            .uri("/api/zones/static-zone/freeze")
            .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
            .body(Body::empty())
            .unwrap();
        let (status, body) = call(&router, freeze).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // The zone turned off, which the list names `off`, frozen in the snapshot too.
        let mut snapshot = (*live.snapshot()).clone();
        let frozen = manager
            .zone_view()
            .unwrap()
            .snapshot
            .zones
            .iter()
            .find(|zone| zone.id().as_str() == "frozen-zone")
            .and_then(|zone| zone.frozen())
            .unwrap();
        snapshot.zones = std::sync::Arc::new(
            snapshot
                .zones
                .with_frozen(&[(zone::ZoneId::new("off-zone").unwrap(), frozen)]),
        );
        live.publish(snapshot);
        let (_, body) = call(&router, get("/api/health")).await;
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        let zones = health["zones"].as_array().unwrap();
        let entry = |id: &str| {
            let named: Vec<_> = zones.iter().filter(|zone| zone["zone"] == id).collect();
            assert_eq!(named.len(), 1, "{id} once in {body}");
            named[0].clone()
        };
        let old = entry("frozen-zone");
        assert_eq!(old["state"], "frozen", "{old}");
        assert!(
            old["note"]
                .as_str()
                .is_some_and(|note| note.contains("more than a day")),
            "{old}"
        );
        assert!(old.get("since").is_none(), "{old}");
        assert!(!old["reason"].as_str().unwrap().contains("serial"), "{old}");
        let new = entry("static-zone");
        assert_eq!(new["state"], "frozen", "{new}");
        assert!(new.get("note").is_none(), "{new}");
        let off = entry("off-zone");
        assert_eq!(off["state"], "off", "{off}");
        assert!(off.get("note").is_some(), "{off}");
        assert!(
            zones.iter().all(|zone| zone["zone"] != "dynamic-zone"),
            "{body}"
        );
    }

    /// The states of a zone row's `serving` leave out `frozen`, which the row says in its `state`,
    /// and the states of a health entry hold it. Review found `frozen` listed for `serving`.
    #[test]
    fn serving_never_says_frozen_and_the_health_entry_does() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let values = |name: &str| {
            document["components"]["schemas"][name]["enum"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} is an enum"))
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            values("ZoneState"),
            ["off", "stopped", "at_files", "unsettled"]
        );
        assert_eq!(
            values("ZoneHealthState"),
            ["off", "stopped", "at_files", "unsettled", "frozen"]
        );
    }

    /// A day to the second is no note, and a second more is. A freeze before the floor of the
    /// clock carries none, because the clock that wrote it was wrong. A zone that the list names
    /// already, such as one at its files, keeps that entry alone, and takes the note.
    #[test]
    fn a_freeze_is_noted_after_a_day() {
        let (_dir, _router, manager) =
            crate::zones::tests::four_zones_as(tadoru_core::Role::Operator);
        let view = manager.zone_view().unwrap();
        let noted = |now: u64, floor: Option<u64>| {
            let listed = super::with_frozen(&view.snapshot.zones, Vec::new(), now, floor);
            assert_eq!(listed.len(), 1, "{listed:?}");
            assert_eq!(listed[0].zone, "frozen-zone");
            listed[0].note.is_some()
        };
        assert!(!noted(300 + super::FROZEN_LONG, None));
        assert!(noted(300 + super::FROZEN_LONG + 1, None));
        assert!(noted(300 + super::FROZEN_LONG + 1, Some(300)));
        assert!(!noted(300 + super::FROZEN_LONG + 1, Some(301)));
        let at_files = super::ZoneHealth {
            zone: String::from("frozen-zone"),
            state: super::ZoneHealthState::AtFiles,
            reason: String::from("r"),
            note: None,
        };
        let listed = super::with_frozen(&view.snapshot.zones, vec![at_files], 1_000_000, None);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].state, super::ZoneHealthState::AtFiles);
        assert!(listed[0].note.is_some(), "{listed:?}");
    }
}
