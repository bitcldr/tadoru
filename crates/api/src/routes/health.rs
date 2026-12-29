//! The route of `/api/health`: whether the server answers, and what it is running, in one
//! report.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use serde::Serialize;
use tadoru_core::rights::{Level, Section, Touched};
use tadoru_core::{Revision, UnixSeconds};

use super::blocking_sources::problem_of;
use super::blocking_state::blocking_disabled_of;
use super::{
    AttemptState, BlockingState, CertificateHealthState, ClockHealthState, DiscoveryUpgradeKind,
    NegativeTrustAnchorState, Sees, UnreachedKind, now_seconds,
};
use crate::problem::Problem;
use crate::{ApiState, Blocking, auth};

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
    /// How many upstreams are configured. Absent for an account that cannot view `resolver`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub upstreams: Option<usize>,
    /// The newest change that was refused, when there is one that the audit still keeps. It can go
    /// with the days of the audit too, not only after a later change.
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
    /// can hold an update that did not finish. A secondary zone with no copy yet, or whose copy
    /// expired, answers SERVFAIL for every name in it, as `unloaded` and `expired` say. A frozen
    /// zone answers as before until its thaw, and carries a note where it has been frozen for more
    /// than a day. None of them takes a dynamic update. A secondary zone whose signed copy loaded
    /// with `zonemd` `off` answers from it, as `zonemd_off` says. So does one with a signed copy
    /// that has a set whose last good signature ends soon or ended, as `signatures_end_soon` and
    /// `signatures_ended` say. A zone that this server signs answers as before, with an entry where its
    /// signatures need a look: `zone_signatures_ended`, `signatures_from_the_future`,
    /// `renewal_failing`, `not_renewed`, `expire_too_long`, `no_room_for_rollover`,
    /// `rollover_waits` or `key_change_waits`. Absent where no zone has a state to name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<ZoneHealth>,
    /// Each name that gives SERVFAIL for its signing, with no zone that is on there: the zone is gone or
    /// it is turned off. An account that cannot view every zone does not get the list. Absent
    /// where there is no such name.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub withheld_names: Vec<crate::signing_health::WithheldName>,
    /// The clock of the signing, where a zone is to be signed and only a person can prove the time of
    /// the host. Absent in each other case, and for an account that cannot view every zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub signing_clock: Option<crate::signing_health::SigningClockHealth>,
    /// The local root, where the revision holds one that is on and not idle: `not_in_use` says why
    /// the walk has not read its copy for more than 15 minutes, for a fault, and `serial_old` says
    /// that the serial of the copy names a date more than 2 days back. Absent with no local root,
    /// and for one that is off or idle. A dashboard alerts on `not_in_use` and on `serial_old`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub local_root: Option<crate::zone_local_root::LocalRootHealth>,
    /// What blocks the removal of records at their expiry times: the zone clock and the clock
    /// gate once, and each zone whose last sweep a check refused or that failed. Absent where
    /// nothing blocks, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub expiry: Option<crate::expiry::ExpiryHealth>,
    /// Each secondary catalog zone whose last plan asks for a look: `broken`, `held`, `paced`,
    /// `over-limit` or `failed`, with fixed words for each state and the numbers of a plan that
    /// waits. The words of the reason and the names that a catalog lists are in
    /// `GET /api/zones/{id}`. Absent where no secondary catalog zone is in one of those states.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub catalogs: Vec<crate::zone_consumer::CatalogHealth>,
    /// Each secret of the node that is unreadable, not absent, with the word of why. No setting reads
    /// a secret of the node yet. Fix the owner or the mode of the file, or remove it. Absent where
    /// every secret is set or not set, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretHealth>,
    /// Why the key file of TSIG, `secrets/tsig/keys.toml` under the state root, does not read.
    /// While it does not, the server holds no TSIG key at all, and a change of the keys is refused
    /// until a read of the file passes again. Fix the owner, the mode or the text of the file, or
    /// remove it. A fix by hand takes effect at the next start, or at the next change of the keys,
    /// which reads the file again first. `unsettled` clears the same way: the next start or the
    /// next change of the keys reads the disk again. Absent where the file reads or is absent, and
    /// on the answer that needs no credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub tsig_keys: Option<TsigKeysHealth>,
    /// Why no login over the sign-in provider can start on this node, while `sign-in.toml` turns it
    /// on. Absent where one can start, while it is off, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub sign_in: Option<SignInHealth>,
    /// The client identity of zone transfers, while the identity in force does not read: its key
    /// does not match its certificate, its chain holds more than one certificate, or `current` of
    /// `pki/transfer-client/` under the state root does not name a generation that reads. While
    /// it does not, each try of a zone that shows a client certificate fails with
    /// `tls-no-identity`. The node never makes a new identity by itself, because a new one has a
    /// new pin that no primary knows. A repair by hand that puts back `current` and its generation
    /// keeps the pin and takes effect at the next start, and `POST /api/node/transfer-identity`
    /// with `{"replace": true, "pin": null}` makes a new identity with a new pin, and only while none
    /// that reads is in force. `unopened` where the store did not open, such as one that a backup
    /// held or one of a wrong mode, while a zone that is on shows the identity: the server opens it
    /// again by itself, every 60 seconds at most, and each try of such a zone fails with
    /// `tls-no-identity` until it opens. Absent where the node has no identity, where it reads, where no call opened the store yet, where a change of the store is
    /// not settled yet, where a failed open meets no zone that is on and shows the identity, and on
    /// the answer that needs no credential.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub transfer_identity: Option<TransferIdentityHealth>,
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
    /// The state of the query log: `opening` while the log opens, `ready` once its flow runs,
    /// and `off` when it did not open or this build has no query log.
    /// The server answers DNS in all three. A log that is `ready` can still drop questions or
    /// refuse reads: `telemetry` says why, as in `writes_stopped`, `full`, `rollups_waits` and
    /// `redaction_stopped`.
    pub query_log: QueryLogHealth,
    /// Where the query log is asked to run and where it runs, why it is off, full or beside an
    /// old copy, and the health of its flow: retention, damage, set asides, uncounted hours, how
    /// far its writes are behind, and each wait or stop of its writes, its counts and its
    /// redactions.
    /// Absent on the answer that needs no credential, and where this build has no query log.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub telemetry: Option<crate::telemetry_health::TelemetryHealth>,
    /// Each list of `node.toml` that lets in more of the internet than an operator likely meant,
    /// as the server log warns at each start and each revision. An entry of `listen` at a global
    /// address gets one entry for each range of `allow_recursion` of its family that holds an
    /// address that is not global, such as `10.0.0.0/8`: a machine of the internet can forge such
    /// a source over UDP. With `recursion_private_on_global` false, the default, such a source
    /// gets no recursion over UDP there, so a client of the range that asks there needs the
    /// setting. With it true, a forged source gets recursion. It gets one entry alone where
    /// `allow_recursion` holds every public address of its family. And `rate_bypass` gets one
    /// entry for each family of which it holds every public address. Nothing here is refused, and
    /// the server answers as the lists and that setting say. Absent where no list is named, and on
    /// the answer that needs no credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exposure: Vec<ExposureHealth>,
    /// Each account whose failed logins in the last hour, over every address and door together,
    /// reached 100, by name. While it has, a login of the account gets 429 from an address that did
    /// not log in with it in the last 30 days, and an address that did still logs in. The server
    /// keeps the failures and those addresses in memory alone, so a restart forgets both. It names
    /// accounts, so only an admin reads it, and on the socket a caller whom the kernel names. Absent
    /// where no account has, and on the answer that needs no credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub guessed_accounts: Vec<GuessedAccount>,
    /// How many API tokens stop working within 14 days, over all accounts that are on. One that
    /// rests until a login at the provider does not count. A script with such a
    /// token fails then, so make a new token before. It names no token and no account: `GET /api/tokens`
    /// gives the end of each one. Absent where no token ends so soon, on the answer that needs no
    /// credential, and where the accounts did not answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub tokens_ending_soon: Option<usize>,
    /// Each account whose API tokens stop working within 7 days until its person logs in at the login provider
    /// again, by name, the soonest first and 100 at most. It is an account with no password that came from the
    /// provider, and the last login counts for `outside_login_days` alone. With 7 days or less there, each such
    /// account is always in the list. A token that ends by itself before that does not count here. It names
    /// accounts, so only an admin reads it, and on the socket a caller whom the kernel names. Absent where no
    /// account has such a token, on the answer that needs no credential, and where the accounts did not answer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tokens_resting_soon: Vec<TokensResting>,
    /// Each account whose second factor got 10 wrong codes or more since its last good one, by name. Every one of
    /// them came with the right password, so somebody has it, and a new password ends that. The server keeps the
    /// count in memory alone, so a restart forgets it. It names accounts, so only an admin reads it, and on the
    /// socket a caller whom the kernel names. Absent where no account has, and on the answer that needs no
    /// credential.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub guessed_codes: Vec<GuessedCodes>,
}

/// How long before its end a token counts as ending soon.
const TOKEN_ENDS_SOON: i64 = 14 * 24 * 60 * 60;

/// The count of `tokens_ending_soon`, or `None` where there is none or the store does not answer. The health
/// answers either way.
async fn tokens_ending_soon(state: &ApiState) -> Option<usize> {
    let now = now_seconds();
    let count = auth::read(state, move |store| {
        let until = UnixSeconds::new(now.saturating_add(TOKEN_ENDS_SOON));
        store.tokens_ending(UnixSeconds::new(now), until)
    })
    .await;
    match count {
        Ok(Ok(count)) => Some(count).filter(|count| *count > 0),
        Ok(Err(error)) => {
            tracing::warn!(target: "api::routes", error = error.to_string().as_str(), "could not count the tokens that end soon for /health");
            None
        }
        // The answer says `accounts-busy`, and the read has its own line.
        Err(_) => None,
    }
}

/// How long before the rest of its tokens an account is named.
const TOKENS_REST_SOON: i64 = 7 * 24 * 60 * 60;

/// The list of `tokens_resting_soon`, empty where the store does not answer. The health answers either way.
async fn tokens_resting_soon(state: &ApiState) -> Vec<TokensResting> {
    let now = now_seconds();
    let read = auth::read(state, move |store| {
        let until = UnixSeconds::new(now.saturating_add(TOKENS_REST_SOON));
        store.tokens_resting(UnixSeconds::new(now), until)
    });
    match read.await {
        Ok(Ok(found)) => found
            .into_iter()
            .map(|found| TokensResting {
                account: found.account,
                tokens: found.tokens,
                rests_at: found.rests_at.value(),
            })
            .collect(),
        Ok(Err(error)) => {
            tracing::warn!(target: "api::routes", error = error.to_string().as_str(), "could not read the tokens that rest soon for /health");
            Vec::new()
        }
        // The answer says `accounts-busy`, and the read has its own line.
        Err(_) => Vec::new(),
    }
}

/// An account whose API tokens stop working until its person logs in at the login provider again.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TokensResting {
    /// The name of the account.
    pub account: String,
    /// How many of its tokens work until then.
    pub tokens: u32,
    /// The first second in which they do not work, in seconds since 1970. A new login moves it.
    pub rests_at: i64,
}

/// An account whose second factor somebody guesses at, with the right password.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct GuessedCodes {
    /// The name of the account.
    pub account: String,
    /// The wrong codes since its last good one.
    pub wrong_codes: u32,
}

/// An account that many addresses guess at.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct GuessedAccount {
    /// The name of the account.
    pub account: String,
    /// Its failed logins in the last hour, over every address and door together.
    pub failures: u32,
}

/// One list that lets in more of the internet than an operator likely meant.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ExposureHealth {
    /// The setting of `node.toml`.
    pub setting: ExposureSetting,
    /// The entry of `listen` at a global address, as `listen` gives it, such as `"1.2.3.4:53"`.
    /// Absent for `rate_bypass`, which holds on every listener.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub address: Option<String>,
    /// The entry of the list that holds an address that is not global, for `private_range`, and
    /// the family, `0.0.0.0/0` or `::/0`, for `every_public_address`.
    pub range: String,
    /// Why the setting is named.
    pub reason: ExposureReason,
}

/// The setting that an entry of `exposure` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExposureSetting {
    /// `allow_recursion`, the recursion list of plain DNS.
    AllowRecursion,
    /// `rate_bypass`, the clients that no rate limit holds.
    RateBypass,
}

impl From<tadoru_core::ExposedSetting> for ExposureSetting {
    fn from(setting: tadoru_core::ExposedSetting) -> Self {
        match setting {
            tadoru_core::ExposedSetting::AllowRecursion => Self::AllowRecursion,
            tadoru_core::ExposedSetting::RateBypass => Self::RateBypass,
        }
    }
}

/// Why an entry of `exposure` names its setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExposureReason {
    /// `allow_recursion` allows a range that holds an address that is not global: loopback,
    /// private, link-local, unique-local, shared, for the documentation, or another block that the
    /// special-purpose address registries of IANA mark as not global. Over UDP a machine of the internet can forge a source
    /// of it. With `recursion_private_on_global` false, the default, such a source gets no
    /// recursion over UDP at the listener. With it true, it does. Drop UDP to the port of the
    /// listener from that range on the outside interface.
    PrivateRange,
    /// The list holds every public address of a family: an open resolver for `allow_recursion`,
    /// and no rate limit for any client for `rate_bypass`.
    EveryPublicAddress,
}

impl From<tadoru_core::ExposureReason> for ExposureReason {
    fn from(reason: tadoru_core::ExposureReason) -> Self {
        match reason {
            tadoru_core::ExposureReason::PrivateRange => Self::PrivateRange,
            tadoru_core::ExposureReason::EveryPublicAddress => Self::EveryPublicAddress,
        }
    }
}

/// The `exposure` list of the health answer, for the node of the revision that runs.
fn exposure_health(node: &settings::Node) -> Vec<ExposureHealth> {
    tadoru_core::exposure::exposures(node.listen(), node.recursion(), node.rate_bypass())
        .iter()
        .map(|found| ExposureHealth {
            setting: found.setting().into(),
            address: found.listener().map(ToString::to_string),
            range: found.range().to_string(),
            reason: found.reason().into(),
        })
        .collect()
}

/// A secret of the node, or one that all nodes share, that is unreadable. It holds a name and a
/// word of closed sets, and nothing of the file: no value, path, mode or user.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SecretHealth {
    /// The name of the secret.
    pub name: UnreadableSecret,
    /// Why it is unreadable.
    pub reason: SecretHealthReason,
}

/// A secret that the health can name. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnreadableSecret {
    /// The password of the PKCS #12 file that `tls_pkcs12_file` names.
    TlsPkcs12Password,
    /// The password of the user of the outbound proxy.
    OutboundProxyPassword,
    /// The secret of this server as a client of an OpenID Connect provider.
    OidcClientSecret,
}

impl From<tadoru_core::ServerSecret> for UnreadableSecret {
    fn from(secret: tadoru_core::ServerSecret) -> Self {
        use tadoru_core::{NodeSecret, ServerSecret, SharedSecret};
        match secret {
            ServerSecret::Node(NodeSecret::TlsPkcs12Password) => Self::TlsPkcs12Password,
            ServerSecret::Node(NodeSecret::OutboundProxyPassword) => Self::OutboundProxyPassword,
            ServerSecret::Shared(SharedSecret::OidcClientSecret) => Self::OidcClientSecret,
        }
    }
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

/// Why a secret is unreadable. The words that start with `directory_` are about `secrets/` or the
/// directory of the file below it, and then every secret of that directory has the same word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretHealthReason {
    /// The file is a symbolic link.
    Link,
    /// The file has a second name, a hard link. Of a secret that all nodes share alone.
    HardLink,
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
    /// The file holds a character that the secret cannot hold, such as a NUL or a line break.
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
            SecretFault::HardLink => Self::HardLink,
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

/// Why no login over the sign-in provider can start. It holds a word of a closed set, and no value
/// of a setting or of the secret.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SignInHealth {
    /// What to set.
    pub reason: SignInReason,
}

impl SignInHealth {
    /// The health line, or none while the sign-in over a provider is off.
    fn of(withheld: tadoru_core::SignInWithheld) -> Option<Self> {
        use tadoru_core::SignInWithheld as Withheld;
        let reason = match withheld {
            Withheld::Off => return None,
            Withheld::NoConsoleUrl => SignInReason::NoConsoleUrl,
            Withheld::SecretNotSet => SignInReason::SecretNotSet,
            Withheld::SecretUnreadable => SignInReason::SecretUnreadable,
            Withheld::SecretNotBound => SignInReason::SecretNotBound,
            Withheld::SecretOtherProvider => SignInReason::SecretOtherProvider,
        };
        Some(Self { reason })
    }
}

/// The words of [`SignInHealth::reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SignInReason {
    /// `console_url` of this node is not set, or has a path or a query.
    NoConsoleUrl,
    /// No client secret is set.
    SecretNotSet,
    /// The file of the client secret does not read.
    SecretUnreadable,
    /// The secret is set for no provider. Write it again.
    SecretNotBound,
    /// The secret is set for another issuer, client id or metadata address. Write it again.
    SecretOtherProvider,
}

/// Why the key file of TSIG does not read. It holds a word of a closed set, and nothing of the
/// file: no path, mode, user, name of a key or octet of a secret.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TsigKeysHealth {
    /// Why the file does not read.
    pub reason: TsigKeysReason,
}

/// Why the key file of TSIG does not read. The words that start with `directory_` are about
/// `secrets/` or `secrets/tsig/` under the state root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TsigKeysReason {
    /// The file is a symbolic link.
    Link,
    /// The file is not a regular file.
    NotAFile,
    /// Another user than the one that runs the server owns the file.
    WrongOwner,
    /// The mode of the file is not 0600.
    WrongMode,
    /// The file is larger than 512 KiB.
    TooLarge,
    /// The file does not open or read.
    Unread,
    /// The file is not UTF-8, or not TOML.
    NotToml,
    /// `version` is absent, or not 1.
    Version,
    /// A key has a bad name, algorithm, base64 or length, or the file has a member that it does
    /// not take.
    BadEntry,
    /// Two keys have one name, in any case.
    Duplicate,
    /// The file holds more than 256 keys.
    TooMany,
    /// A directory of the key file is a symbolic link.
    DirectoryLink,
    /// A directory of the key file is not a directory.
    DirectoryNotADirectory,
    /// Another user than the one that runs the server owns a directory of the key file.
    DirectoryWrongOwner,
    /// The mode of a directory of the key file is not 0700.
    DirectoryWrongMode,
    /// A directory of the key file does not open.
    DirectoryUnread,
    /// The last change of the keys did not end in a known state. The next start or the next change
    /// of the keys reads the file again.
    Unsettled,
}

impl From<tadoru_core::TsigFileFault> for TsigKeysReason {
    fn from(fault: tadoru_core::TsigFileFault) -> Self {
        use tadoru_core::TsigFileFault;
        match fault {
            TsigFileFault::Link => Self::Link,
            TsigFileFault::NotAFile => Self::NotAFile,
            TsigFileFault::WrongOwner => Self::WrongOwner,
            TsigFileFault::WrongMode => Self::WrongMode,
            TsigFileFault::TooLarge => Self::TooLarge,
            TsigFileFault::Unread => Self::Unread,
            TsigFileFault::NotToml => Self::NotToml,
            TsigFileFault::Version => Self::Version,
            TsigFileFault::BadEntry => Self::BadEntry,
            TsigFileFault::Duplicate => Self::Duplicate,
            TsigFileFault::TooMany => Self::TooMany,
            TsigFileFault::DirectoryLink => Self::DirectoryLink,
            TsigFileFault::DirectoryNotADirectory => Self::DirectoryNotADirectory,
            TsigFileFault::DirectoryWrongOwner => Self::DirectoryWrongOwner,
            TsigFileFault::DirectoryWrongMode => Self::DirectoryWrongMode,
            TsigFileFault::DirectoryUnread => Self::DirectoryUnread,
            TsigFileFault::Unsettled => Self::Unsettled,
        }
    }
}

/// The client identity of zone transfers that does not read, or whose store did not open. Each
/// caller that reads the whole report reads `state`. Only an admin, and on the socket the server's
/// own user or root, also reads `reason`, which names paths under the state root, as
/// `GET /api/node/transfer-identity` gives it to the same callers.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferIdentityHealth {
    /// The state of the identity: `unreadable` or `unopened`.
    pub state: TransferIdentityHealthState,
    /// Why the identity does not read, or why the store did not open, with paths under the state root and fixed words, and no
    /// text of a file. Only an admin reads it, and on the socket a caller that sends no credential
    /// and whom the kernel names as the server's own user or root. A viewer and an operator read
    /// `state` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub reason: Option<String>,
}

/// The state of a client identity of transfers that the health names. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TransferIdentityHealthState {
    /// The store opened, and the identity in force does not read.
    Unreadable,
    /// The store did not open, such as one that a backup held or one of a wrong mode, and a zone
    /// that is on shows the identity. The server opens it again by itself.
    Unopened,
}

impl TransferIdentityHealth {
    /// The entry of `look`, as `sees` reads it: one where the identity in force does not read or
    /// the store did not open, and none for any other state. A store that no call opened yet, or
    /// whose change is not settled, names nothing.
    fn of(look: &crate::transfer_identity::TransferIdentityLook, sees: Sees) -> Option<Self> {
        use crate::transfer_identity::TransferIdentityLook;
        let (state, reason) = match look {
            TransferIdentityLook::Unreadable(reason) => {
                (TransferIdentityHealthState::Unreadable, reason)
            }
            TransferIdentityLook::Unopened(reason) => {
                (TransferIdentityHealthState::Unopened, reason)
            }
            TransferIdentityLook::Absent
            | TransferIdentityLook::Ready(_)
            | TransferIdentityLook::Unasked => return None,
        };
        Some(Self {
            state,
            reason: match sees {
                Sees::Full => Some(reason.clone()),
                Sees::Coarse => None,
            },
        })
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

/// A zone that takes no dynamic update as its journal says, a zone that `zone.toml` turns off, or a
/// secondary zone whose signed copy nothing checked, or has a set whose last good signature ended or
/// ends soon. Or a zone that this server signs, whose signatures need a look. A zone can have more
/// than one entry.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ZoneHealth {
    /// The id of the zone, the name of its directory under `zones/`.
    pub zone: String,
    /// What the zone answers, and why it takes no update: its journal, `zone.toml` that turns it
    /// off, or a freeze. Or `zonemd_off`, for a copy that nothing checked, `signatures_end_soon` or
    /// `signatures_ended`. Or what the signatures of a zone that this server signs need. A later
    /// server can add a value, so a client accepts one that it does not know.
    pub state: ZoneHealthState,
    /// Why, in plain words. An account that cannot view every zone reads fixed words where the
    /// reason can name another zone.
    pub reason: String,
    /// The cause of the stop, where the serial witness stops the zone: a code that a client reads
    /// in place of the words of `reason`. Absent for every other state and for every other stop.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub witness_stop: Option<crate::zones::WitnessStopCode>,
    /// Why the change of a key needs a person: a code that a client reads in place of the words of `reason`.
    /// Present with `key_change_waits` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub key_change: Option<crate::signing_health::KeyChangeCode>,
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
    /// SERVFAIL for every name in the zone: a secondary zone that holds no copy yet. Its first copy
    /// from its primaries serves it.
    Unloaded,
    /// SERVFAIL for every name in the zone: the copy of a secondary zone passed its deadline with
    /// no check of its primaries that worked. A check that works, or a new copy, serves it again.
    Expired,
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
    /// SERVFAIL for every name in the zone: a secondary zone that holds no copy yet. Its first copy
    /// from its primaries serves it.
    Unloaded,
    /// SERVFAIL for every name in the zone: the copy of a secondary zone passed its deadline with
    /// no check of its primaries that worked. A check that works, or a new copy, serves it again.
    Expired,
    /// As before: a freeze stands, so the operator can edit its files, and it takes no update
    /// until its thaw.
    Frozen,
    /// Its copy, as its primary sent it: a secondary zone of a signed zone, whose copy loaded
    /// while its `zonemd` was `off`, so nothing checked it against the DS set of its parent. A
    /// transfer under `verify` or `require` ends this state, and a change of the setting alone
    /// does not.
    ZonemdOff,
    /// Its copy, as before: a secondary zone of a signed zone, whose copy has a set whose last good
    /// signature ends within 3 days, or within a tenth of its lifetime where that is shorter. Only its
    /// primary can sign the zone again. A copy with later signatures ends this state.
    SignaturesEndSoon,
    /// Its copy, as before: a secondary zone of a signed zone, whose copy has a set whose last good
    /// signature ended. A resolver that validates refuses the answers with that set.
    SignaturesEnded,
    /// As before: a signature of a zone that this server signs ended. A resolver that validates refuses
    /// its answers.
    ZoneSignaturesEnded,
    /// As before: a signature of a zone that this server signs begins later than now. A resolver that
    /// validates refuses it.
    SignaturesFromTheFuture,
    /// As before: a zone that this server signs has no new signatures an hour after they were due, or
    /// sooner where less than 3 days are left. The old ones still hold.
    RenewalFailing,
    /// As before: nothing makes new signatures for the zone, because the task for it ended or
    /// cannot look at the zones. Read the log of the server, and restart the server where the state
    /// is still there after a few minutes.
    NotRenewed,
    /// As before: the EXPIRE of a zone that this server signs is so long that a secondary with no
    /// contact can serve signatures that ended.
    ExpireTooLong,
    /// As before: the server has no room for a change of the key of the zone.
    NoRoomForRollover,
    /// As before: the ZSK of a zone that this server signs is due and does not change, or its change
    /// took no step for two weeks. The answers stay valid.
    RolloverWaits,
    /// As before: the change of a key that the parent zone names, a KSK or a CSK, needs a person. Nobody
    /// chose which key stays, its step failed twice or more, or it runs for more than two weeks. The answers
    /// stay valid.
    KeyChangeWaits,
}

/// The `zones` list of the health answer, in the order given. A zone of `secondaries` stopped with
/// no copy or with a copy that expired names that stop, with words of its own that name no address
/// and no serial, because this route needs no credential on the socket.
fn zone_health(
    statuses: Vec<(zone::ZoneId, config::ZoneState, std::sync::Arc<str>)>,
    secondaries: &std::collections::HashSet<zone::ZoneId>,
) -> Vec<ZoneHealth> {
    statuses
        .into_iter()
        .map(|(zone, status, reason)| {
            let stop = (status == config::ZoneState::Stopped && secondaries.contains(&zone))
                .then(|| crate::zone_secondary::SecondaryStop::of(&reason))
                .flatten();
            ZoneHealth {
                zone: zone.to_string(),
                state: match (status, stop) {
                    (_, Some(crate::zone_secondary::SecondaryStop::Unloaded)) => {
                        ZoneHealthState::Unloaded
                    }
                    (_, Some(crate::zone_secondary::SecondaryStop::Expired)) => {
                        ZoneHealthState::Expired
                    }
                    (config::ZoneState::Off, None) => ZoneHealthState::Off,
                    (config::ZoneState::Stopped, None) => ZoneHealthState::Stopped,
                    (config::ZoneState::AtFiles, None) => ZoneHealthState::AtFiles,
                    (config::ZoneState::Unsettled, None) => ZoneHealthState::Unsettled,
                },
                reason: match stop {
                    Some(stop) => stop.words().to_owned(),
                    None => reason.to_string(),
                },
                witness_stop: (status == config::ZoneState::Stopped)
                    .then(|| crate::zones::WitnessStopCode::of(&reason))
                    .flatten(),
                key_change: None,
                note: None,
            }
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
                witness_stop: None,
                key_change: None,
                note: note(freeze.since),
            }),
        }
    }
    listed.extend(frozen);
    listed
}

/// `listed` with each zone of `secondaries` in `zones` that answers from a signed copy that nothing
/// checked, after the others. It reads what the copy that serves was loaded with, and no setting,
/// so a change of `zonemd` whose transfer failed leaves the entry.
fn with_unchecked(
    zones: &zone::Zones,
    secondaries: &std::collections::HashSet<zone::ZoneId>,
    mut listed: Vec<ZoneHealth>,
) -> Vec<ZoneHealth> {
    let unchecked = zones.iter().filter(|zone| {
        secondaries.contains(zone.id())
            && zone.enabled()
            && zone.stopped().is_none()
            && zone.signed().is_some()
            && zone
                .copy_stamp()
                .is_some_and(zone::copy::CopyStamp::unverified)
    });
    listed.extend(unchecked.map(|zone| ZoneHealth {
        zone: zone.id().to_string(),
        state: ZoneHealthState::ZonemdOff,
        reason: String::from(
            "its signed copy loaded with zonemd off, so nothing checked it against the DS set \
                 of its parent",
        ),
        witness_stop: None,
        key_change: None,
        note: None,
    }));
    listed
}

/// How long before the first set loses its last good signature the health report names a signed copy, at most.
const SIGNATURES_SOON: std::time::Duration = std::time::Duration::from_secs(3 * 24 * 60 * 60);

/// The part of its lifetime that a signature has left where the report names it, at most. Some signers
/// renew a signature only when about a tenth of its lifetime is left, so 3 days alone would name a
/// healthy zone with short lifetimes over and over.
const SIGNATURES_SOON_PART: u32 = 10;

/// `listed` with each zone of `secondaries` in `zones` that answers from a signed copy with a set
/// whose last good signature ended at `now` or ends soon, after the others. The entry names no time, because this route needs
/// no credential.
fn with_ends(
    zones: &zone::Zones,
    secondaries: &std::collections::HashSet<zone::ZoneId>,
    mut listed: Vec<ZoneHealth>,
    now: std::time::SystemTime,
) -> Vec<ZoneHealth> {
    let answers = zones.iter().filter(|zone| {
        secondaries.contains(zone.id()) && zone.enabled() && zone.stopped().is_none()
    });
    listed.extend(answers.filter_map(|zone| {
        let end = zone.copy_signatures_end(now)?;
        let soon = SIGNATURES_SOON.min(end.lifetime / SIGNATURES_SOON_PART);
        let (state, reason) = match end.at.duration_since(now) {
            Ok(left) if left > soon => return None,
            Ok(left) if !left.is_zero() => (
                ZoneHealthState::SignaturesEndSoon,
                "the last good signature of a set in its signed copy ends soon, and only its \
                 primary can sign the zone again",
            ),
            _ => (
                ZoneHealthState::SignaturesEnded,
                "the last good signature of a set in its signed copy ended, so a resolver that \
                 validates refuses the answers with that set. Only its primary can sign the zone again",
            ),
        };
        Some(ZoneHealth {
            zone: zone.id().to_string(),
            state,
            reason: String::from(reason),
            witness_stop: None,
            key_change: None,
            note: None,
        })
    }));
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
    /// Why the last pass reached no body, by kind, for a viewer too, as `LastAttempt.unreached` of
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
/// server is up. On a TCP door, a caller with no credential gets `Liveness` alone, and so does an
/// account without the right `view` on `node`, such as one with the role `limited`, and a session that has to
/// turn a second factor on first. Each other role
/// gets the whole report. An account with that right and not with `view` on each section gets the
/// report of the parts that it can view: `blocking` and `blocking_disabled` take `blocking`,
/// `upstreams`, `negative_trust_anchors`, `signatures_stripped` and `no_answer` take `resolver`,
/// `local_root` and the parts of `discovery` but `ok` and `name` take `zones`, `withheld_names` and
/// `signing_clock` take `view` on every zone, `zones`, `catalogs` and `expiry.zones` hold the zones that it can view, and the
/// `problem` of `last_failure` is fixed words. A credential that proves nobody is 401 there,
/// and a dead session cookie is cleared, so a monitor with a revoked token fails loudly. The
/// socket answers the whole report to every caller.
#[utoipa::path(
    get,
    path = "/api/health",
    tag = "health",
    security(),
    responses(
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The request carries the session cookie of its door more than once (`two-session-cookies`)"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "On a TCP door, a credential that proves no caller. A dead session cookie is cleared with `Max-Age=0`. Or: the API token is right, and it waits for a new login of its person at the login provider, because its account has no password (`outside-login-needed`)"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "On a TCP door, too many failed attempts with this credential, or too many attempts at once"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "On a TCP door, the server cannot read what the account of the credential can do. Or, on each door: the server asks the account for a second factor and cannot read whether it has one (`storage`)"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "On a TCP door, a credential whose read of the accounts did not end within 3 seconds (`accounts-busy`). The cookie is not cleared"),
        (status = 200, body = Health, description = "The server is answering: the whole report, or `Liveness` alone on a TCP door with no credential or without the right `view` on `node`", example = json!({"live": true, "revision": 4, "listen": ["127.0.0.1:5300"], "upstreams": 2, "last_failure": {"revision": 3, "problem": "server.toml, setting max_retries: 20 is outside 0 to 10", "at": 1789137416}, "blocking": {"ok": false, "sources": 2, "serving": 1, "empty": [{"id": "hagezi-pro", "state": "refused", "problem": "it holds 3 block rules, and the fewest this source is allowed is 100"}]}, "dnssec": {"ok": true, "negative_trust_anchors": [{"suffix": "broken.example.", "until": 1789223816, "state": "active", "note": "ticket 7"}], "anchors": {"ok": true, "trusted": [20326, 38696], "last_success": 1789130000, "stale_at": 1789389200}}, "clock": {"state": "unconfirmed", "grace": true, "witnessed": false, "now": 1789137416, "floor": 1788998400, "grace_left": 540, "graced": 3, "refused": 0}, "certificates": [{"ok": false, "state": "expires_soon", "file": "/etc/letsencrypt/live/dns.example.net/fullchain.pem", "expires_at": 1789900000}]}))),
)]
pub(super) async fn health(
    State(state): State<ApiState>,
    crate::FromDoor(door): crate::FromDoor,
    crate::guard::Client(address, ..): crate::guard::Client,
    local: auth::FromSocket,
    headers: HeaderMap,
) -> axum::response::Response {
    // What the caller reads of a failure of a list: on the
    // socket the whole report goes to every caller, and the text of a failure to a caller that sent
    // no credential and whom the kernel names, or to an admin that a credential proves.
    let mut sees = Sees::Coarse;
    // What the account of a TCP door can view. The report on the socket is whole for every caller.
    let mut part = None;
    if door == crate::Door::Socket {
        sees = match auth::presented(door, &headers) {
            false if local.0.is_some() => Sees::Full,
            false => Sees::Coarse,
            true => {
                match auth::prove(&state, &headers, address, now_seconds, auth::Changes::No).await {
                    Ok(auth::Proven::Whole(caller, _)) => Sees::of(&caller),
                    Ok(auth::Proven::MustEnroll(..)) | Err(_) => Sees::Coarse,
                    // The coarse report says that all is well, and the server cannot judge this caller.
                    Ok(auth::Proven::FactorUnread(problem)) => return problem.into_response(),
                }
            }
        };
    }
    if door != crate::Door::Socket {
        if !auth::presented(door, &headers) {
            return Json(Liveness { live: true }).into_response();
        }
        // The failures of a credential that health reads count under the client of the door too.
        let proven = auth::prove(&state, &headers, address, now_seconds, auth::Changes::No).await;
        let read = match proven {
            Ok(auth::Proven::Whole(caller, _)) => Ok(caller),
            // What a caller with no credential gets.
            Ok(auth::Proven::MustEnroll(..)) => {
                return Json(Liveness { live: true }).into_response();
            }
            Ok(auth::Proven::FactorUnread(problem)) | Err(problem) => Err(problem),
        };
        if let Ok(caller) = &read {
            sees = Sees::of(caller);
            // The report names the listeners, the lists, the certificates and the zones that
            // stopped, so it needs the right to read this machine. Everybody can learn that the
            // server lives.
            let node = Touched::Section(Section::Node, Level::View);
            if !caller.rights.allows(&node) {
                return Json(Liveness { live: true }).into_response();
            }
            part = Some(caller.clone()).filter(|caller| !caller.views_every_file());
        }
        if let Err(problem) = read {
            let status = problem.status;
            let mut answer = problem.into_response();
            // The cookie goes only where it is what proved nobody: a 401, and no bearer token in
            // front of it. A live session beside a wrong token, a 429 or an error of the store
            // proves nothing about the session. Found by review.
            if status == StatusCode::UNAUTHORIZED.as_u16()
                && auth::judged_by_session(door, &headers)
            {
                let cleared = auth::session_cookie(door, "", 0);
                answer.headers_mut().insert(header::SET_COOKIE, cleared);
            }
            return answer;
        }
    }
    let snapshot = state.live.snapshot();

    // The report holds what each section says of itself, so an account reads the entries of the parts
    // that it can view.
    let views = |section| {
        part.as_ref()
            .is_none_or(|caller| caller.covers(crate::guard::Needs::view(section)))
    };
    let sees_zone = |id: &str| {
        part.as_ref().is_none_or(|caller| {
            let id = zone::ZoneId::new(id).ok();
            id.is_some_and(|id| caller.sees(&snapshot, &id))
        })
    };

    // On a blocking thread, because SQLite is synchronous. One row, found by an
    // index, so a monitoring system polling this costs almost nothing.
    let config = std::sync::Arc::clone(&state.config);
    let refused = tokio::task::spawn_blocking(move || config.last_failure()).await;
    let last_failure = match refused {
        Ok(Ok(Some(row))) => row
            .problem
            .zip(row.revision)
            .map(|(problem, revision)| Failure {
                revision,
                problem: match part {
                    Some(_) => String::from(super::revisions::REFUSED),
                    None => problem,
                },
                at: row.finished_at.unwrap_or(row.received_at),
            }),
        Ok(Ok(None)) => None,
        // A history that cannot be read is not a server that cannot answer. The
        // liveness answer is the point of this endpoint, so it still answers,
        // and the log carries the reason.
        Ok(Err(error)) => {
            tracing::warn!(target: "api::routes", %error, "could not read the last refusal for /health");
            None
        }
        Err(error) => {
            tracing::warn!(target: "api::routes", error = %crate::problem::ended(&error), "the read of the last refusal did not finish");
            None
        }
    };

    // On a blocking thread too: the zones read the record of the revision from the disk.
    let config = std::sync::Arc::clone(&state.config);
    let snap = std::sync::Arc::clone(&snapshot);
    let zones = match tokio::task::spawn_blocking(move || config.zones().zone_states(&snap)).await {
        Ok(states) => zone_health(states, &snapshot.secondaries),
        Err(error) => {
            tracing::warn!(target: "api::routes", error = %crate::problem::ended(&error), "the read of the zones for /health did not finish");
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
    let zones = with_unchecked(&snapshot.zones, &snapshot.secondaries, zones);
    let zones = with_ends(&snapshot.zones, &snapshot.secondaries, zones, wall);
    let views_every_zone = part.as_ref().is_none_or(|caller| caller.views_every_zone());
    let looks = state.signing_looks.as_ref().map(|looks| looks.load());
    let of_signing = state.signing.as_ref().map(|report| {
        crate::signing_health::zones_of(
            &snapshot.zones,
            &report.load(),
            looks.as_deref().map(|looks| &**looks),
            UnixSeconds::of(wall),
            views_every_zone,
        )
    });
    let zones = zones
        .into_iter()
        .filter(|entry| sees_zone(&entry.zone))
        .map(|entry| match &part {
            None => entry,
            Some(caller) => ZoneHealth {
                reason: caller.state_reason(
                    &state,
                    entry.state == ZoneHealthState::Unsettled,
                    entry.reason,
                ),
                ..entry
            },
        })
        // Their reasons are fixed texts that name no other zone, so no words stand in place of them.
        .chain((of_signing.into_iter().flatten()).filter(|entry| sees_zone(&entry.zone)))
        .collect();
    // The state of the query log, its reports and the health of its flow in one read, so
    // `query_log` and `telemetry` never disagree.
    let reports = state.queries.as_ref().map(query_log::LogStore::reports);
    let tokens_ending_soon = tokens_ending_soon(&state).await;
    Json(Health {
        tokens_ending_soon,
        live: true,
        revision: snapshot.revision,
        listen: snapshot
            .node
            .listen()
            .iter()
            .map(ToString::to_string)
            .collect(),
        upstreams: views(Section::Resolver).then(|| snapshot.server.forwarders().len()),
        query_log: QueryLogHealth::of(reports.as_ref().map(|(reports, _)| reports.lifecycle)),
        telemetry: reports.as_ref().map(|(reports, health)| {
            crate::telemetry_health::TelemetryHealth::of(&snapshot.node, reports, health.as_ref())
        }),
        last_failure,
        blocking: state
            .blocking
            .as_ref()
            .filter(|_| views(Section::Blocking))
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
                    // The suffixes of the forwards of `server.toml`.
                    signatures_stripped: match views(Section::Resolver) {
                        true => report.stripping,
                        false => Vec::new(),
                    },
                    no_answer: match views(Section::Resolver) {
                        true => report.no_answer,
                        false => Vec::new(),
                    },
                    negative_trust_anchors: match views(Section::Resolver) {
                        true => negative_health(
                            snapshot.server.negative_anchors(),
                            wall,
                            clock,
                            &state.lifted.load(),
                        ),
                        false => Vec::new(),
                    },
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
            .and_then(|report| discovery_health(&report.load()))
            .map(|found| match views(Section::Zones) {
                true => found,
                // The addresses come from the records of a zone of this server, and the rest of the
                // report says which addresses it holds, or which zone is in the way.
                false => DiscoveryHealth {
                    local_answer: Vec::new(),
                    sets: Vec::new(),
                    problems: Vec::new(),
                    certificate: None,
                    ..found
                },
            }),
        zones,
        withheld_names: match views_every_zone {
            true => crate::signing_health::withheld_of(&snapshot.zones),
            false => Vec::new(),
        },
        signing_clock: (state.zone_clock.as_ref())
            .filter(|_| views_every_zone)
            .and_then(|clock| crate::signing_health::clock_of(*clock.snapshot(), &snapshot.zones)),
        local_root: crate::zone_local_root::health_of(&state, &snapshot, (wall, instant))
            .filter(|_| views(Section::Zones)),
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
        )
        .map(|found| crate::expiry::ExpiryHealth {
            zones: found
                .zones
                .into_iter()
                .filter(|entry| sees_zone(&entry.zone))
                .collect(),
            ..found
        }),
        catalogs: crate::zone_consumer::health_of(&snapshot, state.secondary_refresh.as_ref())
            .into_iter()
            .filter(|entry| sees_zone(&entry.zone))
            .collect(),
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
        tsig_keys: state.tsig_keys.as_ref().and_then(|published| {
            published.load().map(|fault| TsigKeysHealth {
                reason: fault.into(),
            })
        }),
        sign_in: (state.sign_in.as_ref())
            .and_then(crate::SignInNow::get)
            .and_then(SignInHealth::of),
        // What the door knows now, with no file, no wait and no open, so the health never waits
        // on the store of the identity.
        transfer_identity: state
            .transfer_identity
            .as_ref()
            .and_then(|control| TransferIdentityHealth::of(&control.known(), sees)),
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
        )
        .filter(|_| views(Section::Blocking)),
        exposure: exposure_health(&snapshot.node),
        guessed_accounts: match sees {
            Sees::Full => state
                .attempts
                .accounts_past()
                .into_iter()
                .map(|(account, failures)| GuessedAccount { account, failures })
                .collect(),
            Sees::Coarse => Vec::new(),
        },
        tokens_resting_soon: match sees {
            Sees::Full => tokens_resting_soon(&state).await,
            Sees::Coarse => Vec::new(),
        },
        guessed_codes: match sees {
            Sees::Full => guessed_codes(&state).await,
            Sees::Coarse => Vec::new(),
        },
    })
    .into_response()
}

/// The accounts whose second factor somebody guesses at, by name, as they are now. One that has a new password, or that
/// is gone, is not in the list.
async fn guessed_codes(state: &ApiState) -> Vec<GuessedCodes> {
    let past = state.attempts.codes.guessed();
    if past.is_empty() {
        return Vec::new();
    }
    let read = auth::read(state, move |store| {
        let mut found = Vec::new();
        for (id, mark, wrong_codes) in past {
            if let Some(account) = store.account(&id)?.filter(|account| account.mark == mark) {
                found.push(GuessedCodes {
                    account: account.name,
                    wrong_codes,
                });
            }
        }
        found.sort_by(|one, other| one.account.cmp(&other.account));
        Ok::<_, state::StoreError>(found)
    });
    match read.await {
        Ok(Ok(found)) => found,
        Ok(Err(error)) => {
            tracing::error!(target: "api::routes", %error, "the accounts with wrong codes could not be read for the health");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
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
    sources: &[settings::blocking::Source],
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "secret_health_tests.rs"]
mod secret_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "telemetry_health_tests.rs"]
mod telemetry_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tsig_health_tests.rs"]
mod tsig_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "transfer_identity_health_tests.rs"]
mod transfer_identity_health_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "certificate_health_tests.rs"]
mod certificate_health_tests;

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
