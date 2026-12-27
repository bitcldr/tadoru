//! `GET /api/secrets`: a row for each kind of secret that no account holds, set or not. The task
//! behind the routes finds what each row says. The words of a row are closed sets, and `tadoru
//! secret list` prints the same ones.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use serde::Serialize;
use tadoru_core::{SecretFault, UnixSeconds};
use tokio::sync::oneshot;

use crate::guard::Needs;
use crate::node_secrets::{Asked, SecretAsk, nobody_answers};
use crate::problem::Problem;
use crate::routes::now_seconds;
use crate::{ApiState, auth};

/// A kind of secret that the list has a row for. The set is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListedSecret {
    /// The password of the PKCS #12 file that `tls_pkcs12_file` names.
    TlsPkcs12Password,
    /// The password of the user of the outbound proxy.
    OutboundProxyPassword,
    /// The secret of this server as a client of an OpenID Connect provider.
    OidcClientSecret,
    /// The keys of TSIG, which sign messages between servers.
    TsigKeys,
    /// The key of each account at a certificate authority, with a new key that waits for its
    /// change there.
    AcmeAccountKey,
    /// The key of the certificate from a certificate authority that serves.
    AcmeCertificateKey,
    /// The key of the certificate that the server signed for itself, the one that serves.
    SelfSignedKey,
    /// The key of the client identity of zone transfers.
    TransferIdentityKey,
    /// The keys that sign the zones.
    ZoneSigningKeys,
    /// The token that makes the first administrator.
    SetupToken,
}

impl ListedSecret {
    /// Every kind, in the order of the list.
    pub const ALL: [Self; 10] = [
        Self::TlsPkcs12Password,
        Self::OutboundProxyPassword,
        Self::OidcClientSecret,
        Self::TsigKeys,
        Self::AcmeAccountKey,
        Self::AcmeCertificateKey,
        Self::SelfSignedKey,
        Self::TransferIdentityKey,
        Self::ZoneSigningKeys,
        Self::SetupToken,
    ];

    /// The name, as the list spells it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TlsPkcs12Password => "tls_pkcs12_password",
            Self::OutboundProxyPassword => "outbound_proxy_password",
            Self::OidcClientSecret => "oidc_client_secret",
            Self::TsigKeys => "tsig_keys",
            Self::AcmeAccountKey => "acme_account_key",
            Self::AcmeCertificateKey => "acme_certificate_key",
            Self::SelfSignedKey => "self_signed_key",
            Self::TransferIdentityKey => "transfer_identity_key",
            Self::ZoneSigningKeys => "zone_signing_keys",
            Self::SetupToken => "setup_token",
        }
    }

    /// Whether all nodes share it, or this node alone has it.
    pub const fn scope(self) -> SecretScope {
        match self {
            Self::OidcClientSecret | Self::TsigKeys | Self::ZoneSigningKeys => SecretScope::Cluster,
            Self::TlsPkcs12Password
            | Self::OutboundProxyPassword
            | Self::AcmeAccountKey
            | Self::AcmeCertificateKey
            | Self::SelfSignedKey
            | Self::TransferIdentityKey
            | Self::SetupToken => SecretScope::Node,
        }
    }

    /// The command that changes it. `None` where no one command does: the server renews the key of
    /// a certificate itself, a zone rolls its keys over, and the first administrator ends the
    /// token.
    pub const fn command(self) -> Option<&'static str> {
        match self {
            Self::TlsPkcs12Password => Some("tadoru secret set tls_pkcs12_password"),
            Self::OutboundProxyPassword => Some("tadoru secret set outbound_proxy_password"),
            Self::OidcClientSecret => Some("tadoru secret set oidc_client_secret"),
            Self::TsigKeys => Some("tadoru tsig add"),
            Self::AcmeAccountKey => Some("tadoru acme rotate-account-key"),
            Self::TransferIdentityKey => Some("tadoru transfer identity --replace"),
            Self::AcmeCertificateKey
            | Self::SelfSignedKey
            | Self::ZoneSigningKeys
            | Self::SetupToken => None,
        }
    }
}

/// Which nodes have a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretScope {
    /// This node alone has it.
    Node,
    /// Every node has the same one.
    Cluster,
}

/// One kind, and what the server found of it. No value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub secret: ListedSecret,
    pub state: ListedState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedState {
    Unset,
    Set { changed_at: Option<UnixSeconds> },
    Unreadable(ListedFault),
}

/// Why a kind does not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedFault {
    /// A file, or a directory above it, fails a check.
    File(SecretFault),
    /// The entry that names the key in force, or the directory of an account, is there, and the
    /// file of its key is not.
    Missing,
    /// The look did not end within its bound, or did not start because another one ran.
    Unfinished,
}

impl ListedFault {
    pub const fn word(self) -> &'static str {
        match self {
            Self::File(fault) => fault.word(),
            Self::Missing => "missing",
            Self::Unfinished => "unfinished",
        }
    }
}

/// Why a secret of the list is unreadable. The words that start with `directory_` are about a
/// directory above the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ListedReason {
    /// The file is a symbolic link.
    Link,
    /// The file has a second name, a hard link.
    HardLink,
    /// The file is not a regular file.
    NotAFile,
    /// Another user than the one that runs the server owns the file.
    WrongOwner,
    /// The mode of the file is not 0600.
    WrongMode,
    /// The file is empty.
    Empty,
    /// The file is larger than the server reads.
    TooLarge,
    /// The file is not UTF-8.
    NotUtf8,
    /// The file holds a character that the secret cannot hold, such as a NUL or a line break.
    BadCharacter,
    /// The file, or the entry that names it, does not open or read.
    Unread,
    /// A directory above the file is a symbolic link.
    DirectoryLink,
    /// A directory above the file is not a directory.
    DirectoryNotADirectory,
    /// Another user than the one that runs the server owns a directory above the file.
    DirectoryWrongOwner,
    /// The mode of a directory above the file is not 0700.
    DirectoryWrongMode,
    /// A directory above the file does not open.
    DirectoryUnread,
    /// The last change did not end in a known state, or the entry that names the key in force names
    /// none.
    Unsettled,
    /// The server expects the file of the key, and it is not there.
    Missing,
    /// The look at the files did not end in time, met more files than it looks at, or did not start
    /// because another look ran. Whether the secret is set is not known. Ask again.
    Unfinished,
}

impl From<ListedFault> for ListedReason {
    fn from(fault: ListedFault) -> Self {
        let fault = match fault {
            ListedFault::File(fault) => fault,
            ListedFault::Missing => return Self::Missing,
            ListedFault::Unfinished => return Self::Unfinished,
        };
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

/// What `GET /api/secrets` answers: every kind, in one order, set or not.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SecretList {
    pub secrets: Vec<ListedEntry>,
}

/// One kind of secret. It holds no value, and no path, length, count or hash of one.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ListedEntry {
    pub name: ListedSecret,
    pub scope: SecretScope,
    /// Whether one is set. `true` with `readable: false` means that a file is there or may be
    /// there.
    pub set: bool,
    /// Whether the server can use it. For the two passwords and the client secret, the server read
    /// the value. For each other kind, the server looked at the files and read none: they pass its
    /// checks of the type, and of the owner and the mode where it checks them. That does not say
    /// that the key inside is good. `false` comes with `reason`.
    pub readable: bool,
    /// The time of the last change of the file, in Unix seconds, and of the newest one where the
    /// kind has several. A restore gives a file a new time. Absent where nothing is set, or where
    /// the time does not read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<i64>)]
    pub changed_at: Option<UnixSeconds>,
    /// Why it is unreadable. Absent where it reads.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ListedReason>,
    /// The command that changes it. Absent where no one command does, such as for the key of a
    /// certificate that the server renews itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub command: Option<&'static str>,
}

impl From<Listed> for ListedEntry {
    fn from(Listed { secret, state }: Listed) -> Self {
        let (set, changed_at, reason) = match state {
            ListedState::Unset => (false, None, None),
            ListedState::Set { changed_at } => (true, changed_at, None),
            ListedState::Unreadable(fault) => (true, None, Some(fault.into())),
        };
        Self {
            name: secret,
            scope: secret.scope(),
            set,
            readable: reason.is_none(),
            changed_at,
            reason,
            command: secret.command(),
        }
    }
}

/// Every secret of the server that no account holds, set or not. No value: no route returns one.
/// The secrets of an account, such as its password, are with the account.
#[utoipa::path(
    get,
    path = "/api/secrets",
    tag = "configuration",
    responses(
        (status = 200, body = SecretList, description = "Every kind of secret, set or not. A look at the files that did not end in time says `unfinished` for the kinds that it did not reach. A read of a file that hangs, as on a disk that does not answer, can make every one of these rows `unfinished`, also of a kind that it reached before. One look runs at a time: a request that comes meanwhile gets `unfinished` for each kind but the two passwords and the client secret", example = json!({"secrets": [{"name": "oidc_client_secret", "scope": "cluster", "set": true, "readable": true, "changed_at": 1763100000, "command": "tadoru secret set oidc_client_secret"}, {"name": "self_signed_key", "scope": "node", "set": true, "readable": false, "reason": "missing"}, {"name": "setup_token", "scope": "node", "set": false, "readable": true}]})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "Nothing answers the routes of the secrets, or the list did not come within its wait"),
    ),
)]
pub(crate) async fn read_secrets(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word has the rights of an operator elsewhere, so it is asked on its own here.
    let read = if local.0.is_some() && !auth::presented(crate::Door::Socket, &headers) {
        auth::kernel_for_admin(client)
    } else {
        auth::reader(&state, &headers, client, Needs::Admin, now_seconds)
            .await
            .map(drop)
    };
    if let Err(problem) = read {
        return problem.into_response();
    }
    let Some(control) = state.node_secrets.clone() else {
        return nobody_answers().into_response();
    };
    let (reply, answer) = oneshot::channel();
    match control.ask(SecretAsk::Every(reply), answer).await {
        Asked::Answered(listed) => Json(SecretList {
            secrets: listed.into_iter().map(ListedEntry::from).collect(),
        })
        .into_response(),
        Asked::Closed => Problem::unavailable(
            "the server is stopping, so nothing answers the list of the secrets",
        )
        .into_response(),
        Asked::Full => Problem::unavailable(
            "the writer of the secrets was busy for the whole wait, so the list did not come. Ask \
             again",
        )
        .into_response(),
        Asked::Unanswered => {
            Problem::unavailable("the list of the secrets did not come in time").into_response()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
