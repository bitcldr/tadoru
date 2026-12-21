//! The client identity of zone transfers, as the routes of the API see it: plain types, and the
//! trait of the door that the binary gives them. The store and its key are in a crate above this
//! one in the crate map, so the API names its calls as this trait, and that crate implements it.
//!
//! No type here has a field that can hold a key: the facts are the pin, the fingerprint, the leaf
//! in PEM and its dates.
//!
//! `GET /api/node/transfer-identity` shows the identity. On the socket, the kernel's word proves
//! its caller where no credential arrived: root and the uid of the server can read and write
//! `pki/transfer-client/` on the disk already. The calls of the door that open the store block on
//! its file lock, so they run on a blocking thread, one at a time, within the wait of the route.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::ApiState;
use crate::auth;
use crate::problem::Problem;
use crate::routes::{CertificateFingerprints, Sees, now_seconds};

mod hooks;

/// The path of the route.
pub(crate) const PATH: &str = "/api/node/transfer-identity";

/// How long a read waits for the open permit and the open together.
const LOOK_WAIT: Duration = Duration::from_secs(5);

/// The seconds that a `busy` answer asks a client to wait.
const RETRY_BUSY: &str = "5";

/// What an identity that reads shows: all of it is public.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferIdentityFacts {
    /// SHA-256 of the leaf, and of its `SubjectPublicKeyInfo`: the pin.
    pub fingerprints: tadoru_core::Fingerprints,
    /// The leaf alone, one block of PEM.
    pub certificate: String,
    /// `notBefore` and `notAfter` of the leaf, in seconds since 1970.
    pub not_before: i64,
    pub not_after: i64,
}

/// What the node knows of its client identity, in one read of the state and of the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferIdentityLook {
    /// The store is open, and the node has made no identity yet.
    Absent,
    /// The store is open, and the identity in force reads.
    Ready(TransferIdentityFacts),
    /// The store is open, and the identity in force does not read: the words say why, with paths
    /// and fixed words alone. Only a replace makes a new one.
    Unreadable(String),
    /// The store did not open, or no call opened it yet.
    Unopened(String),
}

impl TransferIdentityLook {
    /// The word of the state, as the health names it.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ready(_) => "ready",
            Self::Unreadable(_) => "unreadable",
            Self::Unopened(_) => "unopened",
        }
    }

    /// Why the identity cannot serve, where it cannot.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Absent | Self::Ready(_) => None,
            Self::Unreadable(reason) | Self::Unopened(reason) => Some(reason),
        }
    }
}

/// What a make took the place of, as the store decided it under its lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferIdentityReplaced {
    Nothing,
    /// An identity that read.
    Readable,
    /// An identity that did not read.
    Unreadable,
}

/// A new identity, and what it replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferIdentityMade {
    pub facts: TransferIdentityFacts,
    pub replaced: TransferIdentityReplaced,
}

/// Why a door made nothing. Each reason is paths and fixed words alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferIdentityRefusal {
    /// A make without a replace, where an identity is in force.
    Exists,
    /// A make without a replace, where the identity in force does not read.
    Unreadable(String),
    /// A backup or another change held the store until the deadline, so no change started.
    Busy(String),
    /// The store did not open.
    Unopened(String),
    /// The change did not take, and the store owes nothing: the identity of before stands.
    Unwritten(String),
    /// The outcome is not known: the store owes a put-back of the old `current`, which failed.
    Uncertain(String),
}

/// The door of the client identity, over the one handle of the process.
pub trait IdentityDoor: Send + Sync {
    /// The state of the handle and of its store, in one read: no file, no wait.
    fn known(&self) -> TransferIdentityLook;

    /// Open the store where it is not open, then the state, waiting until `deadline` at most. The
    /// refusal is `Busy`, `Unopened`, or `Uncertain` where the wait passed its deadline while the
    /// store owed a put-back of `current`.
    fn opened(&self, deadline: Instant) -> Result<TransferIdentityLook, TransferIdentityRefusal>;

    /// A make, or with `replace` a replace, waiting for the store until `deadline` at most. The
    /// deadline admits work: work that the store started goes on past it.
    fn make(
        &self,
        replace: bool,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal>;
}

/// The door of the API over the client identity, and the one permit of an open of its store. Every
/// clone shares the door and the permit.
#[derive(Clone)]
pub struct IdentityControl {
    door: Arc<dyn IdentityDoor>,
    /// One open of the store at a time from the API. A worker holds it until its open ends, also
    /// past the wait of the read that started it.
    opening: Arc<Semaphore>,
    /// How long a read waits for the permit and the open together.
    look_wait: Duration,
}

/// What one read found: the look, or why it has none.
enum Looked {
    Look(TransferIdentityLook),
    /// Another open held the permit, the store was held, or the open did not end within the wait.
    Busy,
    Unopened(String),
}

impl IdentityControl {
    /// The control over `door`.
    pub fn new(door: Arc<dyn IdentityDoor>) -> Self {
        Self {
            door,
            opening: Arc::new(Semaphore::new(1)),
            look_wait: LOOK_WAIT,
        }
    }

    /// The same, where a read waits `wait`, for the tests of an open that outlasts it.
    #[must_use]
    pub fn with_look_wait(mut self, wait: Duration) -> Self {
        self.look_wait = wait;
        self
    }

    /// The look of the door. A store that is open answers at once. Else the read takes the one
    /// open permit and opens the store on a blocking thread, within the one wait of the read. The
    /// store admits the open until three quarters of that wait, so an open that it lets in late
    /// starts no clean-up after the read gave up.
    async fn look(&self) -> Looked {
        let known = self.door.known();
        if !matches!(known, TransferIdentityLook::Unopened(_)) {
            return Looked::Look(known);
        }
        let start = tokio::time::Instant::now();
        let until = start + self.look_wait;
        let deadline = (start + self.look_wait * 3 / 4).into_std();
        let permit = match Arc::clone(&self.opening).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                hooks::waiting(&self.opening);
                match tokio::time::timeout_at(until, Arc::clone(&self.opening).acquire_owned())
                    .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) | Err(_) => return Looked::Busy,
                }
            }
        };
        // The open that held the permit may have opened the store meanwhile.
        let known = self.door.known();
        if !matches!(known, TransferIdentityLook::Unopened(_)) {
            return Looked::Look(known);
        }
        let door = Arc::clone(&self.door);
        let worker = tokio::task::spawn_blocking(move || {
            let opened = door.opened(deadline);
            drop(permit);
            opened
        });
        match tokio::time::timeout_at(until, worker).await {
            Ok(Ok(Ok(look))) => Looked::Look(look),
            // A store that owes a put-back of `current`, which a change before did not settle,
            // has no identity in force that a read can name until the next ask settles it. So it
            // asks again, as for a held store, rather than to repair a store that opened.
            Ok(Ok(Err(
                TransferIdentityRefusal::Busy(_) | TransferIdentityRefusal::Uncertain(_),
            )))
            | Err(_) => Looked::Busy,
            Ok(Ok(Err(
                TransferIdentityRefusal::Unopened(reason)
                | TransferIdentityRefusal::Unreadable(reason)
                | TransferIdentityRefusal::Unwritten(reason),
            ))) => Looked::Unopened(reason),
            Ok(Ok(Err(TransferIdentityRefusal::Exists))) => {
                Looked::Unopened(String::from("the open of the store answered as a make"))
            }
            Ok(Err(_)) => {
                Looked::Unopened(String::from("the open of the store ended with no answer"))
            }
        }
    }
}

/// The client identity of transfers of this node, all of it public. No field holds a key.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct TransferIdentity {
    /// SHA-256 over the `SubjectPublicKeyInfo` of the leaf, in padded standard base64: the pin,
    /// in the form that `client_certificate` of a transfer rule of a primary takes.
    pub public_key_sha256: String,
    /// SHA-256 over the DER of the leaf, as pairs of uppercase hexadecimal digits split by colons.
    pub certificate_sha256: String,
    /// The leaf alone, one block of PEM.
    pub certificate: String,
    /// `notBefore` of the leaf, in Unix seconds: the floor of the clock gate at the start of the
    /// process that made it, which can be days before the make.
    pub not_before: i64,
    /// `notAfter` of the leaf, in Unix seconds: ten years after `not_before`.
    pub not_after: i64,
}

impl From<TransferIdentityFacts> for TransferIdentity {
    fn from(facts: TransferIdentityFacts) -> Self {
        let CertificateFingerprints {
            certificate_sha256,
            public_key_sha256,
        } = CertificateFingerprints::from(&facts.fingerprints);
        Self {
            public_key_sha256,
            certificate_sha256,
            certificate: facts.certificate,
            not_before: facts.not_before,
            not_after: facts.not_after,
        }
    }
}

/// The client identity of transfers that this node shows to a primary that asks for a client
/// certificate: its pin, its fingerprint, its certificate and its dates. No key: no route returns
/// one. The first read after a start can open the store.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs no credential.
#[utoipa::path(
    get,
    path = "/api/node/transfer-identity",
    tag = "configuration",
    responses(
        (status = 200, body = TransferIdentity, description = "The identity in force", example = json!({"public_key_sha256": "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=", "certificate_sha256": "3F:9A:...:C1", "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n", "not_before": 1796000000, "not_after": 2111360000})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an operator or an admin"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-absent`: the node made no client identity yet"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-unreadable`: the identity in force does not read. `transfer-identity-unopened`: the store did not open. For both, an admin or the socket of the server's own user reads the reason in `detail`, and an operator reads fixed words in its place. `transfer-identity-busy`: a backup or another change held the store, a change before did not settle, or the open did not end within 5 seconds, with `Retry-After: 5`. `unavailable`: nothing answers the route"),
    ),
)]
pub(crate) async fn read_transfer_identity(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word stands for an operator, which reads the identity.
    let caller = match auth::reader_or_socket(&state, &headers, local, client, now_seconds).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    if let Err(problem) = caller.may_read_as_operator() {
        return problem.into_response();
    }
    let Some(control) = state.transfer_identity.clone() else {
        return Problem::unavailable("nothing answers the client identity of transfers")
            .into_response();
    };
    answer(control.look().await, Sees::of(&caller))
}

/// The answer of one read. The reason of an identity that does not read, and of a store that did
/// not open, names paths of the state root, so it goes to a full view alone.
fn answer(looked: Looked, sees: Sees) -> axum::response::Response {
    match looked {
        Looked::Look(TransferIdentityLook::Ready(facts)) => {
            Json(TransferIdentity::from(facts)).into_response()
        }
        Looked::Look(TransferIdentityLook::Absent) => Problem::new(
            StatusCode::NOT_FOUND,
            "transfer-identity-absent",
            "The node has no client identity of transfers",
            "the node made no client identity of transfers yet",
        )
        .into_response(),
        Looked::Look(TransferIdentityLook::Unreadable(reason)) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer-identity-unreadable",
            "The client identity of transfers does not read",
            match sees {
                Sees::Full => format!("the client identity of transfers does not read: {reason}"),
                Sees::Coarse => String::from(
                    "the client identity of transfers does not read. An admin, or the socket of \
                     the server's own user, sees the reason",
                ),
            },
        )
        .into_response(),
        Looked::Look(TransferIdentityLook::Unopened(reason)) | Looked::Unopened(reason) => {
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer-identity-unopened",
                "The store of the client identity of transfers did not open",
                match sees {
                    Sees::Full => format!(
                        "the store of the client identity of transfers did not open: {reason}"
                    ),
                    Sees::Coarse => String::from(
                        "the store of the client identity of transfers did not open. An admin, \
                         or the socket of the server's own user, sees the reason",
                    ),
                },
            )
            .into_response()
        }
        Looked::Busy => {
            let mut response = Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "transfer-identity-busy",
                "The store of the client identity of transfers is busy",
                "a backup or another change held the store of the client identity of transfers, \
                 a change before did not settle, or its open did not end within the wait of this \
                 read. An open that started goes on, and a later read sees its result. Ask again \
                 in 5 seconds",
            )
            .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_BUSY));
            response
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
