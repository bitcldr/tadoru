//! The client identity of zone transfers, as the routes of the API see it: plain types, and the
//! trait of the door that the binary gives them. The store and its key are in a crate above this
//! one in the crate map, so the API names its calls as this trait, and that crate implements it.
//!
//! No type here has a field that can hold a key: the facts are the pin, the fingerprint, the leaf
//! in PEM and its dates.
//!
//! `GET /api/node/transfer-identity` shows the identity, and `POST` makes it or replaces it. On the
//! socket, the kernel's word proves the caller of both where no credential arrived: root and the
//! uid of the server can read and write `pki/transfer-client/` on the disk already. The calls of the
//! door block on the file lock of the store, so they run on a blocking thread, one open and one
//! make at a time, within the wait of the route. A make that outlasts its wait goes on, holds its
//! permit until it ends, and logs its audit line then.

use crate::acts::{self, Ended, What};
use crate::guard::Needs;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tadoru_core::Acting;
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse as _;
use dns_proto::KeyPin;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::problem::Problem;
use crate::routes::{CertificateFingerprints, Sees, now_seconds};
use crate::{ApiState, WRITE_TIMEOUT, auth};

mod hooks;

/// The path of the route.
pub(crate) const PATH: &str = "/api/node/transfer-identity";

/// How long a read waits for the open permit and the open together.
const LOOK_WAIT: Duration = Duration::from_secs(5);

/// The seconds that a `busy` answer asks a client to wait.
const RETRY_BUSY: &str = "5";

/// The target of the audit line of a make, the one of the lines of the store.
const TARGET: &str = "tadoru::transfer_identity";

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
    /// The store did not open: the words say why.
    Unopened(String),
    /// No call opened the store yet, or it is open and a change of it is not settled yet. Its
    /// word is `unopened` too, with no reason. A read opens the store, and settles it.
    Unasked,
}

impl TransferIdentityLook {
    /// The word of the state, as the health names it.
    pub fn word(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Ready(_) => "ready",
            Self::Unreadable(_) => "unreadable",
            Self::Unopened(_) | Self::Unasked => "unopened",
        }
    }

    /// Why the identity cannot serve, where it cannot.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Absent | Self::Ready(_) | Self::Unasked => None,
            Self::Unreadable(reason) | Self::Unopened(reason) => Some(reason),
        }
    }
}

/// What a make asks of the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityAsk {
    /// A new identity where none is in force.
    Make,
    /// A new identity in the place of the one in force, whatever that one is.
    Replace,
    /// A replace of the identity that the caller saw alone: its pin, or `None` where the caller
    /// saw no identity that reads. The store compares it with the identity in force under the lock
    /// of the change.
    ReplaceSeen(Option<KeyPin>),
}

impl IdentityAsk {
    /// Whether a make for this ask replaces the identity in force, as the audit line says it.
    fn replaces(self) -> bool {
        match self {
            Self::Make => false,
            Self::Replace | Self::ReplaceSeen(_) => true,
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
    /// A replace of the identity that the caller saw, where another one is in force: the pin of
    /// that one, or `None` where none that reads is in force. Nothing changed.
    Moved(Option<KeyPin>),
    /// A backup or another change held the store until the deadline, so no change started.
    Busy(String),
    /// The store did not open.
    Unopened(String),
    /// The change did not take, and the store owes nothing: the identity of before stands.
    Unwritten(String),
    /// The outcome is not known: the store owes a put-back of the old `current`, of this change or
    /// of one before, which failed or which a wait past the deadline left owed, or the new
    /// `current` was committed and did not read back.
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

    /// What `ask` asks, waiting for the store until `deadline` at most. The deadline admits work:
    /// work that the store started goes on past it.
    fn make(
        &self,
        ask: IdentityAsk,
        deadline: Instant,
    ) -> Result<TransferIdentityMade, TransferIdentityRefusal>;
}

/// The door of the API over the client identity, the one permit of an open of its store, and the
/// one permit of a make. Every clone shares the door and the permits.
#[derive(Clone)]
pub struct IdentityControl {
    door: Arc<dyn IdentityDoor>,
    /// One open of the store at a time from the API. A worker holds it until its open ends, also
    /// past the wait of the read that started it.
    opening: Arc<Semaphore>,
    /// How long a read waits for the permit and the open together.
    look_wait: Duration,
    /// One make at a time from the API. A worker holds it until its make ends and its audit line
    /// is logged, also past the wait of the request that started it.
    changing: Arc<Semaphore>,
    /// How long a make waits for its worker.
    wait: Duration,
}

/// What one read found: the look, or why it has none.
enum Looked {
    Look(TransferIdentityLook),
    /// Another open held the permit, the store was held, or the open did not end within the wait.
    Busy,
    Unopened(String),
}

/// How the worker of one make ended.
enum Worked {
    Made(TransferIdentityMade),
    Refused(TransferIdentityRefusal),
    /// The worker started at or past the deadline of the store, and called no door.
    Skipped,
}

/// What one make came to, as its request sees it.
enum Making {
    Worked(Worked),
    /// Another make holds the permit.
    Running,
    /// The worker did not answer within the wait. It goes on, and logs how it ended.
    Late,
    /// The worker ended with no answer, so whether the make took is not known.
    Lost(tadoru_core::TaskEnded),
}

impl IdentityControl {
    /// The control over `door`.
    pub fn new(door: Arc<dyn IdentityDoor>) -> Self {
        Self {
            door,
            opening: Arc::new(Semaphore::new(1)),
            look_wait: LOOK_WAIT,
            changing: Arc::new(Semaphore::new(1)),
            wait: WRITE_TIMEOUT,
        }
    }

    /// The same, where a read waits `wait`, for the tests of an open that outlasts it.
    #[must_use]
    pub fn with_look_wait(mut self, wait: Duration) -> Self {
        self.look_wait = wait;
        self
    }

    /// The same, where a make waits `wait` for its worker, for the tests of a make that outlasts
    /// it. The store still admits the make until three quarters of that wait.
    #[must_use]
    pub fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// One make of `ask`, asked by `by`, or the problem of an audit that took no row. It takes the one make permit, and
    /// its worker holds it until it ends. The worker calls no door where it starts at or past the
    /// deadline of the store, because the blocking pool can queue it for that long. It logs the
    /// audit line whatever the request does meanwhile, also after its wait passed or its client
    /// went, and also where it unwinds.
    async fn make(
        &self,
        state: &ApiState,
        by: &Acting,
        ask: IdentityAsk,
        bound: Option<crate::RequestBound>,
    ) -> Result<Making, Problem> {
        let Ok(permit) = Arc::clone(&self.changing).try_acquire_owned() else {
            return Ok(Making::Running);
        };
        let actor = by.id().to_owned();
        // A stall of the runtime can bring the request here past its bound, before the timer of
        // the bound fired. Then no worker starts, and the answer says that this request wrote
        // nothing. The row of the act can take the rest of the bound too, so the bound counts again
        // after it.
        let passed = || bound.as_ref().is_some_and(crate::RequestBound::passed);
        if passed() {
            audit(&actor, ask.replaces(), &Worked::Skipped);
            return Ok(Making::Worked(Worked::Skipped));
        }
        let begun = acts::begin(state, by, What::MakeIdentity).await?;
        if passed() {
            audit(&actor, ask.replaces(), &Worked::Skipped);
            begun.end(make_ended(&Ok(Worked::Skipped))).await;
            return Ok(Making::Worked(Worked::Skipped));
        }
        // From the spawn on, the worker outlasts the request, so the bound answers `uncertain` in
        // place of its bare 503.
        if let Some(bound) = &bound {
            bound.answer_late_with(late);
        }
        let start = tokio::time::Instant::now();
        let until = start + self.wait;
        // The worker and the store admit the make until the bound of the request at most, so a
        // worker that a preemption or the queue of the blocking pool holds past the bound writes
        // nothing.
        let deadline = match &bound {
            Some(bound) => {
                store_deadline(start.into_std(), self.wait).min(bound.until().into_std())
            }
            None => store_deadline(start.into_std(), self.wait),
        };
        let door = Arc::clone(&self.door);
        let worker = tokio::task::spawn_blocking(move || {
            let audit = Audit {
                actor,
                replace: ask.replaces(),
                logged: false,
                _permit: permit,
            };
            hooks::starting(&door, deadline);
            let worked = match Instant::now() < deadline {
                true => match door.make(ask, deadline) {
                    Ok(made) => Worked::Made(made),
                    Err(refusal) => Worked::Refused(refusal),
                },
                false => Worked::Skipped,
            };
            audit.log(&worked);
            worked
        });
        // The task of the act ends its row, also after the wait of the request.
        let worker = begun.run(worker, make_ended);
        Ok(match tokio::time::timeout_at(until, worker).await {
            Ok(Ok(Ok(worked))) => Making::Worked(worked),
            Ok(Ok(Err(error))) => Making::Lost(crate::problem::ended(&error)),
            // No answer: the wait passed, or the task that hands it on ended.
            Ok(Err(_)) | Err(_) => Making::Late,
        })
    }

    /// What the door knows now, as the health reads it: no file, no wait, and no open of a store
    /// that is not open.
    pub(crate) fn known(&self) -> TransferIdentityLook {
        self.door.known()
    }

    /// The look of the door. A store that is open answers at once. Else the read takes the one
    /// open permit and opens the store on a blocking thread, within the one wait of the read. The
    /// store admits the open until three quarters of that wait, so an open that it lets in late
    /// starts no clean-up after the read gave up.
    async fn look(&self) -> Looked {
        let known = self.door.known();
        if !needs_open(&known) {
            return Looked::Look(known);
        }
        let start = tokio::time::Instant::now();
        let until = start + self.look_wait;
        let deadline = store_deadline(start.into_std(), self.look_wait);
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
        if !needs_open(&known) {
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
            Ok(Ok(Err(TransferIdentityRefusal::Exists | TransferIdentityRefusal::Moved(_)))) => {
                Looked::Unopened(String::from("the open of the store answered as a make"))
            }
            Ok(Err(_)) => {
                Looked::Unopened(String::from("the open of the store ended with no answer"))
            }
        }
    }
}

/// Whether a read opens the door for `known`: a store that did not open, one that no call opened
/// yet, and one whose change is not settled.
fn needs_open(known: &TransferIdentityLook) -> bool {
    matches!(
        known,
        TransferIdentityLook::Unopened(_) | TransferIdentityLook::Unasked
    )
}

/// The deadline of admission that the store gets for a call that waits `wait` from `start`: three
/// quarters of the wait. The rest of the wait is for the work that the store let in before it,
/// such as a new key, two files and their syncs, so the store starts nothing after the answer.
fn store_deadline(start: Instant, wait: Duration) -> Instant {
    start + wait * 3 / 4
}

/// The audit of the worker of one make, which holds the one make permit. It logs the line, then
/// frees the permit, as the worker ends, also where the worker unwinds: then `current` may have
/// moved, so the line says `uncertain`, whether or not a request still waits for the worker.
struct Audit {
    actor: String,
    replace: bool,
    logged: bool,
    /// Freed after the line, as the last field drops.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Audit {
    /// Log how the make ended, then free the permit.
    fn log(mut self, worked: &Worked) {
        audit(&self.actor, self.replace, worked);
        self.logged = true;
    }
}

impl Drop for Audit {
    fn drop(&mut self) {
        if !self.logged {
            audit(
                &self.actor,
                self.replace,
                &Worked::Refused(TransferIdentityRefusal::Uncertain(String::new())),
            );
        }
    }
}

/// The audit line of one make: who asked, what, and how it ended, with the new pin where it made
/// one. The pin is public. The line holds no key, no PEM and no reason of the store.
fn audit(actor: &str, replace: bool, worked: &Worked) {
    let outcome = match worked {
        Worked::Made(made) => {
            let pin = CertificateFingerprints::from(&made.facts.fingerprints).public_key_sha256;
            let replaced = match made.replaced {
                TransferIdentityReplaced::Nothing => "nothing",
                TransferIdentityReplaced::Readable => "readable",
                TransferIdentityReplaced::Unreadable => "unreadable",
            };
            tracing::info!(
                target: TARGET,
                actor,
                replace,
                outcome = "made",
                public_key_sha256 = %pin,
                replaced,
                "a make of the client identity of transfers"
            );
            return;
        }
        Worked::Refused(TransferIdentityRefusal::Exists) => "exists",
        Worked::Refused(TransferIdentityRefusal::Unreadable(_)) => "unreadable",
        Worked::Refused(TransferIdentityRefusal::Moved(_)) => "moved",
        Worked::Refused(TransferIdentityRefusal::Busy(_)) => "busy",
        Worked::Refused(TransferIdentityRefusal::Unopened(_)) => "unopened",
        Worked::Refused(TransferIdentityRefusal::Unwritten(_)) => "unwritten",
        Worked::Refused(TransferIdentityRefusal::Uncertain(_)) => "uncertain",
        Worked::Skipped => "skipped",
    };
    tracing::info!(
        target: TARGET,
        actor,
        replace,
        outcome,
        "a make of the client identity of transfers"
    );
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

/// A client identity of transfers that a make wrote: the fields of the read, and what it replaced.
#[derive(Debug, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[schema(as = TransferIdentityMade)]
pub struct MadeTransferIdentity {
    /// SHA-256 over the `SubjectPublicKeyInfo` of the new leaf, in padded standard base64: the new
    /// pin.
    pub public_key_sha256: String,
    /// SHA-256 over the DER of the new leaf, as pairs of uppercase hexadecimal digits split by
    /// colons.
    pub certificate_sha256: String,
    /// The new leaf alone, one block of PEM.
    pub certificate: String,
    /// `notBefore` of the new leaf, in Unix seconds.
    pub not_before: i64,
    /// `notAfter` of the new leaf, in Unix seconds.
    pub not_after: i64,
    /// True where the make took the place of an identity, readable or not. Each primary that
    /// pinned the old one refuses this node until it gets the new pin.
    pub replaced: bool,
}

impl From<TransferIdentityMade> for MadeTransferIdentity {
    fn from(made: TransferIdentityMade) -> Self {
        let TransferIdentity {
            public_key_sha256,
            certificate_sha256,
            certificate,
            not_before,
            not_after,
        } = TransferIdentity::from(made.facts);
        Self {
            public_key_sha256,
            certificate_sha256,
            certificate,
            not_before,
            not_after,
            replaced: match made.replaced {
                TransferIdentityReplaced::Nothing => false,
                TransferIdentityReplaced::Readable | TransferIdentityReplaced::Unreadable => true,
            },
        }
    }
}

/// The body of `POST /api/node/transfer-identity`: `{}`, or `{"replace": true}` with or without a
/// `pin`. The route reads it with a fixed reader of its own, so this type is for the document alone.
#[derive(Debug, utoipa::ToSchema)]
pub struct TransferIdentityAsk {
    /// `true` makes a new identity in the place of the one in force, readable or not, with a new
    /// pin. Each primary that pins the old one then refuses this node until it gets the new pin.
    /// `false`, or no member, makes one only where none is in force.
    #[schema(nullable = false)]
    pub replace: Option<bool>,
    /// The pin that you saw, `public_key_sha256` of `GET`, or `null` where you saw no identity that
    /// reads. It goes only with `"replace": true`. The server then replaces the identity only where
    /// that is still so, and refuses with `409 transfer-identity-moved` where it is not. With no
    /// `pin`, a replace takes the place of whatever is in force.
    pub pin: Option<String>,
}

/// The client identity of transfers that this node shows to a primary that asks for a client
/// certificate: its pin, its fingerprint, its certificate and its dates. No key: no route returns
/// one. The first read after a start can open the store. A read while a change of the store is not
/// settled settles the store first, and never names the identity of before the change: where the
/// settle cannot take the store within the wait of the read, it answers busy.
///
/// Role: `operator` or `admin`. On the socket, the server's own uid or root needs no credential.
#[utoipa::path(
    get,
    path = "/api/node/transfer-identity",
    tag = "configuration",
    responses(
        (status = 200, body = TransferIdentity, description = "The identity in force", example = json!({"public_key_sha256": "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=", "certificate_sha256": "3F:9A:...:C1", "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n", "not_before": 1796000000, "not_after": 2111360000})),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "An account that is not allowed to read this"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-absent`: the node made no client identity yet"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-unreadable`: the identity in force does not read. `transfer-identity-unopened`: the store did not open. For both, an admin or the socket of the server's own user reads the reason in `detail`, and an operator reads fixed words in its place. `transfer-identity-busy`: a backup or another change held the store, a change before did not settle and this read could not settle it, or the open did not end within 5 seconds, with `Retry-After: 5`. The read names no pin while a change is not settled. `unavailable`: nothing answers the route"),
    ),
)]
pub(crate) async fn read_transfer_identity(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> axum::response::Response {
    // The kernel's word stands for an operator, which reads the identity.
    let caller = match auth::reader_or_socket(
        &state,
        &headers,
        local,
        client,
        Needs::modify(Section::Node),
        now_seconds,
    )
    .await
    {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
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
                Sees::Full => format!(
                    "the client identity of transfers does not read: {reason}. {REPLACE_ADVICE}"
                ),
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
        // A door that opened and still names no state that stands for the disk is a change that
        // is not settled yet.
        Looked::Look(TransferIdentityLook::Unasked) | Looked::Busy => {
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

/// The advice of the API for an identity that does not read.
const REPLACE_ADVICE: &str = "`POST /api/node/transfer-identity` with `{\"replace\": true, \
     \"pin\": null}` makes a new one, with a new pin, and each primary that pins the old one then \
     refuses this node until it gets the new pin";

/// Make the client identity of transfers of this node, or with `{"replace": true}` make a new one in
/// the place of the one in force. A replace gives a new pin: each primary that pins the old one
/// refuses this node until it gets the new one. No answer and no line of the log holds the key.
///
/// Send the `pin` that you saw with a replace. Another admin can replace the identity between your
/// read and your request, and a replace with no `pin` then destroys the key of that admin.
///
/// One make runs at a time. A make that outlasts the wait of its request goes on, and the log says
/// how it ended: read `GET` and compare the pin before you send a replace again.
///
/// Role: `admin`. On the socket, the server's own uid or root needs no credential. A token or a
/// session sent on the socket is judged by its role.
#[utoipa::path(
    post,
    path = "/api/node/transfer-identity",
    tag = "configuration",
    request_body(content = TransferIdentityAsk, description = "`{}`, or `{\"replace\": true}`, which can also hold `pin`. `{\"replace\": false}` is the same as `{}`. No other member", example = json!({"replace": true, "pin": "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="})),
    responses(
        (status = 201, body = MadeTransferIdentity, description = "The new identity in force, and whether it replaced one", example = json!({"public_key_sha256": "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8=", "certificate_sha256": "3F:9A:...:C1", "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n", "not_before": 1796000000, "not_after": 2111360000, "replaced": true})),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not JSON, or is empty. The problem holds nothing of the body"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "A caller who is not an admin, or a session with no forgery token"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-exists`: a make without `replace` where an identity is in force. `transfer-identity-unreadable`: a make without `replace` where the identity in force does not read. A replace makes a new one, with a new pin: send it with the `pin` that `GET` shows, or with `\"pin\": null` where the identity does not read. `transfer-identity-moved`: a replace whose `pin` is not the one in force. Nothing changed, and `detail` names the pin in force where one reads. Read `GET`, and ask again"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "`unreadable-body`: the body is not one object, names a member twice, names a member other than `replace` and `pin`, holds a `replace` that is not a boolean, holds a `pin` that is not a pin or `null`, or holds a `pin` without `\"replace\": true`. The problem holds nothing of the body"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "`busy`: another make runs. The answer carries `Retry-After: 1`"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "`transfer-identity-busy`: a backup or another change held the store until the deadline of this request, or the server could not start the make before then, so no change of the identity started, with `Retry-After: 5`. `transfer-identity-unopened`: the store did not open. `transfer-identity-unwritten`: the change did not take, and the identity of before stands. `transfer-identity-uncertain`: whether the change took is not known, or the make did not answer within 20 seconds, or within the 35 seconds of the request: read `GET` and compare the pin before a replace. `unavailable`: nothing answers the route"),
    ),
)]
pub(crate) async fn make_transfer_identity(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    bound: Option<axum::Extension<crate::RequestBound>>,
    // Read after the credential is checked, so a stranger learns about their rights first.
    body: axum::body::Bytes,
) -> axum::response::Response {
    let by = match maker(&state, &headers, local, client).await {
        Ok(by) => by,
        Err(problem) => return problem.into_response(),
    };
    let ask = match ask_of(&headers, &body) {
        Ok(ask) => ask,
        Err(problem) => return problem.into_response(),
    };
    let Some(control) = state.transfer_identity.clone() else {
        return Problem::unavailable("nothing answers the client identity of transfers")
            .into_response();
    };
    let wait = control.wait;
    let bound = bound.map(|axum::Extension(bound)| bound);
    match control.make(&state, &by, ask, bound).await {
        Ok(making) => made_answer(making, wait),
        Err(problem) => problem.into_response(),
    }
}

/// Who asks for a make, as the audit line names them: the kernel's word on the socket where no
/// credential arrived, and otherwise a credential of an admin, with the forgery token of a session.
/// The guard checks the same first, and this holds the handler to it on its own. `FromSocket` holds
/// a word of the socket's door alone.
async fn maker(
    state: &ApiState,
    headers: &HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
) -> Result<Acting, Problem> {
    if let Some(local) = local.0
        && !auth::presented(crate::Door::Socket, headers)
    {
        auth::kernel_for_admin(client)?;
        return Ok(Acting::socket(local.actor()));
    }
    let caller = auth::writer(state, headers, client, Needs::Admin, now_seconds).await?;
    Ok(caller.acting)
}

/// The detail of each refusal of a body but the one of a `pin` of a wrong shape.
const BODY_WORDS: &str = "the body is `{}` or `{\"replace\": true}`, and `{\"replace\": false}` is the \
                          same as `{}`. A `pin` goes only with `\"replace\": true`. This answer \
                          repeats no part of the body";

/// The detail of the refusal of a `pin` of a wrong shape.
const PIN_WORDS: &str = "`pin` is the pin that you saw, 44 characters of base64 as `public_key_sha256` \
                         of `GET` shows it, or null where you saw no identity that reads. This \
                         answer repeats no part of the body";

/// What the body asks: `{}` or `{"replace": false}` is a make, and `{"replace": true}` a replace,
/// of the identity that `pin` names alone where the body holds one. A `pin` can be a key pasted
/// into the wrong field, so each refusal has a fixed detail, and no member name and no
/// value of the body comes back. The text is checked for a member named twice, because the parsed
/// value keeps only the last one.
fn ask_of(headers: &HeaderMap, body: &[u8]) -> Result<IdentityAsk, Problem> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(crate::problem::says_json);
    if !json {
        return Err(Problem::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "wrong-content-type",
            "This route takes application/json",
            "send `content-type: application/json` with the body",
        ));
    }
    let refused = |status, detail: &str| {
        Problem::new(
            status,
            "unreadable-body",
            "The body is not one this route can use",
            detail,
        )
    };
    let unreadable = |status| refused(status, BODY_WORDS);
    let text = std::str::from_utf8(body).map_err(|_| unreadable(StatusCode::BAD_REQUEST))?;
    let value = serde_json::from_str::<serde_json::Value>(text)
        .map_err(|_| unreadable(StatusCode::BAD_REQUEST))?;
    let serde_json::Value::Object(members) = value else {
        return Err(unreadable(StatusCode::UNPROCESSABLE_ENTITY));
    };
    if crate::routes::names_one_thing_twice(text, std::iter::empty()) {
        return Err(unreadable(StatusCode::UNPROCESSABLE_ENTITY));
    }
    match (members.len(), members.get("replace"), members.get("pin")) {
        (0, ..) | (1, Some(serde_json::Value::Bool(false)), _) => Ok(IdentityAsk::Make),
        (1, Some(serde_json::Value::Bool(true)), _) => Ok(IdentityAsk::Replace),
        (2, Some(serde_json::Value::Bool(true)), Some(pin)) => match pin {
            serde_json::Value::Null => Ok(IdentityAsk::ReplaceSeen(None)),
            serde_json::Value::String(text) => KeyPin::from_text(text)
                .map(|pin| IdentityAsk::ReplaceSeen(Some(pin)))
                .ok_or_else(|| refused(StatusCode::UNPROCESSABLE_ENTITY, PIN_WORDS)),
            _ => Err(refused(StatusCode::UNPROCESSABLE_ENTITY, PIN_WORDS)),
        },
        _ => Err(unreadable(StatusCode::UNPROCESSABLE_ENTITY)),
    }
}

/// The answer of one make. Only an admin or the socket of the server's own user reaches a make,
/// and both see the reason of the store, which names paths under the state root.
/// How a make ended for the audit, with the new pin of an identity that it made.
fn make_ended(worked: &Result<Worked, tokio::task::JoinError>) -> Ended {
    match worked {
        Ok(Worked::Made(made)) => Ended::DoneAs(
            CertificateFingerprints::from(&made.facts.fingerprints)
                .public_key_sha256
                .to_string(),
        ),
        Ok(Worked::Skipped) => Ended::Failed("not-started"),
        Ok(Worked::Refused(refusal)) => match refusal {
            TransferIdentityRefusal::Exists => Ended::Failed("transfer-identity-exists"),
            TransferIdentityRefusal::Unreadable(_) => Ended::Failed("transfer-identity-unreadable"),
            TransferIdentityRefusal::Moved(_) => Ended::Failed("transfer-identity-moved"),
            TransferIdentityRefusal::Busy(_) => Ended::Failed("busy"),
            TransferIdentityRefusal::Unopened(_) => Ended::Failed("unopened"),
            TransferIdentityRefusal::Unwritten(_) => Ended::Failed("unwritten"),
            TransferIdentityRefusal::Uncertain(_) => Ended::Unknown,
        },
        Err(_) => Ended::Unknown,
    }
}

fn made_answer(making: Making, wait: Duration) -> axum::response::Response {
    let refused = match making {
        Making::Worked(Worked::Made(made)) => {
            return (StatusCode::CREATED, Json(MadeTransferIdentity::from(made))).into_response();
        }
        Making::Worked(Worked::Refused(refusal)) => refusal,
        Making::Worked(Worked::Skipped) => {
            return not_let_in(
                "this request was not let in before its deadline, so it wrote nothing. An earlier \
                 answer of `uncertain` can still hold. Read `GET` before you send a replace",
            );
        }
        Making::Running => {
            let mut response = Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "busy",
                "Another request of this kind is running",
                "another make of the client identity of transfers is running. Try again in a \
                 second",
            )
            .into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return response;
        }
        Making::Late => {
            return uncertain(format!(
                "the make did not answer within {} seconds. It can still end, and its result goes \
                 to the log. Wait, then read `GET` and compare the pin, before you send a replace \
                 again",
                wait.as_secs()
            ));
        }
        Making::Lost(ended) => {
            tracing::warn!(target: TARGET, %ended, "a make of the client identity of transfers ended with no answer");
            return uncertain(format!(
                "the make ended with no answer: {ended}. Whether it took is not known. Read `GET` \
                 and compare the pin, before you send a replace again"
            ));
        }
    };
    match refused {
        TransferIdentityRefusal::Exists => Problem::new(
            StatusCode::CONFLICT,
            "transfer-identity-exists",
            "The node has a client identity of transfers",
            "the node has a client identity of transfers in force, and a make without `replace` \
             keeps it. To make a new one, read `GET`, then send `\"replace\": true` with that `pin`. \
             It has a new pin, and each primary that pins the old one then refuses this node until \
             it gets the new pin",
        )
        .into_response(),
        TransferIdentityRefusal::Unreadable(reason) => Problem::new(
            StatusCode::CONFLICT,
            "transfer-identity-unreadable",
            "The client identity of transfers does not read",
            format!(
                "the client identity of transfers in force does not read, and a make without \
                 `replace` keeps it: {reason}. `{{\"replace\": true, \"pin\": null}}` makes a \
                 new one, with a new pin, and each primary that pins the old one then \
                 refuses this node until it gets the new pin"
            ),
        )
        .into_response(),
        TransferIdentityRefusal::Moved(in_force) => Problem::new(
            StatusCode::CONFLICT,
            "transfer-identity-moved",
            "The client identity of transfers is not the one that you saw",
            format!(
                "{}, which is not what `pin` says that you saw, so nothing changed. Read `GET`, \
                 decide on what it shows, and ask again with that `pin`, or with null where it \
                 shows none",
                match in_force {
                    Some(pin) => format!("the client identity of transfers in force has the pin {pin}"),
                    None => String::from("no client identity of transfers that reads is in force"),
                }
            ),
        )
        .into_response(),
        TransferIdentityRefusal::Busy(_) => not_let_in(
            "this request was not let in before its deadline, so no change of the identity \
             started. A directory of the store that it made can stay, and it holds no key. An \
             earlier answer of `uncertain` can still hold. Read `GET` before you send a replace",
        ),
        TransferIdentityRefusal::Unopened(reason) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer-identity-unopened",
            "The store of the client identity of transfers did not open",
            format!("the store of the client identity of transfers did not open: {reason}"),
        )
        .into_response(),
        TransferIdentityRefusal::Unwritten(reason) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "transfer-identity-unwritten",
            "The client identity of transfers was not changed",
            format!(
                "the change did not take, and the store owes nothing, so the identity of before \
                 stands: {reason}"
            ),
        )
        .into_response(),
        TransferIdentityRefusal::Uncertain(reason) => uncertain(format!(
            "whether the change took is not known: {reason}. The store can still owe a put-back of \
             the old `current`, from this change or from one before, and each next change of the \
             store tries it first, which can fail again. `GET` settles the store first and \
             names the identity that the disk holds, or answers busy while it cannot settle it. \
             Read `GET`, and compare the pin, before you send a replace again"
        )),
    }
}

/// `503 transfer-identity-busy` for a make that the store did not let in, with `Retry-After: 5`.
/// The words speak of this request alone: no worker reads whether an earlier change still owes a
/// put-back.
fn not_let_in(detail: &str) -> axum::response::Response {
    let mut response = Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "transfer-identity-busy",
        "The store of the client identity of transfers is busy",
        detail,
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static(RETRY_BUSY));
    response
}

/// The answer of the bound of a request whose worker still runs.
fn late() -> axum::response::Response {
    uncertain(String::from(
        "the make did not answer within the bound of this request. It can still end, and its \
         result goes to the log. Wait, then read `GET` and compare the pin, before you send a \
         replace again",
    ))
}

fn uncertain(detail: String) -> axum::response::Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "transfer-identity-uncertain",
        "The change of the client identity of transfers is not certain",
        detail,
    )
    .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
