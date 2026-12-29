//! What a failure looks like on the wire.
//!
//! `application/problem+json` (RFC 9457), carrying the setting and the line from a
//! [`ConfigError`] when there is one. A validation failure that reaches a person
//! through a web interface has to say which field, and a bare 400 cannot.

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use config::CommandError;
use serde::Serialize;
use settings::ConfigError;
use tadoru_core::Revision;

/// One failure, as RFC 9457 describes it.
///
/// `title` is the same for every failure of a kind, and `detail` is about this one. A
/// client matches on the first and shows the second.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct Problem {
    /// A stable identifier for the kind of failure, as a relative reference.
    #[serde(rename = "type")]
    pub kind: String,
    /// The same sentence for every failure of this kind, for a client to match on.
    pub title: String,
    /// The HTTP status, repeated here so a stored problem document still says what it
    /// was answered with.
    pub status: u16,
    /// What went wrong with this request, in the words a person needs. Where the JSON body of a
    /// route that changes or checks settings, `POST /api/zones` too, names `primary_pins`,
    /// `client_certificate` or `transfer`, these are fixed words that repeat no part of the body,
    /// and the status and the type stay.
    pub detail: String,
    /// The file the failure is about. Absent for a failure about no file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The setting, as it is spelled in the file. This is the field a web
    /// interface puts the message next to. Where `detail` is fixed words for a body that names
    /// a setting of transfers over TLS, the place keeps the keys of the files from its start,
    /// such as `transfer.allow[0]`, and the field is absent where no such key is left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setting: Option<String>,
    /// The line. Present for a failure that came from parsing a file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// What is running now. Present on a conflict, and absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>)]
    pub current_revision: Option<Revision>,
    /// Each source of a `403 needs-admin`, with what its change gives that an admin alone gives.
    /// Absent on every other answer, and where the body names a setting of transfers over TLS, as
    /// the id of a source can come from the body.
    // A boxed slice, as `zones` below.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<GrantedSource>>)]
    pub sources: Option<Box<[GrantedSource]>>,
    /// The ids of the zones that name a catalog zone in `catalog` or `catalog_leaving`, sorted.
    /// Present on `409 catalog-in-use` alone.
    // A boxed slice and not a `Vec`, so a `Problem` stays inside the bound of its size below.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Vec<String>>)]
    pub zones: Option<Box<[String]>>,
    /// The id of the other source that reads the same list file. Present on `409 list-shared` of
    /// `PUT` and `DELETE /api/blocking/sources/{id}/list` alone, and absent on the
    /// `409 already-refused` of a keyed retry, which keeps the words alone.
    // A boxed text and not a `String`, as `command` below, so a `Problem` stays inside the bound of
    // its size below.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub source: Option<Box<str>>,
    /// The id of the command whose outcome is not known: on a `500` of `PUT` and
    /// `DELETE /api/blocking/sources/{id}/list` and of `POST /api/blocking/import` whose write, or
    /// whose record of a refusal, did not end, and on their `503 still-writing`. Send it again with
    /// the same Idempotency-Key, or look for this id in `GET /api/revisions`. Absent on every other
    /// answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub command: Option<Box<str>>,
    /// The earlier ends of the signing of the name, of `PUT /api/zones/{id}/signing`. Present where an
    /// admin has to answer for the old DS records: on the `409 signing-refused` that asks for the answer,
    /// and on the `403 forbidden` of an account that is no admin. Absent on every other answer.
    // Boxed, as `source` above.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<OldDsEnds>)]
    pub old_ds_ends: Option<Box<OldDsEnds>>,
    /// How many seconds to wait, which the answer has in `Retry-After` and not in its body.
    #[serde(skip)]
    pub(crate) wait: Option<std::num::NonZeroU32>,
    /// What the door counts of this answer, which never reaches the wire.
    #[serde(skip)]
    pub(crate) counted: Option<crate::telemetry::Counted>,
}

/// The earlier ends of the signing of a name for which nothing says that the old DS records are gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OldDsEnds {
    /// The mark of all of these ends, for `old_ds_is_gone`. Absent for an account that is no admin.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub mark: Option<String>,
    /// The first ten ends.
    pub ends: Vec<OldDsEnd>,
    /// How many more ends there are.
    pub more: usize,
}

/// One end of the signing of a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct OldDsEnd {
    /// `leave` or `delete`: what ended the signing.
    pub action: crate::signing_override::OverrideAction,
    /// When the server took the change that ended it, in seconds since 1970.
    pub at: i64,
    /// The id of that change.
    pub command: String,
}

// A `Problem` is the error of most handlers, and some enums carry one beside other variants.
// Clippy refuses an enum whose variants differ by more than 200 bytes (`large_enum_variant`), so
// `list_upload::landing::Refusal`, whose other variant can have no size, boxes its own. So a
// `Problem` holds 232 bytes at most, and a new field that passes it fails here, with this reason,
// rather than as that lint in another file. Box the field, or the `Problem` of the enum that the
// lint names.
const _: () = assert!(std::mem::size_of::<Problem>() <= 232);

/// The title of each `409 zone-unloaded`: a secondary that holds no copy, converted to a primary.
pub(crate) const UNLOADED_TITLE: &str = "The secondary zone holds no copy yet";

/// One source of a `403 needs-admin`: its id, and what the change gives that an admin alone gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct GrantedSource {
    /// The id of the source, as `blocking.toml` names it.
    pub id: String,
    /// What the change gives for it.
    pub grant: Grant,
}

/// What a change gives that an admin alone gives, for one source.
///
/// The set is closed: a client that meets another word reads it as a grant it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Grant {
    /// The change marks the source `private = true`, adds a marked one, renames one or points one at
    /// another url.
    Private,
    /// The change adds a url outside the catalog of known lists that the outbound proxy carries, or
    /// sends one there.
    Proxied,
    /// The change sends the source through a proxy, its kind and its address, that no list fetch of
    /// the revision that runs went through.
    Proxy,
}

/// A task of the API that ended without its result, by its id and how it ended. A `500` and a log
/// line name it so, and never by the message of a panic, which the panic hook writes to standard
/// error.
pub(crate) fn ended(error: &tokio::task::JoinError) -> tadoru_core::TaskEnded {
    let id = error.id().to_string().parse().unwrap_or_default();
    match error.is_panic() {
        true => tadoru_core::TaskEnded::panicked(id),
        false => tadoru_core::TaskEnded::cancelled(id),
    }
}

impl Problem {
    /// A failure with nothing but a kind and a sentence.
    pub fn new(status: StatusCode, kind: &str, title: &str, detail: impl Into<String>) -> Self {
        Self {
            kind: format!("/problems/{kind}"),
            title: title.to_string(),
            status: status.as_u16(),
            detail: detail.into(),
            file: None,
            setting: None,
            line: None,
            current_revision: None,
            sources: None,
            zones: None,
            source: None,
            command: None,
            old_ds_ends: None,
            wait: None,
            counted: None,
        }
    }

    /// This problem, counted by the door as `counted`.
    pub(crate) fn counted(self, counted: crate::telemetry::Counted) -> Self {
        Self {
            counted: Some(counted),
            ..self
        }
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "not-found",
            "No such resource",
            detail,
        )
    }

    pub fn bad_request(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "bad-request",
            "The request cannot be read",
            detail,
        )
    }

    /// A caller this server knows, asking for something their role does not
    /// allow. Not a 404: hiding that the resource exists would leave somebody
    /// looking for a typo instead of asking for the role they need.
    pub fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "That is not something this account may do",
            detail,
        )
    }

    /// A store that could not be read or written. Ours, not the caller's.
    pub fn storage(title: &str, error: impl std::fmt::Display) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            title,
            error.to_string(),
        )
    }

    /// The store failed at a point where the server cannot say if it kept a change of the signing. `read` is the
    /// request that says what stands now, and `repeat` the one that gets the answer once the store reads again.
    /// The type `outcome-unknown` is another one: there a restore took the end, and no repeat says more.
    pub fn outcome_unread(
        why: impl std::fmt::Display,
        read: impl std::fmt::Display,
        repeat: &str,
    ) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "outcome-unread",
            "The server cannot say if it kept this change",
            format!(
                "{why}. The change can stand. Send {read}, which says what stands now, before you send \
                 another request. {repeat} answers what the first one did"
            ),
        )
    }

    /// A store failure, as the answer it deserves.
    ///
    /// `StoreError::Refused` is the caller asking the store to hold something it will
    /// not hold, such as a name another account has. That is a 409 and not a 500: a
    /// name collision reported as a server failure sends an operator looking for a
    /// broken database. Everything else here is this server's problem. Found by review.
    pub fn store(title: &str, error: &state::StoreError) -> Self {
        match error {
            state::StoreError::Refused { problem } => {
                Self::new(StatusCode::CONFLICT, "refused", title, problem.clone())
            }
            other => Self::storage(title, other),
        }
    }

    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "That part of the server is not running",
            detail,
        )
    }

    /// A configuration that will not do, with the setting and the line it names.
    pub fn invalid(error: &ConfigError) -> Self {
        // A rule with a name of its own gives its own type, so a client tells it from the other
        // refusals of the same setting without reading `detail`. The kind of a zone and a
        // secondary with no copy are conflicts with the state of the zone, as the view answers
        // them, so the save and the check answer them alike.
        let mut status = StatusCode::UNPROCESSABLE_ENTITY;
        let (kind, title) = match error.rule {
            None => (
                "invalid-configuration",
                "The configuration would not be valid",
            ),
            Some(rule @ settings::Rule::ExpiryPastOn) => (
                rule.token(),
                "The zone holds an expiry time that has passed",
            ),
            Some(rule @ settings::Rule::ExpiryHeld) => {
                (rule.token(), "The zone still holds an expiry time")
            }
            Some(rule @ settings::Rule::ApexNsExpiry) => (
                rule.token(),
                "The apex keeps one NS record with no expiry time",
            ),
            Some(rule @ settings::Rule::SameKind) => {
                (rule.token(), "The zone is of that kind already")
            }
            Some(rule @ settings::Rule::ZoneJournal) => {
                (rule.token(), "A journal is in the way of the convert")
            }
            Some(rule @ settings::Rule::ZoneKind) => {
                status = StatusCode::CONFLICT;
                (rule.token(), crate::zone_kind::TITLE)
            }
            Some(rule @ settings::Rule::ZoneUnloaded) => {
                status = StatusCode::CONFLICT;
                (rule.token(), UNLOADED_TITLE)
            }
            Some(rule @ settings::Rule::ZoneSigned) => {
                status = StatusCode::CONFLICT;
                (rule.token(), "The secondary zone holds a signed copy")
            }
        };
        Self {
            file: Some(error.file.display().to_string()),
            setting: error.setting.clone(),
            line: error.line,
            ..Self::new(status, kind, title, error.problem.clone())
        }
    }

    /// A name, a role or a display name the server will not carry.
    ///
    /// The account version of `invalid`. That one carries the file, the setting and
    /// the line, because a configuration failure is about a file. An account is not
    /// configuration, so there is no line to name and the detail is the
    /// whole of it.
    pub fn invalid_account(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid-account",
            "That is not an account this server can carry",
            detail,
        )
    }

    /// A change written against a revision that is no longer current.
    pub fn conflict(current: Option<u64>, detail: impl Into<String>) -> Self {
        Self {
            current_revision: current.map(Revision::new),
            ..Self::new(
                StatusCode::CONFLICT,
                "stale-revision",
                "Something changed while you were looking",
                detail,
            )
        }
    }

    /// A change that is not at its end, this one or an earlier one. The title is the same for both, and
    /// `detail` says which.
    pub(crate) fn not_settled(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "not-settled",
            "A change has not settled",
            detail,
        )
    }

    fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// The words of a refusal whose reason a caller cannot read.
const WITHHELD: &str = "the check of the whole configuration refused this change, for a reason that \
                        can read a part of the configuration that this account cannot view. An \
                        account that can view all of it gets the reason from the same change";

impl Problem {
    /// The answer of `error` for a caller who cannot read its words: the same status and the same
    /// type, with fixed words, and no file, no setting and no line. A refusal of a check keeps the type
    /// of every such refusal and not the type of its rule, because a rule is a reason too. An error
    /// that carries nothing of the configuration keeps its words, so a place with no caller at hand
    /// takes this one.
    pub(crate) fn withheld(error: &CommandError) -> Self {
        let full = Self::in_full(error);
        let words = match error {
            CommandError::Invalid(_) => {
                return Self::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid-configuration",
                    "The configuration would not be valid",
                    WITHHELD,
                );
            }
            CommandError::AlreadyFailed { .. } => {
                "this change was refused before, for a reason that can read a part of the \
                 configuration that this account cannot view. Send it with another Idempotency-Key, \
                 or with none, to have it judged again"
            }
            CommandError::NotSettled { .. } => {
                "an earlier change of signed zones has not settled, so this change waits and nothing \
                 was recorded. Send it again. If it stays, restart the server"
            }
            CommandError::Busy => {
                "the server signs zones for other changes, so this change waits and nothing was \
                 recorded. Send it again"
            }
            CommandError::Storage(_) => {
                "the server could not record the change. The log of the server has the reason"
            }
            CommandError::Downgrade { .. } => {
                "the change weakens how a zone asks its primaries. Such a change needs a strong \
                 entity tag of the running revision: send it again with If-Match of a read of the \
                 configuration"
            }
            CommandError::ZoneState(_) => {
                "the state of the zone, or of a part of the configuration that this account cannot \
                 view, is in the way of this change. A read of the zone says where it stands"
            }
            CommandError::Frozen(_) | CommandError::Exists(_) | CommandError::Missing(_) => {
                "the state of a part of the configuration that this account cannot view is in the \
                 way of this change"
            }
            // Fixed words, a revision, or the id of the command of the caller.
            CommandError::Moved { .. }
            | CommandError::NotAllowed { .. }
            | CommandError::TooLate
            | CommandError::NotFit { .. }
            | CommandError::Stale { .. }
            | CommandError::AlreadyApplied(_)
            | CommandError::Unfinished { .. }
            | CommandError::NotARevision { .. }
            | CommandError::Stopping => return full,
        };
        Self::new(
            full.status(),
            full.kind.trim_start_matches("/problems/"),
            &full.title,
            words,
        )
    }

    /// A failure from the write path, with each word of it. Its words can name any part of the
    /// configuration, so a route gives them through [`crate::auth::Caller::told`], which knows what
    /// its caller can view.
    ///
    /// The mapping is the point of this: a stale revision is a conflict a client
    /// can retry after reading again, a bad configuration is the caller's mistake
    /// and names the setting, and a storage failure is ours.
    pub(crate) fn in_full(error: &CommandError) -> Self {
        match error {
            CommandError::Invalid(inner) => Self::invalid(inner),
            // The zone waits for its thaw, so the same change can go through after it. A 409 rather
            // than a 422: the change is not wrong, the state of the zone is in its way.
            CommandError::Frozen(inner) => Self {
                file: Some(inner.file.display().to_string()),
                ..Self::new(
                    StatusCode::CONFLICT,
                    "zone-frozen",
                    "The zone is frozen",
                    inner.problem.clone(),
                )
            },
            // The zone is stopped, or its last update did not settle: a later change or the next
            // start settles it, so the same change can go through then.
            CommandError::ZoneState(inner) => Self {
                file: Some(inner.file.display().to_string()),
                ..Self::new(
                    StatusCode::CONFLICT,
                    "zone-state",
                    "The state of the zone is in the way",
                    inner.problem.clone(),
                )
            },
            // A file that a change creates is there already, or one that it deletes is not. A route
            // that makes or deletes a whole zone says so in its own words.
            // A route that checked against a revision that moved checks again; this is its answer
            // where it gives up.
            CommandError::Moved { .. } => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "configuration-moving",
                "The configuration kept changing",
                error.to_string(),
            ),
            CommandError::Exists(inner) => Self {
                file: Some(inner.file.display().to_string()),
                ..Self::new(
                    StatusCode::CONFLICT,
                    "file-exists",
                    "The file exists",
                    inner.problem.clone(),
                )
            },
            CommandError::Missing(inner) => Self {
                file: Some(inner.file.display().to_string()),
                ..Self::new(
                    StatusCode::NOT_FOUND,
                    "file-missing",
                    "The file is not there",
                    inner.problem.clone(),
                )
            },
            // The words name what was sent, and say what matches: the entity tag of a read of the
            // revision that runs, which names that revision and its record. A tag of the
            // running number with another record is from before a restore, or from another node.
            CommandError::Stale { submitted, current } => Self::conflict(
                current.parse().ok(),
                format!(
                    "this change was written against {submitted}, and revision {current} runs \
                     here. Only the entity tag of a read of revision {current}, which names that \
                     revision and its record, matches. A tag of a revision with another record \
                     is from before a restore, or from another node. Read it again and send its \
                     ETag, or send no If-Match to mean whatever is current"
                ),
            ),
            // A weaker channel needs the tag of a read: nothing was recorded, so the same change
            // with the same key and a current tag is judged again.
            CommandError::Downgrade { .. } => Self::new(
                StatusCode::PRECONDITION_REQUIRED,
                "channel-downgrade",
                "A weaker channel needs the tag of a read",
                error.to_string(),
            ),
            // Not an error to the caller: the change they asked for is applied,
            // and this is the same answer their first attempt got.
            CommandError::AlreadyApplied(applied) => Self::new(
                StatusCode::OK,
                "already-applied",
                "That change was already applied",
                format!("it is revision {}", applied.revision),
            ),
            // A replay of a command that was refused, carrying the reason it was
            // refused. Not the status the first attempt got: the audit row records
            // why a command failed and not which status somebody was given, and
            // guessing the status back out of the reason is how an interface
            // starts lying. Review pushed both ways on this one. Answering 422
            // here is right for the common case, which is an invalid setting, and
            // wrong for a stale revision and for a storage failure. This says
            // "resolved, and refused" for all three.
            CommandError::AlreadyFailed { problem, .. } => Self::new(
                StatusCode::CONFLICT,
                "already-refused",
                "That change was already refused",
                problem.clone(),
            ),
            CommandError::Unfinished { state, .. } => Self::new(
                StatusCode::CONFLICT,
                "unfinished",
                "That change has not settled",
                format!(
                    "it is at {}, and recovery has not finished it",
                    state.label()
                ),
            ),
            // An earlier change of signed zones is on its way to its end, and the change wrote
            // nothing. A 409, because the same change can go through once that one ended.
            CommandError::NotSettled { .. } => Self::not_settled(error.to_string()),
            // The change wrote nothing. A 409, because the same change goes through once the runs of
            // the other ones ended.
            CommandError::Busy => Self::new(
                StatusCode::CONFLICT,
                "signing-busy",
                "Other changes sign zones now",
                error.to_string(),
            ),
            CommandError::NotARevision { .. } => Self::new(
                StatusCode::CONFLICT,
                "not-a-revision",
                "That identifier names another command",
                error.to_string(),
            ),
            CommandError::Storage(inner) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage",
                "Recording the change failed",
                inner.to_string(),
            ),
            // The change touches something that the caller has no right to change. Nothing was
            // recorded. The words name a part of the server and never a zone, because the caller can
            // be one who does not see it.
            CommandError::NotAllowed { .. } => Self::new(
                StatusCode::FORBIDDEN,
                "not-permitted",
                "This account may not make this change",
                error.to_string(),
            ),
            CommandError::TooLate => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "out-of-time",
                "The request ran out of time",
                error.to_string(),
            ),
            // A command of a route that carries the wrong word is a fault of this server.
            CommandError::NotFit { .. } => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "The change could not be applied",
                error.to_string(),
            ),
            // The server is going away, and the change wrote nothing. A 503, because the same
            // change can go through once the server is back, and a client retries a 503.
            CommandError::Stopping => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "stopping",
                "The server is stopping",
                "the server is stopping and took no change. Send it again once the server is back",
            ),
        }
    }
}

/// A JSON body, refused with a problem document.
///
/// `axum::Json` refuses a body its own way: a bare status and a line of text. A client
/// that matches on the problem type gets neither, and this API says every failure a
/// handler raises is a problem document. So the extractor is ours, and
/// it is a thin one: `Json` still does the work, and this turns its refusal into the shape
/// the rest of the API answers with.
///
/// For a route that needs no credential. A route that needs one reads the body after it
/// knows who is calling, with [`json_of`], because a caller told their content type is
/// wrong has learned that the route exists and that nothing checked them first.
#[derive(Debug)]
pub struct Body<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for Body<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request(
        request: axum::extract::Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        match axum::Json::<T>::from_request(request, state).await {
            Ok(axum::Json(value)) => Ok(Self(value)),
            Err(refused) => Err(Problem::from(&refused)),
        }
    }
}

impl From<&axum::extract::rejection::JsonRejection> for Problem {
    /// What a body this server cannot read answers with.
    ///
    /// Four reasons and three statuses, which are the ones `Json` distinguishes. The
    /// detail is the rejection's own sentence, because it names the field or the byte.
    fn from(refused: &axum::extract::rejection::JsonRejection) -> Self {
        use axum::extract::rejection::JsonRejection;

        match refused {
            JsonRejection::JsonDataError(inner) => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unreadable-body",
                "The body is JSON this route cannot use",
                inner.body_text(),
            ),
            JsonRejection::JsonSyntaxError(inner) => Self::new(
                StatusCode::BAD_REQUEST,
                "unreadable-body",
                "The body is not JSON",
                inner.body_text(),
            ),
            JsonRejection::MissingJsonContentType(inner) => Self::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "wrong-content-type",
                "This route takes application/json",
                inner.body_text(),
            ),
            other => Self::new(
                StatusCode::BAD_REQUEST,
                "unreadable-body",
                "The body could not be read",
                other.body_text(),
            ),
        }
    }
}

/// Whether a `content-type` header says JSON.
///
/// A media type is case-insensitive (RFC 9110 section 8.3.1), so `Application/JSON` is the
/// same type as `application/json`. A structured suffix counts as well, which is how
/// `application/merge-patch+json` says JSON. Both halves have to be there: `garbage+json`
/// names no type at all. Found by review of a comparison that was case-sensitive.
pub(crate) fn says_json(header: &str) -> bool {
    let kind = header.split(';').next().unwrap_or_default().trim();
    let Some((top, sub)) = kind.split_once('/') else {
        return false;
    };
    if top.is_empty() || sub.is_empty() {
        return false;
    }
    // One token, so `application/foo/bar+json` and `application/ +json` name no type.
    // Found by review.
    if sub.contains('/') || sub.chars().any(char::is_whitespace) {
        return false;
    }
    let sub = sub.to_ascii_lowercase();
    top.eq_ignore_ascii_case("application") && (sub == "json" || sub.ends_with("+json"))
}

/// One JSON body, read after the caller is known.
///
/// The same answers [`Body`] gives, for a handler that took the bytes so it could
/// authenticate first. A route that needs a credential says 401 before it says anything
/// about a body.
pub fn json_of<T: serde::de::DeserializeOwned>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<T, Problem> {
    takes_json(headers)?;
    serde_json::from_slice(body).map_err(|error| unreadable(&error))
}

/// One JSON body of a route of the zones, read after the caller is known. The answers of
/// [`json_of`], with the place of a value that does not read in `setting`, such as `addresses[1]`,
/// so a form puts the words under that field.
///
/// The place holds keys that `T` knows and the index of an entry, and never text of the sender. A
/// body with a key that `T` does not know, a key that is missing or a key sent twice has no
/// `setting`, and neither has a body that is not JSON. The place of a fault inside a field that `T`
/// keeps as JSON ends at that field, or at its entry. So the place can stand beside the fixed words
/// of a body that names a setting of transfers over TLS.
pub(crate) fn placed_json_of<T: serde::de::DeserializeOwned>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<T, Problem> {
    takes_json(headers)?;
    let mut reader = serde_json::Deserializer::from_slice(body);
    let asked = serde_path_to_error::deserialize(&mut reader).map_err(|error| Problem {
        setting: place_of(&error),
        ..unreadable(error.inner())
    })?;
    reader.end().map_err(|error| unreadable(&error))?;
    Ok(asked)
}

/// The place of the value that `error` refuses in a body of a route of the zones, by the keys of its
/// type and the index of each entry, such as `servers[0].addresses[1]`. `None` for a fault that is
/// not one of a value, and for a value with no key, such as a body that is no object.
fn place_of(error: &serde_path_to_error::Error<serde_json::Error>) -> Option<String> {
    use serde_path_to_error::Segment;
    use std::fmt::Write as _;

    let inner = error.inner();
    if !inner.is_data() || settings::decode_words::names_a_key(&inner.to_string()) {
        return None;
    }
    let mut place = String::new();
    for segment in error.path().iter() {
        let _ = match segment {
            Segment::Seq { index } => write!(place, "[{index}]"),
            Segment::Map { key } if place.is_empty() => write!(place, "{key}"),
            // These alone hold objects whose keys the type knows: the servers of a stub, and the two
            // lists of a set of rights. A key inside any other field is inside a value kept as JSON,
            // so it is text of the sender. A fault of the data can lie there too: `serde_json` refuses
            // a wrong value of its reserved key as one.
            Segment::Map { key }
                if ["servers[", "sections[", "zones["]
                    .iter()
                    .any(|list| place.starts_with(list)) =>
            {
                write!(place, ".{key}")
            }
            // The word of a choice is a part of the value and not of its place.
            Segment::Map { .. } | Segment::Enum { .. } | Segment::Unknown => break,
        };
    }
    (!place.is_empty()).then_some(place)
}

/// The refusal of a body whose `content-type` is not JSON.
fn takes_json(headers: &axum::http::HeaderMap) -> Result<(), Problem> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(says_json);
    if json {
        return Ok(());
    }
    Err(Problem::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "wrong-content-type",
        "This route takes application/json",
        "send `content-type: application/json` with the body",
    ))
}

/// The refusal of a JSON body by `error`: a missing field, a wrong type, or a syntax error, with
/// the line and column serde reports. A caller fixing a body needs to know which part of it.
fn unreadable(error: &serde_json::Error) -> Problem {
    let status = if error.is_syntax() || error.is_eof() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    Problem::new(
        status,
        "unreadable-body",
        "The body is not one this route can use",
        data_words(error),
    )
}

/// The words of a refusal of a JSON body by `error`. The words of serde for a value of the wrong
/// type repeat the value, as in `invalid type: string "..."`, so a fault of the data gives the
/// fixed words of the settings, the kind of the fault and what the field takes
/// ([`settings::decode_words::words`]), with the line and the column. A syntax error keeps the
/// words of the parser, which repeat no part of the body.
fn data_words(error: &serde_json::Error) -> String {
    let said = error.to_string();
    if !error.is_data() {
        return said;
    }
    let place = format!(" at line {} column {}", error.line(), error.column());
    let message = said.strip_suffix(&place).unwrap_or(&said);
    let words = match settings::decode_words::words(message) {
        kept if kept == message => kept,
        words => format!("a member of the body {words}"),
    };
    match error.line() {
        0 => words,
        line => format!("{words}. At line {line}, column {}", error.column()),
    }
}

/// One JSON body that holds a secret, such as a password, read after the caller is known.
///
/// The answers of [`json_of`], with one difference: a refusal holds no part of the body. The words
/// of serde for a value of the wrong type repeat the value, as in "invalid type: integer `1234`",
/// and the value can be the password. An answer goes back to the client, and from there it can go
/// to a log. So the detail says what the body must be, and nothing of what it was.
pub fn secret_json_of<T: serde::de::DeserializeOwned>(
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> Result<T, Problem> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(says_json);
    if !json {
        return Err(Problem::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "wrong-content-type",
            "This route takes application/json",
            "send `content-type: application/json` with the body",
        ));
    }
    serde_json::from_slice(body).map_err(|error| {
        let malformed = crate::secret_decode::is_malformed(&error);
        let status = if error.is_syntax() || error.is_eof() || malformed {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        Problem::new(
            status,
            "unreadable-body",
            "The body is not one this route can use",
            SECRET_BODY,
        )
    })
}

/// The detail of every refusal of a body that holds a secret.
const SECRET_BODY: &str = "the body is one JSON object with the fields that the reference of \
     this route names, each of its type. This answer repeats no part of the body, because the body \
     holds a password";

/// The extractor of a JSON body that holds a secret, for a route that needs no credential, such
/// as a login. It reads the bytes and answers as [`secret_json_of`] does, so no refusal repeats
/// a part of the body.
#[derive(Debug)]
pub struct SecretBody<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for SecretBody<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Problem;

    async fn from_request(
        request: axum::extract::Request,
        state: &S,
    ) -> Result<Self, Self::Rejection> {
        let headers = request.headers().clone();
        let crate::guard::SecretBytes(body) =
            <crate::guard::SecretBytes as axum::extract::FromRequest<S>>::from_request(
                request, state,
            )
            .await
            .map_err(|refused| {
                Problem::new(
                    StatusCode::BAD_REQUEST,
                    "unreadable-body",
                    "The body could not be read",
                    refused.body_text(),
                )
            })?;
        secret_json_of(&headers, &body).map(Self)
    }
}

/// One text body, read the same way.
///
/// `PUT` of a configuration file takes the file's own text. A body that is not UTF-8 is
/// not a file this server can write, and it used to answer with the framework's bare
/// status.
pub fn text_of(body: &[u8]) -> Result<String, Problem> {
    // No content type check, and the routes that use this declare no 415. `curl
    // --data-binary @file` sends `application/x-www-form-urlencoded` by default, so a
    // rule about the type would refuse the most ordinary way anybody sends a file. A body
    // that is text is a body this route can use, whatever the sender called it. Found by
    // review of a 415 the page declared and no code produced.
    String::from_utf8(body.to_vec()).map_err(|error| {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "unreadable-body",
            "The body is not text",
            format!("a configuration file is UTF-8, and this is not: {error}"),
        )
    })
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        // Fixed words before the problem is serialized, where the body of the request names a
        // setting of transfers over TLS, so a long refusal keeps its status and its type.
        let problem = crate::pin_shape::fixed_now(self);
        let status = problem.status();
        let (counted, wait) = (problem.counted, problem.wait);
        let body = serde_json::to_string(&problem).unwrap_or_else(|_| {
            // Serializing this type cannot fail: it is strings and numbers. The
            // fallback is here because the alternative is `expect`, which the
            // workspace lints deny outside tests.
            String::from(r#"{"type":"/problems/internal","title":"Internal error","status":500}"#)
        });
        let mut answer = (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            body,
        )
            .into_response();
        if let Some(wait) = wait {
            answer
                .headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from(wait.get()));
        }
        if let Some(counted) = counted {
            answer.extensions_mut().insert(counted);
        }
        answer
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tadoru_core::UnixSeconds;

    /// A change of a frozen zone is a 409 that names the freeze and the directory of the zone,
    /// and a configuration that does not validate stays a 422.
    #[test]
    fn a_frozen_zone_is_a_conflict_and_an_invalid_change_is_not() {
        let refused = || {
            ConfigError::invalid(
                std::path::Path::new("zones/home-arpa"),
                "zones",
                String::from(
                    "zone home-arpa is frozen: thaw it first with tadoru zone thaw home-arpa",
                ),
            )
        };
        let frozen = Problem::in_full(&CommandError::Frozen(refused()));
        assert_eq!(frozen.status, 409);
        assert_eq!(frozen.kind, "/problems/zone-frozen");
        assert_eq!(frozen.file.as_deref(), Some("zones/home-arpa"));
        assert!(frozen.detail.contains("is frozen"), "{}", frozen.detail);
        let invalid = Problem::in_full(&CommandError::Invalid(refused()));
        assert_eq!(invalid.status, 422);
    }

    /// A change that weakens how a secondary asks its primaries, with no strong tag, is a 428 of
    /// its own type, whose words say to send the tag of a read. Break: the refusal mapped to 409.
    #[test]
    fn a_weaker_channel_with_no_strong_tag_is_428() {
        let refused = CommandError::Downgrade {
            what: String::from(
                "this change takes zone corp from TLS or QUIC checked by pins to plain DNS",
            ),
        };
        let problem = Problem::in_full(&refused);
        assert_eq!(problem.status, 428);
        assert_eq!(problem.kind, "/problems/channel-downgrade");
        assert!(problem.detail.contains("zone corp"), "{}", problem.detail);
        assert!(problem.detail.contains("If-Match"), "{}", problem.detail);
    }

    /// The rules of a convert that conflict with the state of the zone are a 409 with their own
    /// type, the file and the setting of the error, and the other rules of a convert stay a 422.
    /// Break: either rule left at 422.
    #[test]
    fn the_rules_of_the_applier_are_409_with_their_types() {
        let refused = |rule: settings::Rule, setting: Option<&str>| {
            let mut error = ConfigError::invalid(
                std::path::Path::new("zones/home-arpa/zone.toml"),
                "kind",
                "refused",
            )
            .with_rule(rule);
            error.setting = setting.map(str::to_owned);
            Problem::in_full(&CommandError::Invalid(error))
        };
        let kind = refused(settings::Rule::ZoneKind, Some("kind"));
        assert_eq!(kind.status, 409);
        assert_eq!(kind.kind, "/problems/zone-kind");
        assert_eq!(kind.setting.as_deref(), Some("kind"));
        assert_eq!(kind.file.as_deref(), Some("zones/home-arpa/zone.toml"));
        let unloaded = refused(settings::Rule::ZoneUnloaded, None);
        assert_eq!(unloaded.status, 409);
        assert_eq!(unloaded.kind, "/problems/zone-unloaded");
        assert_eq!(unloaded.setting, None);
        let signed = refused(settings::Rule::ZoneSigned, None);
        assert_eq!(signed.status, 409);
        assert_eq!(signed.kind, "/problems/zone-signed");
        assert_eq!(refused(settings::Rule::SameKind, Some("kind")).status, 422);
    }

    /// A change of a file under a name that the walk of the config root skips is a 422 of an
    /// invalid configuration that names the file and the payload. The write path and
    /// `config::check_file_name` refuse it with the same words; no route builds such a name, so
    /// this holds the mapping, not a route.
    #[test]
    fn a_name_the_walk_skips_is_an_invalid_configuration() {
        let root = std::path::Path::new("/etc/tadoru");
        let error = config::check_file_name(std::path::Path::new("notes~"), root)
            .expect_err("a name that ends with ~");
        let problem = Problem::in_full(&CommandError::Invalid(error));
        assert_eq!(problem.status, 422);
        assert_eq!(problem.kind, "/problems/invalid-configuration");
        assert_eq!(problem.file.as_deref(), Some("/etc/tadoru/notes~"));
        assert_eq!(problem.setting.as_deref(), Some("payload"));
        assert_eq!(
            problem.detail,
            "has a name that ends with `~`, and the walk of the config root skips such a name, \
             so a command cannot write this path. Choose another name"
        );
    }

    /// A new file name outside ASCII, and two names that differ in case alone, are a 422 of an
    /// invalid configuration that names the file and the payload, as the write path refuses them.
    /// The control: a set of ASCII names
    /// passes the same check.
    #[test]
    fn a_name_that_a_volume_can_fold_is_an_invalid_configuration() {
        let root = std::path::Path::new("/etc/tadoru");
        let held = [std::path::Path::new("s.md")];
        for (new, detail) in [
            (
                "ſ.md",
                "has a name outside ASCII that the running revision does not hold, and a volume \
                 that folds Unicode case or normalization can take it for another file of the \
                 configuration. Choose a name in ASCII",
            ),
            (
                "S.md",
                "differs from s.md in case alone, and a volume that ignores case takes the two \
                 for one file or directory. Keep one of them",
            ),
        ] {
            let mut set = vec![std::path::Path::new("s.md"), std::path::Path::new(new)];
            set.sort();
            let error = config::check_set_names(root, held, set).expect_err(new);
            let problem = Problem::in_full(&CommandError::Invalid(error));
            assert_eq!(problem.status, 422, "{new}");
            assert_eq!(problem.kind, "/problems/invalid-configuration", "{new}");
            assert_eq!(
                problem.file.as_deref(),
                Some(format!("/etc/tadoru/{new}").as_str()),
                "{new}"
            );
            assert_eq!(problem.setting.as_deref(), Some("payload"), "{new}");
            assert_eq!(problem.detail, detail, "{new}");
        }
        let ascii = [std::path::Path::new("s.md"), std::path::Path::new("t.md")];
        config::check_set_names(root, held, ascii).unwrap();
    }

    /// A media type is case-insensitive, and a parameter after it changes nothing.
    #[test]
    fn a_json_type_is_recognized_however_it_is_spelled() {
        assert!(says_json("application/json"));
        assert!(says_json("Application/JSON"));
        assert!(says_json("application/json; charset=utf-8"));
        assert!(says_json("  application/json  "));
        assert!(says_json("application/merge-patch+json"));
        assert!(says_json("application/vnd.api+JSON"));
    }

    /// What is not a JSON media type, including what only looks like one.
    #[test]
    fn what_is_not_a_json_type() {
        assert!(!says_json("text/plain"));
        assert!(!says_json("application/x-www-form-urlencoded"));
        // No type and no subtype, so this names nothing. Found by review.
        assert!(!says_json("garbage+json"));
        assert!(!says_json("/json"));
        assert!(!says_json("application/"));
        assert!(!says_json(""));
        assert!(!says_json("text/json"));
    }

    /// The dry run of a change whose record of its revision passes the bound of the ledger is a 422
    /// of an invalid configuration, as `application/problem+json`, that names the directory of the
    /// generations, the setting `generation` and the bound. 200 files under names that TOML escapes
    /// need such a record. Break: the refusal of the record as a fault of the store, and the answer
    /// is a 500.
    #[test]
    fn a_record_past_the_bound_of_the_ledger_is_an_invalid_configuration() {
        let (_dir, _state, manager, _token) = crate::testing::fresh();
        let path = |at: usize| -> std::path::PathBuf {
            // Four parts, each of 245 control characters and a five-digit number.
            let part = |n: usize| {
                let mut text: String = std::iter::repeat_n('\u{1}', 245).collect();
                text.push_str(&format!("{n:05}"));
                text
            };
            [part(0), part(1), part(2), part(at)].iter().collect()
        };
        let command = config::Command {
            id: config::CommandId::new("long-names").unwrap(),
            origin: config::ChangeOrigin::Api {
                user: "operator".into(),
            },
            authority: tadoru_core::rights::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(
                (0..200)
                    .map(|at| config::Payload::CreateFile {
                        path: path(at),
                        content: "x\n".into(),
                    })
                    .collect(),
            ),
        };
        let refused = manager
            .check(&command, false, UnixSeconds::new(200))
            .outcome
            .expect_err("the record does not fit");
        let problem = Problem::in_full(&refused);
        assert_eq!(problem.status, 422);
        assert_eq!(problem.kind, "/problems/invalid-configuration");
        assert!(
            problem
                .file
                .as_deref()
                .is_some_and(|file| file.ends_with("state/generations")),
            "{:?}",
            problem.file
        );
        assert_eq!(problem.setting.as_deref(), Some("generation"));
        assert!(
            problem.detail.starts_with("would need a record of up to ")
                && problem
                    .detail
                    .contains("and the ledger records 1048576 for one revision at most"),
            "{}",
            problem.detail
        );
        let answer = problem.into_response();
        assert_eq!(answer.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            answer.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/problem+json"
        );
    }

    /// A body with the right type and the wrong shape is 400 or 422, not 415.
    #[test]
    fn a_type_that_says_json_gets_past_the_check() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, "Application/JSON".parse().unwrap());
        let read: Result<serde_json::Value, Problem> = json_of(&headers, b"{\"a\":1}");
        assert!(read.is_ok(), "a spelling of the right type was refused");

        let bare = axum::http::HeaderMap::new();
        let read: Result<serde_json::Value, Problem> = json_of(&bare, b"{\"a\":1}");
        let problem = read.expect_err("no content type is 415");
        assert_eq!(problem.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}
