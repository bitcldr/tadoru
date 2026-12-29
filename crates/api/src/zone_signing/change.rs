//! Turning the signing of one zone on through the API: `PUT /api/zones/{id}/signing`.
//!
//! The config manager judges what stands and makes the key, under its lock. This route says who asks, and
//! gives the outcome in the words of HTTP. The right to change the settings of the zones is enough where no
//! key file leaves its place. Where one does, and for a key of a held name, the caller must be an admin. The kernel's word on
//! the socket counts as one for that step alone, because its two users can move that file on the disk.
//! The answer that the DS records of an earlier key are gone needs the same, and the config manager judges it in
//! each turn of the change.
//!
//! No answer has the identity of a key file, a key or a DS record: `GET` on this path has what stands now,
//! and a repeat of a change can come long after it.

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse as _;
use config::{CommandError, KeyOutcome, OldDsWay, SignChoice, SignOn, SignOnError, TurnedOn};
use serde::{Deserialize, Serialize};
use state::EndsMark;
use tadoru_core::rights::{Level, Word};
use tadoru_core::{Revision, UnixSeconds};
use zone::signed_file::Denial;
use zone::{PolicyAlgorithm, ZoneId};

use crate::guard::Needs;
use crate::problem::{OldDsEnd, OldDsEnds, Problem};
use crate::routes::now_seconds;
use crate::signing_override::OverrideAction;
use crate::zone_freeze::SentAgain;
use crate::zone_records::request::present;
use crate::{ApiState, WRITE_TIMEOUT, auth};

/// The algorithm of the key of a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AskedAlgorithm {
    /// ECDSA P-256 with SHA-256, the default.
    Ecdsap256sha256,
    Ed25519,
    /// RSA with SHA-256. This server makes no such key, so the zone must have one already.
    Rsasha256,
}

impl From<AskedAlgorithm> for PolicyAlgorithm {
    fn from(asked: AskedAlgorithm) -> Self {
        match asked {
            AskedAlgorithm::Ecdsap256sha256 => Self::EcdsaP256Sha256,
            AskedAlgorithm::Ed25519 => Self::Ed25519,
            AskedAlgorithm::Rsasha256 => Self::RsaSha256,
        }
    }
}

/// How a zone proves that a name is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AskedDenial {
    /// NSEC records, the default.
    Nsec,
    Nsec3,
}

impl From<AskedDenial> for Denial {
    fn from(asked: AskedDenial) -> Self {
        match asked {
            AskedDenial::Nsec => Self::Nsec,
            AskedDenial::Nsec3 => Self::Nsec3,
        }
    }
}

/// How the zone is to be signed. A setting that is absent keeps what `zone.toml` says, and `null` takes
/// the setting out of it, which gives the default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SigningAsked {
    /// Whether the zone is signed. This version takes `true` alone.
    pub enabled: bool,
    /// The algorithm of the key.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<AskedAlgorithm>, nullable)]
    pub algorithm: Option<Option<AskedAlgorithm>>,
    /// How the zone proves that a name is not there.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<AskedDenial>, nullable)]
    pub denial: Option<Option<AskedDenial>>,
    /// How many days a signature lasts.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<u16>, nullable, minimum = 14, maximum = 90)]
    pub signature_days: Option<Option<u16>>,
    /// Make a new key also where a key file is in its place, and keep that file under another name. It
    /// needs an admin then.
    #[serde(default)]
    pub new_key: bool,
    /// The answer that the DS records of each earlier key of the name are gone: the mark that the refusal
    /// `signing-refused` gave with the list of the earlier ends, as 32 hex digits in lower case. It counts for
    /// this change and for the ends of that list alone. It needs an admin. Send it only after you looked at the
    /// parent zone and waited as long as the refusal says, because the server cannot see what a cache
    /// still has. A name that waits for no answer refuses it.
    #[serde(default, deserialize_with = "mark")]
    #[schema(value_type = Option<String>, nullable = false, min_length = 32, max_length = 32, pattern = "^[0-9a-f]{32}$")]
    pub old_ds_is_gone: Option<EndsMark>,
}

/// The mark that a request gives. `null` is none, so it is refused: an answer is given or it is absent.
fn mark<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<EndsMark>, D::Error> {
    let text = String::deserialize(from)?;
    EndsMark::from_text(&text).map(Some).ok_or_else(|| {
        serde::de::Error::custom(
            "the mark of the earlier ends has 32 hex digits in lower case, as the refusal gave it",
        )
    })
}

impl SigningAsked {
    fn on(self, zone: ZoneId, may_replace: bool) -> SignOn {
        SignOn {
            zone,
            algorithm: choice(self.algorithm),
            denial: choice(self.denial),
            signature_days: choice(self.signature_days),
            new_key: self.new_key,
            may_replace,
            old_ds_is_gone: self.old_ds_is_gone,
        }
    }
}

fn choice<T: Into<U>, U>(asked: Option<Option<T>>) -> SignChoice<U> {
    match asked {
        None => SignChoice::Keep,
        Some(None) => SignChoice::Default,
        Some(Some(value)) => SignChoice::Is(value.into()),
    }
}

/// What the change did. A repeat with the same `Idempotency-Key` gets the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SigningTurnedOn {
    /// The revision with the new settings. Absent where they were there already.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<u64>, nullable = false)]
    pub revision: Option<Revision>,
    pub key: SigningKeyDone,
    /// What of the change did not come, for a person. The new settings can be in force all the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub problem: Option<String>,
    /// What the change means for the care of the server, for a program. Absent where there is none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    pub warnings: Vec<SigningKeyWarning>,
}

/// A later server can add a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub enum SigningKeyWarning {
    /// The server holds a key file from now on, so a backup needs a passphrase.
    #[serde(rename = "backup_needs_passphrase")]
    BackupNeedsPassphrase,
}

/// What the change did with the key of the zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct SigningKeyDone {
    pub outcome: SigningKeyOutcome,
    /// The key tag of a new key. Present with `made` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub tag: Option<u16>,
    /// The algorithm of a new key, as in `keys` of `GET` on this path. Present with `made` alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false, example = "ecdsap256sha256")]
    pub algorithm: Option<String>,
    /// The name that the key file of before has now, in the directory of the keys of the zone. Absent
    /// where there was none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub retired: Option<String>,
}

/// Whether the zone has a new key. A later server can add a value. A client treats one that it does not
/// know as `not_known`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyOutcome {
    /// The change made a key, and it is in its place.
    Made,
    /// The change made no key. The zone uses the key that was in its place.
    InPlaceBefore,
    /// The new key did not come into its place. `problem` says why.
    NotInPlace,
    /// Nothing says if the new key came into its place. `problem` has what is known.
    NotKnown,
}

impl SigningKeyOutcome {
    /// The word of the answer, for the log.
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Made => "made",
            Self::InPlaceBefore => "in_place_before",
            Self::NotInPlace => "not_in_place",
            Self::NotKnown => "not_known",
        }
    }
}

impl SigningTurnedOn {
    /// The answer for `done`, where `told` gives a reason in the words that the caller can read. The text
    /// of a problem starts with what did not happen.
    pub(super) fn of(done: TurnedOn, told: impl FnOnce(&str) -> String) -> Self {
        let (outcome, lead) = match &done.key {
            KeyOutcome::Made { .. } => (SigningKeyOutcome::Made, "not all of the change came"),
            KeyOutcome::InPlaceBefore => (
                SigningKeyOutcome::InPlaceBefore,
                "not all of the change came",
            ),
            KeyOutcome::NotInPlace => (
                SigningKeyOutcome::NotInPlace,
                "the new key did not come into its place",
            ),
            KeyOutcome::NotKnown => (
                SigningKeyOutcome::NotKnown,
                "it is not known if the new key came into its place",
            ),
        };
        let is_fault = matches!(
            outcome,
            SigningKeyOutcome::NotInPlace | SigningKeyOutcome::NotKnown
        );
        let problem = match done.problem {
            Some(why) => Some(format!("{lead}: {}", told(&why))),
            None => is_fault.then(|| format!("{lead}, and the ledger has no reason")),
        };
        let mut key = SigningKeyDone {
            outcome,
            tag: None,
            algorithm: None,
            retired: None,
        };
        // A key that did not come into its place leaves nothing new for a backup.
        let warnings = match outcome {
            SigningKeyOutcome::NotInPlace => Vec::new(),
            _ => vec![SigningKeyWarning::BackupNeedsPassphrase],
        };
        if let KeyOutcome::Made {
            tag,
            algorithm,
            retired,
        } = done.key
        {
            key.tag = Some(tag);
            key.algorithm = Some(algorithm.to_string().to_ascii_lowercase());
            key.retired = retired;
        }
        Self {
            revision: done.revision,
            key,
            problem,
            warnings,
        }
    }
}

/// Turn the signing of a zone on: write its settings, and make its key where it has none.
///
/// A name whose signing ended before by an override can still have a DS record of an old key in the parent
/// zone or in a cache. The server then refuses the change (`signing-refused`), lists the first ten of these
/// ends and counts the rest, says how long to wait, and gives a mark for all of them. An admin who looked and
/// waited sends the change again with that mark as `old_ds_is_gone`. An end that came in between makes another
/// mark, and the server asks again.
///
/// The server signs the zone with that key, and the answer comes once the zone serves its signed version.
/// Where the settings and the key were in their place already, a change with `old_ds_is_gone` gives its answer
/// sooner, and the server signs the zone at its next renewal. Read `GET` on this path after it, for the state
/// of the zone, the keys and the DS records. Do not add a DS record to the parent zone while its state is
/// `wait`.
///
/// A key file that is in its place and fits the settings stays, and the zone uses it. With `new_key` the
/// server makes another one, and the old file stays under another name, because the parent zone can name
/// its key. That step needs an admin. A held name takes a new key too, with `new_key` and an admin, and
/// its hold stays.
///
/// Send an `Idempotency-Key`. Without one, a request sent again is a change of its own, and with `new_key`
/// it can make one more key. After a refusal that is `signing-refused`, the same key can be sent again once
/// its reason is gone. This route takes no `If-Match`, because the server judges what stands when it makes
/// the change.
///
/// This version cannot sign zones yet, so it refuses each request with `signing-refused`. It cannot turn
/// the signing of a zone off either, so `enabled` as `false` is refused too.
///
/// Role: `operator` or `admin`, or the right `modify` on `zones`, or the server's own uid or root on the socket.
#[utoipa::path(
    put,
    path = "/api/zones/{id}/signing",
    operation_id = "turn_signing_on",
    tag = "zones",
    request_body(
        content = SigningAsked,
        example = json!({"enabled": true, "algorithm": "ecdsap256sha256"}),
    ),
    params(
        ("id" = String, Path, description = "The id of the zone, the name of its directory under `zones/`"),
        ("idempotency-key" = Option<String>, Header, description = "Names this change, so sending it again answers what the first one did rather than changing the zone again"),
        ("x-csrf-token" = Option<String>, Header, description = "The forgery token from the session, required for a cookie-authenticated change and ignored for a bearer token"),
    ),
    responses(
        (
            status = 200,
            body = SigningTurnedOn,
            description = "The change ran. A key that does not apply is absent, never null. With `not_in_place` and `not_known` the change is no success, and `problem` says what did not happen. The new settings can be in force then, so this is no refusal",
            headers(("cache-control" = String, description = "`no-store`")),
            example = json!({"revision": 12, "key": {"outcome": "made", "tag": 60485, "algorithm": "ecdsap256sha256"}, "warnings": ["backup_needs_passphrase"]}),
        ),
        (status = 400, body = Problem, content_type = "application/problem+json", description = "The id is not the id of a zone, a body that is not JSON, `new_key` or `old_ds_is_gone` with `enabled` as `false`, the request sends `If-Match`, which this route does not take, or a key that does not read"),
        (status = 401, body = Problem, content_type = "application/problem+json", description = "No credentials, or none this server knows, and not the server's own uid or root on the socket"),
        (status = 403, body = Problem, content_type = "application/problem+json", description = "The account lacks the right that the route needs (`forbidden`, or `not-permitted` with what is missing), a key file would leave its place or a held name would get a key and the account is not an admin (`forbidden`), the signing of the name ended before and an admin has to answer for the old DS records (`forbidden`, with the first ten ends, the count of the rest and no mark, in the detail and in `old_ds_ends`), or a session cookie came without its forgery token. Nothing of this request changed"),
        (status = 404, body = Problem, content_type = "application/problem+json", description = "The running revision holds no zone of an operator with this id, or the id is that of a stub zone or of the local root, which this route does not serve. A zone that the account cannot view answers the same"),
        (status = 409, body = Problem, content_type = "application/problem+json", description = "The zone cannot be signed as it stands, or this version cannot sign it (`signing-refused`), and the detail says why and what to do. Nothing of this request changed then. That is also the answer where the signing of the name ended before: the detail lists the first ten ends and counts the rest, and it has the mark of all of them for `old_ds_is_gone`. `old_ds_ends` has the same ends, count and mark. An account that made 200 choices about the hold and the end of the signing of this name in 24 hours gets `signing-refused` for `old_ds_is_gone` too, and the detail says when the next one is possible. Or an earlier change is not at its end (`not-settled`), so send the request again. Or this change is recorded and not at its end (`not-settled`, and the detail says so): read `GET` on this path, and a request with the same key gets its answer. Or other changes sign zones now (`signing-busy`). Or this change failed (`already-refused`). Its new key can be in its place all the same, so read `GET` on this path before you send another request. Or a restore took what became of this change (`outcome-unknown`), so read `GET` on this path, and then send the change with another `Idempotency-Key`"),
        (status = 415, body = Problem, content_type = "application/problem+json", description = "The body is not `application/json`"),
        (status = 422, body = Problem, content_type = "application/problem+json", description = "The body is JSON and not one that this route can use (`unreadable-body`), or a setting that `zone.toml` does not take, such as `signature_days` out of its range, and the problem names it"),
        (status = 429, body = Problem, content_type = "application/problem+json", description = "Too many failed attempts with this credential. It is a fixed window per credential, and the answer says how long to wait"),
        (status = 500, body = Problem, content_type = "application/problem+json", description = "The store of the state failed, or reading the credential failed. After a failed store it is not known if the change came, so read `GET` on this path"),
        (status = 503, body = Problem, content_type = "application/problem+json", description = "The zones are not published yet, too many changes wait, the change did not settle inside the write timeout and goes on (`still-writing`), or the server is stopping"),
    ),
)]
pub async fn turn_on(
    State(state): State<ApiState>,
    headers: HeaderMap,
    local: auth::FromSocket,
    client: crate::guard::Client,
    path: Result<Path<String>, PathRejection>,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let deadline = tokio::time::Instant::now() + WRITE_TIMEOUT;
    // The settings of a zone are more than its records, as with `PATCH` of the zone.
    let need = Needs::OfZone(Level::Modify);
    let caller =
        match auth::writer_or_socket(&state, &headers, local, client, need, now_seconds).await {
            Ok(caller) => caller,
            Err(problem) => return problem.into_response(),
        };
    let asked = crate::zones::zone_for(&state, &caller, path, need)
        .and_then(|id| Ok((read(&state, &headers, &caller, &id, &body)?, id)));
    let ((asked, command, again), id) = match asked {
        Ok(asked) => asked,
        Err(problem) => return problem.into_response(),
    };
    let on = asked.on(id.clone(), may_replace(&caller));
    let (own, by) = (command.clone(), caller.by());
    let sent = (&command, again);
    let done =
        crate::zone_freeze::run_as(&state, deadline, Some((&command, again)), move |config| {
            let signing = config.zones().signing();
            signing.turn_on(&own, &by, &on, UnixSeconds::new(now_seconds()))
        })
        .await;
    match done {
        Ok(Ok(done)) => {
            let answer =
                SigningTurnedOn::of(done, |why| without_key_files(&id, caller.reason(&why)));
            tracing::info!(
                actor = caller.id.as_str(),
                zone = id.as_str(),
                command = command.as_str(),
                key = answer.key.outcome.word(),
                "a request to turn the signing of a zone on ended"
            );
            ([(header::CACHE_CONTROL, "no-store")], Json(answer)).into_response()
        }
        Ok(Err(error)) => refusal(&state, &caller, (&id, sent), error).into_response(),
        Err(answer) => answer,
    }
}

/// Whether `caller` can take a key file out of its place and change the keys of a held name: an admin, and
/// the kernel's word on the socket.
fn may_replace(caller: &auth::Caller) -> bool {
    caller.administers() || caller.how == auth::How::Local
}

/// What the request asks of the zone `id`, which the caller can change, with its command and what a request
/// sent again does.
fn read(
    state: &ApiState,
    headers: &HeaderMap,
    caller: &auth::Caller,
    id: &ZoneId,
    body: &[u8],
) -> Result<(SigningAsked, config::CommandId, SentAgain), Problem> {
    if headers.contains_key(header::IF_MATCH) {
        return Err(Problem::bad_request(
            "this route takes no If-Match, because the server judges what stands when it makes the \
             change. Send the request without it",
        ));
    }
    let asked: SigningAsked = crate::problem::placed_json_of(headers, body)?;
    if !asked.enabled && asked.new_key {
        return Err(Problem::bad_request(
            "`new_key` asks for a key, and `enabled` is false. Send one of the two",
        ));
    }
    if !asked.enabled && asked.old_ds_is_gone.is_some() {
        return Err(Problem::bad_request(
            "`old_ds_is_gone` is an answer for turning the signing on, and `enabled` is false. Send one of \
             the two",
        ));
    }
    operator_zone(state, caller, id)?;
    if !asked.enabled {
        return Err(refused(
            "this version cannot turn the signing of a zone off, so nothing changed",
        ));
    }
    let identity = config::Payload::CreateFile {
        path: std::path::Path::new(zone_store::zones::DIR).join(id.as_str()),
        content: format!("tadoru zone signing, form 1\n{asked:?}\n"),
    };
    Ok(match crate::routes::keyed_id(headers, &identity, caller)? {
        Some(command) => (asked, command, SentAgain::ByKey),
        None => (
            asked,
            crate::zone_freeze::own_command("signing-on", id)?,
            SentAgain::IsNew,
        ),
    })
}

/// A zone of an operator that the running revision holds and `caller` can view, or the 404.
pub(super) fn operator_zone(
    state: &ApiState,
    caller: &auth::Caller,
    id: &ZoneId,
) -> Result<(), Problem> {
    let view = crate::zones::seen_by(state, caller, id)?;
    let mut zones = view.snapshot.zones.iter();
    match zones.any(|zone| zone.origin() == zone::Origin::Operator && zone.id() == id) {
        true => Ok(()),
        false => Err(crate::zones::no_zone(&view.snapshot, id)),
    }
}

fn refused(detail: impl Into<String>) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "signing-refused",
        "The signing was not turned on",
        detail,
    )
}

/// The free text `words`, such as a reason of the ledger, or fixed words where it names a file of the keys.
/// Then the log has it: `GET` on this path names no such file either. A refusal with words of its own does
/// not come here, because an apex can have the name of a file.
pub(super) fn without_key_files(id: &ZoneId, words: String) -> String {
    let names = ["secrets/", "keys.toml", "keys.retired"];
    if !names.iter().any(|name| words.contains(name)) {
        return words;
    }
    in_the_log(id, &words);
    format!(
        "the key files of the zone {id} do not stand as this change needs them. Do not delete one, because \
         it can be the only copy of a key. {LOG_HAS_IT} and the next step"
    )
}

/// Where a person finds the words that an answer leaves out.
const LOG_HAS_IT: &str = "The log of the server has the reason";

fn in_the_log(id: &ZoneId, words: &str) {
    tracing::warn!(
        zone = id.as_str(),
        error = words,
        "a change of the signing of a zone did not come as asked, and the answer leaves out why"
    );
}

/// The answer to a change that is recorded and not at its end.
fn goes_on(id: &ZoneId, again: SentAgain) -> Problem {
    let next = match again {
        SentAgain::ByKey | SentAgain::AsItWas => {
            "Then send this request again with the same Idempotency-Key, which gets its answer"
        }
        SentAgain::IsNew => {
            "This request had no Idempotency-Key, so the same request again is another change, which \
             can make one more key"
        }
    };
    Problem::not_settled(format!(
        "this change is recorded and goes on, so its settings and its new key can still come. Read the \
         signing of the zone with GET /api/zones/{id}/signing. {next}"
    ))
}

/// The answer of `error` for `caller` to the command `own`. The words of a stop can name another zone and
/// its files.
pub(super) fn refusal(
    state: &ApiState,
    caller: &auth::Caller,
    (id, (own, again)): (&ZoneId, (&config::CommandId, SentAgain)),
    error: SignOnError,
) -> Problem {
    match error {
        SignOnError::Command(CommandError::NotSettled { command }) if command == *own => {
            goes_on(id, again)
        }
        // A change can fail after its key came into its place.
        SignOnError::Command(ref failed @ CommandError::AlreadyFailed { ref problem, .. }) => {
            // The clean-up of the ledger took the reason, so the log has none either.
            let reason = match problem == state::REASON_GONE {
                true => problem.clone(),
                false => without_key_files(id, caller.reason(problem)),
            };
            Problem {
                detail: format!(
                    "this change failed, and its new key can be in its place all the same. Read GET \
                     /api/zones/{id}/signing and GET /api/audit before you send another request. The \
                     reason: {reason}"
                ),
                ..caller.told(state, failed)
            }
        }
        SignOnError::Command(error @ CommandError::NotAllowed { .. }) => {
            caller.refusal(state, id, &error)
        }
        // The store can fail after the key came into its place.
        SignOnError::Command(error @ CommandError::Storage(_)) => {
            let told = caller.told(state, &error);
            Problem {
                detail: format!(
                    "it is not known if the change came: {}. Read the signing of the zone, which says \
                     what stands now",
                    told.detail
                ),
                ..told
            }
        }
        // A prepared key file of another change is refused by the check of the settings.
        SignOnError::Command(error @ CommandError::Invalid(_)) => {
            let told = caller.told(state, &error);
            Problem {
                detail: without_key_files(id, told.detail),
                ..told
            }
        }
        SignOnError::Command(error) => caller.told(state, &error),
        SignOnError::NoZone { .. } => crate::zones::absent(id),
        SignOnError::NotOpen => {
            refused("this version cannot sign zones yet, so it made no key and changed nothing")
        }
        // The text has the list of the ends for each caller who can change the zone, and the mark for an
        // admin alone.
        SignOnError::NeedsAdmin(_)
        | SignOnError::OldDs {
            way: OldDsWay::AskAnAdmin,
            ..
        } => {
            caller.lacked(
                state,
                &tadoru_core::rights::Touched::AdminOnly { needs: Word::Role },
            );
            // An earlier change that was decided can come to its end before this look.
            let told = Problem::forbidden(format!("{error}. Nothing of this request changed"));
            Problem {
                old_ds_ends: old_ds_ends(&error),
                ..told
            }
        }
        SignOnError::OldDs {
            way: OldDsWay::Answer | OldDsWay::AnswerAgain,
            ..
        }
        | SignOnError::NoOldDs(_) => {
            let told = refused(format!(
                "{error}. In a request to this route, that option is the field `old_ds_is_gone`"
            ));
            Problem {
                old_ds_ends: old_ds_ends(&error),
                ..told
            }
        }
        SignOnError::NotKnown(_) => Problem::new(
            StatusCode::CONFLICT,
            "outcome-unknown",
            "It is not known what became of this change",
            format!(
                "nothing says any more what became of this change, because a restore took its end. Read \
                 the signing of the zone {id} with GET on this path, and then send the change with another \
                 Idempotency-Key"
            ),
        ),
        SignOnError::NotSettled(_) | SignOnError::StartFirst(_) => {
            Problem::not_settled(error.to_string())
        }
        SignOnError::Stopped { reason, .. } => refused(format!(
            "the zone {id} is stopped: {}",
            without_key_files(id, caller.reason(&reason))
        )),
        SignOnError::KeyRefused { .. } => {
            in_the_log(id, &error.to_string());
            refused(format!(
                "the key file of the zone {id} cannot be used. It can hold the key of the zone, so it \
                 stays, and nothing of this request changed. {LOG_HAS_IT}. Stop the server, and repair \
                 the file or move it away"
            ))
        }
        SignOnError::KeyDamaged { .. } => {
            in_the_log(id, &error.to_string());
            refused(format!(
                "the key file of the zone {id} is damaged, and nothing of this request changed. \
                 {LOG_HAS_IT}. `new_key` makes another key and keeps this file under another name"
            ))
        }
        SignOnError::NoKeyFiles(_) => {
            in_the_log(id, &error.to_string());
            refused(format!(
                "the key files of the server did not open, and nothing of this request changed. \
                 {LOG_HAS_IT}"
            ))
        }
        error => refused(error.to_string()),
    }
}

/// The earlier ends that `error` names, as its text has them. The mark is there only where the caller can give
/// the answer.
fn old_ds_ends(error: &SignOnError) -> Option<Box<OldDsEnds>> {
    let SignOnError::OldDs { ends, way, .. } = error else {
        return None;
    };
    let can_answer = matches!(way, OldDsWay::Answer | OldDsWay::AnswerAgain);
    let named: Vec<OldDsEnd> = (ends.rows.iter().take(config::NAMED_ENDS))
        .filter_map(|row| {
            Some(OldDsEnd {
                action: OverrideAction::of(row.asked)?,
                at: row.received_at.value(),
                command: row.command.to_string(),
            })
        })
        .collect();
    Some(Box::new(OldDsEnds {
        mark: can_answer.then(|| ends.mark.to_string()),
        more: ends.rows.len().saturating_sub(named.len()),
        ends: named,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
