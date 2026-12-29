//! A change of the configuration by a person who can send a proof with it in the header `Tadoru-Proof`.
//!
//! The order saves the proof, because it works once. A mistake of the request comes first. Then comes a stored
//! answer of the same key, which needs no proof. Then the server asks which word the change needs, and only
//! then judges the proof. The applier decides under its lock whether the word is enough.

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use config::{Authority, Command, CommandError, Payload};
use tadoru_core::rights::{Touched, Word};
use tadoru_core::{Again, UnixSeconds};

use super::code::{Takes, Whence};
use super::login::hooks;
use super::proof::{self, Person};
use super::{
    Change, Held, Refinement, Step, Warned, change_with, id_of, keyed_id, moving, now_seconds,
    out_of_time, refused, too_many_changes,
};
use crate::auth::{self, Caller, How};
use crate::changes_running::{NoPlace, Place};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::proof_header::HeaderProof;
use crate::{ApiState, RequestBound};

/// The name that a refusal of a proof in the header gives as its `setting`.
const FIELD: &str = proof::PROOF_FIELD;

/// When a route asks for a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Asks {
    /// Where the applier says that the change needs one.
    WhereNeeded,
    /// For each change, once the applier checked it. So a value that the server does not take uses no proof.
    Always,
}

/// What a change takes from its request for the proof.
pub(super) struct Showing {
    whence: Whence,
    proof: Option<HeaderProof>,
    bound: Option<RequestBound>,
    charge: Option<Arc<Charge>>,
}

impl<S: Send + Sync> FromRequestParts<S> for Showing {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        Ok(Self {
            whence: Whence::from_request_parts(parts, state).await?,
            proof: parts.extensions.get::<HeaderProof>().cloned(),
            bound: parts.extensions.get::<RequestBound>().cloned(),
            charge: parts.extensions.get::<Arc<Charge>>().cloned(),
        })
    }
}

/// The word that a change comes on once its proof is used up, and the place of its id, until the applier is done.
pub(super) struct Proved {
    pub(super) authority: Authority,
    pub(super) place: Option<Place>,
}

/// Apply `payload` for `caller`, with the proof of the request where it has one.
pub(super) async fn apply(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &Caller,
    showing: Showing,
    asks: Asks,
) -> Response {
    applied(state, headers, payload, caller, showing, asks)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn applied(
    state: &ApiState,
    headers: &HeaderMap,
    payload: Payload,
    caller: &Caller,
    showing: Showing,
    asks: Asks,
) -> Result<Response, Problem> {
    let Showing {
        whence,
        proof,
        bound,
        charge,
    } = showing;
    let until = tokio::time::Instant::now() + state.waits.change();
    let shown = proof.and_then(|proof| proof.take());
    if shown.is_some() {
        proof::session_alone(caller)?;
    }
    let against = crate::entity_tag::against(headers)?;
    let keyed = keyed_id(headers, &payload, caller)?.is_some();
    let id = id_of(state, headers, &payload, caller, against.as_ref(), None)?;
    // The looks before the change read it, and the change takes the payload itself.
    let command = Arc::new(caller.command(id, against, payload.clone()));

    // From before the proof to the end of the change. An id with no key names no person, so another person can
    // have a change of it, and its first answer is not for this caller.
    let mut place = None;
    if keyed {
        // Who needs a proof in any case does not wait for the answer of a try that runs.
        let waits_not = shown.is_some() || asks == Asks::Always;
        if shown.is_some() {
            place = Some(
                (state.bodies.running())
                    .take(&command.id)
                    .map_err(|why| no_place(why, &command))?,
            );
        } else if state.bodies.running().runs(&command.id) {
            return Err(runs(&command));
        }
        if let Some(answer) = stored(state, caller, &command, waits_not, charge.as_ref()).await? {
            return Ok(answer);
        }
    }

    let change = |payload| Change {
        payload,
        identity: None,
        caller,
        turned_off: Vec::new(),
        refine: refinement(caller),
        base: None,
        deadline: Some(until),
        keep: charge.clone(),
        warned: Warned::Listed,
    };
    let early = (keyed, asks, until, charge.as_ref());
    let Some(shown) = shown else {
        if asks == Asks::Always {
            let word = needed(state, caller, &command, early).await?;
            caller.gave_no_proof(state);
            return Err(needs_a_proof(word.max(Word::Proof)));
        }
        return Ok(answered(
            change_with(state, headers, change(payload), None).await,
        ));
    };

    let word = needed(state, caller, &command, early).await?;
    hooks::looked(&state.auth, &caller.id);
    // A first try with no proof has no place, and it can land while the look above waits for the applier. One
    // window stays: a first try that waits behind that look lands after this one, and then the code is used up
    // for a change that is there. A place for each keyed change closes it, but then an ordinary repeat gets a 503
    // in place of its answer.
    if keyed && let Some(answer) = stored(state, caller, &command, true, charge.as_ref()).await? {
        return Ok(answer);
    }
    let read = proof::read(shown, takes_for(word))?;
    let held = charge.clone().map(axum::Extension);
    let Person { proved, attempt } = proof::proved_by(state, caller, whence, held, read).await?;
    own_factor(word, proved.has_code())?;
    if tokio::time::Instant::now() >= until {
        return Err(out_of_time());
    }

    if let Some(bound) = bound {
        bound.answer_late_with(late);
    }
    // One task uses the proof up and applies the change, also where the client goes away, so a code is not
    // used up for a change that nobody tried.
    let (state, headers, caller) = (state.clone(), headers.clone(), caller.clone());
    let work = async move {
        let auth = Arc::clone(&state.auth);
        let began_as_admin = caller.administers();
        let held = Held::of(charge.clone().map(axum::Extension));
        let spent = tokio::task::spawn_blocking(move || {
            let _held = held.begin();
            let clock = || UnixSeconds::new(now_seconds());
            auth.spend_for_change(&proved, began_as_admin, &clock)
        })
        .await;
        let failed = "Using the proof failed";
        let authority = match spent {
            Ok(Ok(Ok(authority))) => authority,
            Ok(Ok(Err(state::Unproved::FactorOn))) => return Err(attempt.factor_on(&state)),
            Ok(Ok(Err(state::Unproved::CodeUsed))) => return Err(attempt.code_used(&state)),
            Ok(Ok(Err(
                state::Unproved::Moved
                | state::Unproved::Needed
                | state::Unproved::Ended
                | state::Unproved::NoRight,
            ))) => {
                return Err(proof::moved());
            }
            Ok(Err(error)) => return Err(Problem::store(failed, &error)),
            Err(error) => return Err(Problem::storage(failed, crate::problem::ended(&error))),
        };
        attempt.succeeded();
        let change = Change {
            payload,
            identity: None,
            caller: &caller,
            turned_off: Vec::new(),
            refine: refinement(&caller),
            base: None,
            deadline: Some(until),
            keep: charge,
            warned: Warned::Listed,
        };
        let proved = Proved { authority, place };
        Ok(answered(
            change_with(&state, &headers, change, Some(proved)).await,
        ))
    };
    // The task has none of what this request set for its thread. The budget of the reads goes with it, and so
    // must the mark of a body whose text no row may hold. The crate sets nothing else.
    proof::ended(auth::to_its_end(crate::pin_shape::carried(work)).await)?
}

fn answered(step: Step) -> Response {
    match step {
        Step::Answer(answer) => answer,
        // Without a base nothing moves under the change.
        Step::Again => moving().into_response(),
    }
}

/// The answer that the first try of a keyed `command` got, for a caller who still has the rights that it needed.
/// A try that has no answer yet is a 503 where a proof came, or where the caller cannot wait for its turn with no
/// proof. Everybody else waits at the applier and gets the answer there.
async fn stored(
    state: &ApiState,
    caller: &Caller,
    command: &Arc<Command>,
    with_proof: bool,
    charge: Option<&Arc<Charge>>,
) -> Result<Option<Response>, Problem> {
    let config = Arc::clone(&state.config);
    let asked = Arc::clone(command);
    let keep = charge.cloned();
    let read = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        let found = config.early().stored_for(&asked)?;
        let waits = matches!(found, Some(CommandError::Unfinished { .. }))
            && !with_proof
            && config.early().repeat_of(&asked).is_ok();
        Ok::<_, CommandError>(found.filter(|_| !waits))
    });
    match read.await {
        Ok(Ok(None)) => Ok(None),
        Ok(Ok(Some(CommandError::Unfinished { .. }))) => Err(runs(command)),
        Ok(Ok(Some(error))) => Ok(Some(refused(
            state,
            caller,
            &error,
            refinement(caller),
            Warned::Listed,
        ))),
        Ok(Err(error)) => {
            caller.heard(state, &error);
            Err(caller.told_in(state, &error, refinement(caller)))
        }
        Err(error) => Err(Problem::storage(
            "The change could not be read",
            crate::problem::ended(&error),
        )),
    }
}

/// How the early look takes its command: whether a key came, when the route asks, the end of its wait and the charge
/// of its body.
type Early<'a> = (bool, Asks, tokio::time::Instant, Option<&'a Arc<Charge>>);

/// The word that `command` needs, as the state is now, once the check passed where the route asks always. It
/// waits for the applier as a change does, so it holds a place among the changes and the charge of its body until
/// it ends, also past the end of the request.
async fn needed(
    state: &ApiState,
    caller: &Caller,
    command: &Arc<Command>,
    (keyed, asks, until, charge): Early<'_>,
) -> Result<Word, Problem> {
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(too_many_changes());
    };
    let (config, command) = (Arc::clone(&state.config), Arc::clone(command));
    let keep = charge.cloned();
    let again = match keyed {
        true => Again::Never,
        false => Again::Always,
    };
    let asked = tokio::task::spawn_blocking(move || {
        let (_place, _keep) = (place, keep);
        let now = UnixSeconds::new(now_seconds());
        let word = config.early().word_for(&command, again, now)?;
        if asks == Asks::Always {
            config.early().check_before_a_proof(&command, keyed, now)?;
        }
        Ok::<_, CommandError>(word)
    });
    let Ok(asked) = tokio::time::timeout_at(until, asked).await else {
        return Err(out_of_time());
    };
    match asked {
        Ok(Ok(word)) => Ok(word),
        Ok(Err(error)) => {
            caller.heard(state, &error);
            Err(caller.told_in(state, &error, refinement(caller)))
        }
        Err(error) => Err(Problem::storage(
            "The change could not be read",
            crate::problem::ended(&error),
        )),
    }
}

/// How a refusal for a missing proof answers `caller`. For who is no admin, the role is what is missing.
fn refinement(caller: &Caller) -> Refinement {
    match (caller.administers(), caller.how) {
        (true, How::Session) => for_a_session,
        (true, How::Token) => for_a_token,
        (true, How::Local) | (false, _) => |_| None,
    }
}

/// The word that `error` says is missing, where it is a proof.
fn missing_proof(error: &CommandError) -> Option<Word> {
    match error {
        CommandError::NotAllowed {
            missing: Touched::AdminOnly { needs },
        } if *needs > Word::Role => Some(*needs),
        _ => None,
    }
}

fn for_a_session(error: &CommandError) -> Option<Problem> {
    missing_proof(error).map(needs_a_proof)
}

/// The 403 of a session that sent no proof, or none that is enough for `word`.
fn needs_a_proof(word: Word) -> Problem {
    let detail = match word {
        Word::ProofByPhone => {
            "this change now needs a code of your phone. Send your current password and that code in the header \
             `Tadoru-Proof`"
        }
        Word::Role | Word::Proof => {
            "this changes who can log in. Send the current password of your own account, and with a second factor a \
             code, in the header `Tadoru-Proof`"
        }
    };
    Problem {
        setting: Some(String::from(FIELD)),
        ..Problem::new(
            StatusCode::FORBIDDEN,
            "proof-needed",
            "This needs your password again",
            detail,
        )
    }
}

fn for_a_token(error: &CommandError) -> Option<Problem> {
    missing_proof(error).map(|_| proof::needs_a_person())
}

/// The codes that a change takes which needs `word`.
fn takes_for(word: Word) -> Takes {
    match word {
        Word::ProofByPhone => Takes::PhoneAlone,
        Word::Role | Word::Proof => Takes::Either,
    }
}

/// Refuse a right proof with no code, where the change needs one of the phone: the account has no second factor.
fn own_factor(word: Word, has_code: bool) -> Result<(), Problem> {
    if word == Word::ProofByPhone && !has_code {
        return Err(Problem::new(
            StatusCode::CONFLICT,
            "enroll-first",
            "Your own account has no second factor",
            "turn a second factor on for your own account first, and then ask others for one. Nothing changed",
        ));
    }
    Ok(())
}

fn no_place(why: NoPlace, command: &Command) -> Problem {
    match why {
        NoPlace::Runs => runs(command),
        NoPlace::Full => Problem {
            wait: std::num::NonZeroU32::new(1),
            ..Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "changes-busy",
                "Too many changes run at once",
                "the server keeps no more changes with a proof at once. Your proof was not used. Try again in a \
                 moment",
            )
        },
    }
}

/// The 503 of a repeat whose first try runs.
fn runs(command: &Command) -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        format!(
            "a change with this Idempotency-Key runs, and it has no outcome yet. It is command {}. A proof that came \
             with this request was not used. Send it again in a moment with the same key",
            command.id
        ),
    )
}

/// The answer of a request that ended while its change ran.
fn late() -> Response {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "still-writing",
        "The change has not settled",
        "the change did not end in time, and it can still land. Send it again with the same Idempotency-Key to get \
         its outcome, or look for it in /api/revisions",
    )
    .into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn missing(needs: Word) -> CommandError {
        CommandError::NotAllowed {
            missing: Touched::AdminOnly { needs },
        }
    }

    /// A change that needs a code of the phone takes no recovery code, and it sends an admin with no second factor
    /// to turn one on. One that needs a proof takes each. No setting asks for the phone yet, so the word is given
    /// here. Break: each change takes a recovery code.
    #[test]
    fn a_word_of_the_phone_takes_no_recovery_code() {
        let code = tadoru_core::totp::RecoveryCode::new([5; tadoru_core::totp::RecoveryCode::LEN]);
        let shown = || -> crate::routes::Proof {
            let code = code.text();
            let shown = serde_json::json!({"password": "a", "code": code.expose().to_string()});
            // From a text, because a member of a proof reads from the text of its body alone.
            serde_json::from_str(&shown.to_string()).unwrap()
        };
        for word in [Word::Role, Word::Proof] {
            assert!(proof::read(shown(), takes_for(word)).is_ok());
            assert!(own_factor(word, false).is_ok());
        }
        let refused = proof::read(shown(), takes_for(Word::ProofByPhone));
        let refused = refused
            .err()
            .expect("a recovery code is no code of the phone");
        assert_eq!(refused.status, 422);
        assert!(own_factor(Word::ProofByPhone, true).is_ok());
        let refused = own_factor(Word::ProofByPhone, false).expect_err("no second factor");
        assert_eq!(refused.status, 409);
        assert_eq!(refused.kind, "/problems/enroll-first");
    }

    /// Each word that is missing has its own answer for a session, and a token is told that it needs a person. A
    /// missing role is no missing proof.
    #[test]
    fn each_missing_word_has_its_answer() {
        let [proof, phone] = [Word::Proof, Word::ProofByPhone].map(|word| {
            let told = for_a_session(&missing(word)).unwrap();
            assert_eq!(told.kind, "/problems/proof-needed");
            assert!(for_a_token(&missing(word)).is_some());
            told.detail
        });
        assert!(phone.contains("code of your phone"), "{phone}");
        assert_ne!(proof, phone);
        assert!(for_a_session(&missing(Word::Role)).is_none());
        assert!(for_a_token(&missing(Word::Role)).is_none());
    }
}
