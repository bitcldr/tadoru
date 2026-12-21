//! The steps of an upload that wait: the text, the record of the tag, the manifest, the batch, the
//! submit and the record of a refusal.
//!
//! Each runs by the one deadline of the request, and each blocking task that holds the text keeps a
//! clone of the [`Charge`] of the body. The submit and the record of a refusal take the steps of
//! `routes::change_on` and `routes::refuse_keyed_as`, with no answer of their own: their outcome is
//! a [`Landed`], so a repeat of the key stays a repeat up to the answer of the upload, and a
//! revision that moved is the `409` of the upload. A thread that does not end is answered with its
//! task id alone, never with the text of its panic.

use std::sync::Arc;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

use axum::http::{HeaderMap, StatusCode};
use config::{Command, ConfigManager, Payload};
use tokio::time::Instant;

use super::batch::{Built, Planned};
use super::identity::ListText;
use super::landing::{self, Landed, Refusal, Sent};
use crate::guard::Charge;
use crate::problem::Problem;
use crate::{ApiState, auth};

/// The body as the text of a list, with its SHA-256, read on a blocking thread that keeps `keep`
/// until it ends. A body that is not UTF-8 is `400 unreadable-body`.
pub async fn read_text(
    body: axum::body::Bytes,
    keep: Option<Arc<Charge>>,
    deadline: Instant,
) -> Result<ListText, Problem> {
    if Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let reading = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        #[cfg(test)]
        hooks::reach(hooks::Kind::Text, &String::from_utf8_lossy(&body));
        let text = String::from_utf8(Vec::from(body)).map_err(|error| {
            Problem::new(
                StatusCode::BAD_REQUEST,
                "unreadable-body",
                "The body is not text",
                format!(
                    "an uploaded list is UTF-8, and this is not: {}",
                    error.utf8_error()
                ),
            )
        })?;
        Ok(ListText::new(text))
    });
    match tokio::time::timeout_at(deadline, reading).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(read)) => read,
        Ok(Err(error)) => Err(landing::unjoined(
            &error,
            "the read of the list",
            landing::Act::Upload,
        )),
    }
}

/// The `409` of an `If-Match` that does not name the tag of `base`, the revision that the route
/// read, so the route checks no list for it. `None` where the request sends no `If-Match`, where it
/// names the tag of `base`, and where the record of `base` does not read: the applier then decides
/// under its lock. The record is read by `deadline`, and past it the answer is `503 out-of-time`,
/// with nothing submitted.
pub async fn stale(
    config: &Arc<ConfigManager>,
    against: Option<&config::Against>,
    base: u64,
    deadline: Instant,
) -> Result<Option<Problem>, Problem> {
    stale_for(config, against, base, deadline, landing::Act::Upload).await
}

/// [`stale`] for the route `act`, whose words a thread that did not end takes.
pub async fn stale_for(
    config: &Arc<ConfigManager>,
    against: Option<&config::Against>,
    base: u64,
    deadline: Instant,
    act: landing::Act,
) -> Result<Option<Problem>, Problem> {
    let Some(against) = against else {
        return Ok(None);
    };
    let refused = || {
        Some(Problem::from(&config::CommandError::Stale {
            submitted: against.said.clone(),
            current: base.to_string(),
        }))
    };
    // A list with no tag that names a record matches no revision: an empty list, a weak tag and a
    // bare revision are such lists, so no record is read for them.
    if against.tags.is_empty() {
        return Ok(refused());
    }
    let identity = match config.zones().viewed_identity(Revision::new(base)) {
        Some(identity) => Some(identity),
        None => {
            if Instant::now() >= deadline {
                return Err(crate::routes::out_of_time());
            }
            let manager = Arc::clone(config);
            #[cfg(test)]
            let said = against.said.clone();
            let reading = tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                hooks::reach(hooks::Kind::Record, &said);
                manager.record_identity(Revision::new(base))
            });
            match tokio::time::timeout_at(deadline, reading).await {
                Err(_) => return Err(crate::routes::out_of_time()),
                Ok(Ok(Ok(identity))) => identity,
                // The applier reads the record again under its lock, and decides.
                Ok(Ok(Err(_))) => None,
                Ok(Err(error)) => {
                    return Err(landing::unjoined(&error, "the read of the record", act));
                }
            }
        }
    };
    match identity {
        Some(identity)
            if against
                .tags
                .contains(&config::RecordTag::of(Revision::new(base), &identity)) =>
        {
            Ok(None)
        }
        Some(_) => Ok(refused()),
        None => Ok(None),
    }
}

/// The files of revision `base`, from its record, by `deadline`. A record that does not read where
/// `base` no longer runs is the `409` of a moved base, and the route does not read again. Where
/// `base` still runs, it is a `500`, and nothing is submitted. The words of the error name the
/// state root, so they go to the log and not into the answer.
pub async fn held_at(
    config: &Arc<ConfigManager>,
    base: u64,
    deadline: Instant,
    act: landing::Act,
) -> Result<config::generation::Digests, Problem> {
    if Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let manager = Arc::clone(config);
    let listing =
        tokio::task::spawn_blocking(
            move || match manager.recorded_digests(Revision::new(base)) {
                Ok(held) => Ok(held),
                Err(error) => match manager.generations().current() {
                    Ok(current) if current != Some(Revision::new(base)) => Err(None),
                    _ => Err(Some(error.to_string())),
                },
            },
        );
    match tokio::time::timeout_at(deadline, listing).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(Ok(held))) => Ok(held),
        Ok(Ok(Err(None))) => Err(landing::moved(base, act)),
        Ok(Ok(Err(Some(why)))) => {
            tracing::warn!(
                revision = base,
                reason = %why,
                "the record of the running revision does not say which files it holds"
            );
            Err(Problem::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage",
                "The files of the revision could not be listed",
                format!(
                    "the record of revision {base}, which runs, does not say which files it holds. \
                     The log of the server says why"
                ),
            ))
        }
        Ok(Err(error)) => Err(landing::unjoined(&error, "the list of the files", act)),
    }
}

/// The batch of the upload of `text` against `held`, built on a blocking thread that keeps `keep`
/// until it ends, by `deadline`. The text moves into the thread, and from there
/// into the batch, with no copy where the check let go of its clone.
pub async fn built(
    planned: Planned,
    text: ListText,
    held: config::generation::Digests,
    keep: Option<Arc<Charge>>,
    deadline: Instant,
) -> Result<Built, Problem> {
    if Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let building = tokio::task::spawn_blocking(move || {
        let _keep = keep;
        planned.batch(text, &held)
    });
    match tokio::time::timeout_at(deadline, building).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(built)) => Ok(built),
        Ok(Err(error)) => Err(landing::unjoined(
            &error,
            "the build of the batch",
            landing::Act::Upload,
        )),
    }
}

/// What a write of the upload needs of its request.
pub struct Request<'a> {
    pub state: &'a ApiState,
    pub headers: &'a HeaderMap,
    /// What names the command ([`super::identity::identity_of`]).
    pub identity: &'a Payload,
    pub caller: &'a auth::Caller,
    /// The revision that the route read.
    pub base: u64,
    pub deadline: Instant,
    /// Which route it is, for the words of its answers.
    pub act: landing::Act,
    /// The words of the audit row of a refusal recorded under a key, where the words of the
    /// identity say nothing a person reads, as for the import. `None` takes the
    /// words of the identity.
    pub summary: Option<&'a str>,
}

/// Submit `batch` against the base of `request`, and say how its command stands. With a key it is
/// `submit_on` with no test of a change, and with none `submit_without_key`, so the same text with
/// no key is `Unchanged` from the applier alone. The thread of the write holds a place of the write
/// path and `keep` until it ends, also after the deadline, when the answer is `503 still-writing`.
pub async fn submit(
    request: &Request<'_>,
    batch: Payload,
    keep: Option<Arc<Charge>>,
) -> Result<Landed, Problem> {
    let Request {
        state,
        headers,
        identity,
        caller,
        base,
        deadline,
        act,
        ..
    } = *request;
    if Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let against = crate::entity_tag::against(headers)?;
    let (id, sent) = match crate::routes::keyed_id(headers, identity, caller)? {
        Some(id) => (id, Sent::Keyed),
        None => (
            match &against {
                Some(against) => config::command_id_against("api", identity, against),
                None => config::command_id("api", identity, Revision::new(base)),
            },
            Sent::Unkeyed,
        ),
    };
    let name = id.to_string();
    let command = Command {
        id,
        origin: config::ChangeOrigin::Api {
            user: caller.name.clone(),
        },
        revision: against,
        payload: batch,
    };
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(crate::routes::too_many_changes());
    };
    let config = Arc::clone(&state.config);
    let now = crate::routes::now_seconds();
    #[cfg(test)]
    let key = name.clone();
    let writing = tokio::task::spawn_blocking(move || {
        let _place = place;
        let _keep = keep;
        #[cfg(test)]
        hooks::reach(hooks::Kind::Write, &key);
        match sent {
            Sent::Keyed => {
                config.submit_on(command, Revision::new(base), false, UnixSeconds::new(now))
            }
            Sent::Unkeyed => {
                config.submit_without_key(command, Some(Revision::new(base)), UnixSeconds::new(now))
            }
        }
    });
    match tokio::time::timeout_at(deadline, writing).await {
        Err(_) => Err(landing::still_writing(&name)),
        Ok(Ok(result)) => landing::applied(sent, result, base, act),
        Ok(Err(error)) => Err(landing::unsettled(
            &error,
            &format!("the write of the {}", act.noun()),
            &name,
            act,
        )),
    }
}

/// Refuse the upload with `refusal`, whose words are `detail`, against the base of `request`, under
/// the lock of the applier ([`ConfigManager::refuse_on`]). With a key the refusal is recorded under
/// it, so a retry gets the same words (`409 already-refused`). Without one nothing is recorded, and
/// the applier still holds a stale `If-Match` to its revision. A command of the key that landed
/// first is a repeat, and a base that moved is the `409` of the upload.
pub async fn refuse<R>(
    request: &Request<'_>,
    refusal: R,
    detail: &str,
) -> Result<Landed, Refusal<R>> {
    let Request {
        state,
        headers,
        identity,
        caller,
        base,
        deadline,
        act,
        summary,
    } = *request;
    let against = crate::entity_tag::against(headers)
        .map_err(|problem| Refusal::Problem(Box::new(problem)))?;
    let keyed = crate::routes::keyed_id(headers, identity, caller)
        .map_err(|problem| Refusal::Problem(Box::new(problem)))?
        .map(|id| Command {
            id,
            origin: config::ChangeOrigin::Api {
                user: caller.name.clone(),
            },
            revision: against.clone(),
            payload: identity.clone(),
        });
    if Instant::now() >= deadline {
        return Err(Refusal::Problem(Box::new(crate::routes::out_of_time())));
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(Refusal::Problem(
            Box::new(crate::routes::too_many_changes()),
        ));
    };
    let config = Arc::clone(&state.config);
    let detail = String::from(detail);
    let summary = summary.map(String::from);
    let now = crate::routes::now_seconds();
    let named = keyed.as_ref().map(|command| command.id.to_string());
    #[cfg(test)]
    let key = named.clone().unwrap_or_default();
    let recording = tokio::task::spawn_blocking(move || {
        let _place = place;
        #[cfg(test)]
        hooks::reach(hooks::Kind::Write, &key);
        config.refuse_on(
            keyed.as_ref(),
            summary.as_deref(),
            against.as_ref(),
            &detail,
            Revision::new(base),
            UnixSeconds::new(now),
        )
    });
    match tokio::time::timeout_at(deadline, recording).await {
        Err(_) => Err(Refusal::Problem(Box::new(match named {
            Some(name) => landing::still_writing(&name),
            None => crate::routes::out_of_time(),
        }))),
        Ok(Ok(result)) => landing::refused(result, refusal, base, act),
        Ok(Err(error)) => Err(Refusal::Problem(Box::new(match &named {
            Some(name) => landing::unsettled(&error, "the record of the refusal", name, act),
            None => landing::unjoined(&error, "the record of the refusal", act),
        }))),
    }
}

/// Hold that the base of `request` still runs and that its `If-Match` names it, under the lock of
/// the applier, for a request with no key that submits nothing: the import of a file that adds
/// nothing (`crate::list_import`). Nothing is recorded. A base that moved is the `409` of the
/// route, and a stale `If-Match` is the conflict that it always is. The check takes a place among
/// the changes that wait, and waits until the deadline at most, as a refusal does.
pub async fn confirm(request: &Request<'_>) -> Result<(), Problem> {
    let Request {
        state,
        headers,
        base,
        deadline,
        act,
        ..
    } = *request;
    let against = crate::entity_tag::against(headers)?;
    if Instant::now() >= deadline {
        return Err(crate::routes::out_of_time());
    }
    let Ok(place) = state.writing.clone().try_acquire_owned() else {
        return Err(crate::routes::too_many_changes());
    };
    let config = Arc::clone(&state.config);
    let now = crate::routes::now_seconds();
    let confirming = tokio::task::spawn_blocking(move || {
        let _place = place;
        config.refuse_on(
            None,
            None,
            against.as_ref(),
            "",
            Revision::new(base),
            UnixSeconds::new(now),
        )
    });
    match tokio::time::timeout_at(deadline, confirming).await {
        Err(_) => Err(crate::routes::out_of_time()),
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(config::CommandError::Moved { .. }))) => Err(landing::moved(base, act)),
        Ok(Ok(Err(error))) => Err(Problem::from(&error)),
        Ok(Err(error)) => Err(landing::unjoined(&error, "the check of the revision", act)),
    }
}

/// The places where a test holds or breaks a blocking thread of the upload, each by a key of its
/// own test: the text of the body, the `If-Match` as sent, or the command id. So tests that run at
/// once do not take each other's acts.
#[cfg(test)]
pub(crate) mod hooks {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    /// Which thread.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Kind {
        Text,
        Record,
        Write,
    }

    /// What the thread does.
    pub(crate) enum Act {
        /// Panic with this text.
        Panic(&'static str),
        /// Say that it started, then wait for the test.
        Hold(Sender<()>, Receiver<()>),
    }

    static ACTS: Mutex<Vec<(Kind, String, Act)>> = Mutex::new(Vec::new());

    /// Make the next thread of `kind` whose key is `key` do `act`.
    pub(crate) fn on(kind: Kind, key: impl Into<String>, act: Act) {
        if let Ok(mut acts) = ACTS.lock() {
            acts.push((kind, key.into(), act));
        }
    }

    /// A hold, with the receiver that hears the start and the sender that lets it go.
    pub(crate) fn hold() -> (Act, Receiver<()>, Sender<()>) {
        let (started, heard) = std::sync::mpsc::channel();
        let (release, waits) = std::sync::mpsc::channel();
        (Act::Hold(started, waits), heard, release)
    }

    pub(super) fn reach(kind: Kind, key: &str) {
        let taken = ACTS.lock().ok().and_then(|mut acts| {
            let at = acts
                .iter()
                .position(|(held, named, _)| *held == kind && named == key)?;
            Some(acts.remove(at).2)
        });
        match taken {
            Some(Act::Panic(text)) => panic!("{text}"),
            Some(Act::Hold(started, release)) => {
                let _ = started.send(());
                let _ = release.recv();
            }
            None => {}
        }
    }
}

#[cfg(test)]
#[path = "write_tests.rs"]
mod tests;
