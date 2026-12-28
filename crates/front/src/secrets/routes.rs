//! The task that hands the asks of the routes of the secrets of the node to the secret task.
//!
//! The API holds one end of a channel, `api::node_secrets::SecretControl`, and this task the other,
//! as for the cache routes. A list is answered at once from the book, never behind a change. The
//! list of all secrets also looks at files, so it runs as a task of its own on a blocking thread,
//! with a bound: a disk that hangs delays no change and no stop. One look runs at a time. An ask that
//! comes meanwhile starts no task and waits for nothing: its answer is `unfinished` for the keys. A change
//! runs as a task of its own in a [`JoinSet`], which awaits the secret task, writes the one log
//! line of the change with its actor, drops the permit, and answers. So the line is written also
//! where the client went away, and no second change starts before the first is logged.
//!
//! The stop closes the intake, answers each ask that waits, a list from the book and a change with
//! `Stopping`, and joins each change that it took, so none ends unlogged at the stop of the runtime.

use std::sync::Arc;
use std::time::{Duration, Instant};

use api::node_secrets::{
    ChangeAnswer, ChangeAsk, ChangeDone, ChangeFailed, Pkcs12Answer, Pkcs12Ask, Pkcs12Failed,
    SecretAsk, SecretChange, SecretListing, SecretState,
};
use api::routes::ClientSecretState;
use api::secrets::Listed;
use tadoru_core::{NodeSecret, ServerSecret, SharedSecret};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::{JoinError, JoinSet};

use super::{Answer, Book, Done, Failure, Held, Secrets, list, noun};

mod sealing;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets::routes";

/// The stop of the task, which the start holds.
pub struct Forwarder {
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Forwarder {
    /// Close the intake, answer what waits, and join each change that the task took. The start
    /// awaits it before the stop of the secret task.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        if let Err(error) = self.task.await {
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the task of the routes of the secrets of the node did not stop cleanly");
        }
    }
}

/// Start the task over the handle of the secret task and the binary's end of the channel.
pub fn spawn(
    runtime: &tokio::runtime::Handle,
    secrets: Secrets,
    asks: mpsc::Receiver<SecretAsk>,
) -> Forwarder {
    let (stop, stopped) = oneshot::channel();
    let task = runtime.spawn(run(secrets, asks, stopped));
    Forwarder { stop, task }
}

async fn run(
    secrets: Secrets,
    mut asks: mpsc::Receiver<SecretAsk>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut changes = JoinSet::new();
    // Dropped at the stop, which waits for no look. A look changes nothing.
    let mut lists = JoinSet::new();
    let looking = Arc::new(Semaphore::new(1));
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(joined) = changes.join_next() => ended(joined),
            Some(_) = lists.join_next() => {}
            ask = asks.recv() => match ask {
                Some(SecretAsk::List(reply)) => {
                    let _ = reply.send(listing(&secrets.book().load()));
                }
                Some(SecretAsk::ClientSecret { of, reply }) => {
                    let _ = reply.send(client_secret(&secrets.book().load(), &of));
                }
                Some(SecretAsk::Every(reply)) => {
                    // The permit is taken before the task is made, so the asks of a disk that hangs
                    // cannot pile up, also those of clients that went away.
                    if let Ok(permit) = Arc::clone(&looking).try_acquire_owned() {
                        let secrets = secrets.clone();
                        lists.spawn(async move {
                            let _ = reply.send(every(&secrets, permit).await);
                        });
                    } else {
                        let _ = reply.send(not_looked(&secrets));
                    }
                }
                Some(SecretAsk::Change(ask)) => {
                    changes.spawn(change(secrets.clone(), ask));
                }
                Some(SecretAsk::Pkcs12(ask)) => {
                    changes.spawn(pkcs12(secrets.clone(), *ask));
                }
                Some(SecretAsk::Sealing(ask)) => {
                    changes.spawn(sealing::answer(secrets.clone(), ask));
                }
                None => break,
            },
        }
    }
    asks.close();
    while let Ok(ask) = asks.try_recv() {
        match ask {
            SecretAsk::List(reply) => {
                let _ = reply.send(listing(&secrets.book().load()));
            }
            SecretAsk::ClientSecret { of, reply } => {
                let _ = reply.send(client_secret(&secrets.book().load(), &of));
            }
            SecretAsk::Every(reply) => {
                let _ = reply.send(not_looked(&secrets));
            }
            SecretAsk::Sealing(ask) => sealing::refuse(ask),
            SecretAsk::Change(ask) => {
                let ChangeAsk {
                    secret,
                    change,
                    actor,
                    reply,
                    permit,
                    keep,
                    ..
                } = ask;
                let answer = Err(ChangeFailed::Stopping);
                logged(secret, &actor, Kind::of(&change), &answer);
                drop((permit, keep));
                let _ = reply.send(answer);
            }
            SecretAsk::Pkcs12(ask) => {
                let Pkcs12Ask {
                    file,
                    actor,
                    reply,
                    permit,
                    keep,
                    ..
                } = *ask;
                let answer = Err(Pkcs12Failed::Stopping);
                logged_pkcs12(&file, &actor, &answer);
                drop((permit, keep));
                let _ = reply.send(answer);
            }
        }
    }
    while let Some(joined) = changes.join_next().await {
        ended(joined);
    }
}

/// How much longer than its own bound the list waits for the end of a look.
const GRACE: Duration = Duration::from_secs(1);

/// The list with no look at a file: the book, and `unfinished` for each other kind.
fn not_looked(secrets: &Secrets) -> Vec<Listed> {
    list::of_book(&secrets.book().load(), list::unfinished())
}

/// The list of all secrets. The look at the files holds `permit` until its thread ends, so a disk
/// that hangs holds one thread, and each list after it says that its look did not finish.
async fn every(secrets: &Secrets, permit: OwnedSemaphorePermit) -> Vec<Listed> {
    let until = Instant::now() + list::BOUND;
    let files = secrets.files.clone();
    let look = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        list::keys(&files, until)
    });
    match tokio::time::timeout_at((until + GRACE).into(), look).await {
        Ok(Ok(keys)) => list::of_book(&secrets.book().load(), keys),
        _ => not_looked(secrets),
    }
}

/// A change that ended without its answer. Its permit went with it, and its reply too, which the
/// route reads as 503 `secret-uncertain`.
fn ended(joined: Result<(), JoinError>) {
    if let Err(error) = joined {
        tracing::error!(target: TARGET, error = %crate::ended(&error), "a change of a secret, or an ask for a key, ended before it was logged");
    }
}

/// Which change, for the log line.
#[derive(Clone, Copy)]
enum Kind {
    Write,
    Clear,
}

impl Kind {
    fn of(change: &SecretChange) -> Self {
        match change {
            SecretChange::Write(_) => Self::Write,
            SecretChange::Clear => Self::Clear,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Clear => "clear",
        }
    }
}

/// One change, to its end: the secret task, the log line, the permit, the answer.
async fn change(secrets: Secrets, ask: ChangeAsk) {
    let ChangeAsk {
        secret,
        change,
        actor,
        reply,
        permit,
        deadline,
        keep,
    } = ask;
    let kind = Kind::of(&change);
    let deadline = Some(deadline.into_std());
    // The route keeps a task that waits for the answer, also where its caller goes away.
    let written = matches!(change, SecretChange::Write(_));
    let answered = match change {
        SecretChange::Write(value) => secrets.write_until(secret, value, deadline).await,
        SecretChange::Clear => secrets.clear_until(secret, deadline).await,
    };
    let mut answer = answer_of(answered);
    // The permit still holds every other change of the routes off the book.
    if written
        && matches!(secret, ServerSecret::Shared(_))
        && let Ok(done) = &mut answer
    {
        let provider = secrets.book().load().entry(secret).binding.clone();
        done.bound = Some(provider.is_some());
        done.provider = provider;
    }
    logged(secret, &actor, kind, &answer);
    // The permit goes before the answer, so a caller who asks again the moment it is answered is
    // not refused as though this change still ran. The charge of the body of a write goes with it,
    // once the value is gone.
    drop((permit, keep));
    // An error is a caller that stopped waiting. The line above already says what happened.
    let _ = reply.send(answer);
}

/// One change of the PKCS #12 file and its password, to its end: the secret task, the log line,
/// the permit, the answer. A caller that goes away does not stop it.
async fn pkcs12(secrets: Secrets, ask: Pkcs12Ask) {
    let Pkcs12Ask {
        file,
        password,
        payload,
        origin,
        authority,
        acting,
        caller,
        against,
        actor,
        deadline,
        reply,
        permit,
        keep,
    } = ask;
    let shown = file.clone();
    let answer = secrets
        .pkcs12(super::pair::PairAsk {
            file,
            password,
            payload,
            origin,
            authority,
            acting,
            caller,
            against,
            deadline: deadline.into_std(),
        })
        .await;
    logged_pkcs12(&shown, &actor, &answer);
    drop((permit, keep));
    let _ = reply.send(answer);
}

/// The one line of a change of the PKCS #12 file and its password, with its actor. Never the
/// password.
fn logged_pkcs12(file: &std::path::Path, actor: &str, answer: &Pkcs12Answer) {
    let file = file.to_string_lossy();
    let file: &str = &file;
    match answer {
        Ok(done) => tracing::info!(
            target: TARGET,
            file, revision = done.revision.value(), command = done.command.as_ref().map_or("", config::CommandId::as_str), caller = actor,
            "a change of the PKCS #12 file and its password is in place"
        ),
        Err(Pkcs12Failed::Uncertain { command }) => tracing::warn!(
            target: TARGET,
            file, command = command.as_ref().map_or("", config::CommandId::as_str), caller = actor,
            "a change of the PKCS #12 file and its password is not certain"
        ),
        Err(Pkcs12Failed::Lost) => tracing::warn!(
            target: TARGET,
            file, caller = actor,
            "a change of the PKCS #12 file and its password is not certain"
        ),
        Err(Pkcs12Failed::Pending(_)) => tracing::warn!(
            target: TARGET,
            file, caller = actor,
            "a change of the PKCS #12 file and its password waits for the settle of an earlier one"
        ),
        Err(Pkcs12Failed::Superseded { file_changed }) => tracing::warn!(
            target: TARGET,
            file, caller = actor, file_changed,
            "a change of the PKCS #12 file and its password was superseded"
        ),
        Err(failed) => tracing::warn!(
            target: TARGET,
            file, caller = actor, result = pkcs12_word(failed),
            "a change of the PKCS #12 file and its password was not made"
        ),
    }
}

fn pkcs12_word(failed: &Pkcs12Failed) -> &'static str {
    match failed {
        Pkcs12Failed::Refused(_) => "refused",
        Pkcs12Failed::InPlace { .. } => "in_place",
        Pkcs12Failed::SameFile => "same_file",
        Pkcs12Failed::Superseded { .. } => "superseded",
        Pkcs12Failed::Pending(_) => "pending",
        Pkcs12Failed::Busy => "busy",
        Pkcs12Failed::LockMissing => "lock_missing",
        Pkcs12Failed::Unwritten => "unwritten",
        Pkcs12Failed::Uncertain { .. } => "uncertain",
        Pkcs12Failed::Command(_) => "command",
        Pkcs12Failed::Stopping => "stopping",
        Pkcs12Failed::Lost => "lost",
    }
}

/// What the secret task answered, in the words of the API.
fn answer_of(answered: Answer) -> ChangeAnswer {
    match answered {
        Ok(Done::Committed { reload }) => Ok(ChangeDone {
            reload,
            durable: true,
            bound: None,
            provider: None,
        }),
        Ok(Done::Uncertain { reload, .. }) => Ok(ChangeDone {
            reload,
            durable: false,
            bound: None,
            provider: None,
        }),
        Err(Failure::BadValue(bad)) => Err(ChangeFailed::BadValue(bad)),
        Err(Failure::Refused(refusal)) => Err(ChangeFailed::Refused(refusal)),
        Err(Failure::Unwritten(_)) => Err(ChangeFailed::Unwritten),
        Err(Failure::Unknown(_)) => Err(ChangeFailed::Unknown),
        Err(Failure::Lost) => Err(ChangeFailed::Lost),
        Err(Failure::Stopping) => Err(ChangeFailed::Stopping),
        Err(Failure::Expired) => Err(ChangeFailed::Expired),
        Err(Failure::Pending(words)) => Err(ChangeFailed::Pending(words)),
        Err(Failure::Busy) => Err(ChangeFailed::Busy),
        Err(Failure::LockMissing) => Err(ChangeFailed::LockMissing),
    }
}

/// The one line of a change: the secret, the actor, and the result in words. Never the value.
fn logged(secret: ServerSecret, actor: &str, kind: Kind, answer: &ChangeAnswer) {
    let change = kind.word();
    match answer {
        Ok(ChangeDone {
            reload,
            durable: true,
            ..
        }) => tracing::info!(
            target: TARGET,
            %secret, caller = %actor, change, reload = reload.word(),
            "a change of {} is in place", noun(secret)
        ),
        Ok(ChangeDone {
            reload,
            durable: false,
            ..
        }) => tracing::warn!(
            target: TARGET,
            %secret, caller = %actor, change, reload = reload.word(), result = "uncertain",
            "a change of {} is in place, and a crash can still lose it", noun(secret)
        ),
        // Unknown and lost: the change may be in place. Every other failure left the value of
        // before.
        Err(failed @ (ChangeFailed::Unknown | ChangeFailed::Lost)) => tracing::warn!(
            target: TARGET,
            %secret, caller = %actor, change, result = failed_word(failed),
            "a change of {} is not certain", noun(secret)
        ),
        Err(failed) => tracing::warn!(
            target: TARGET,
            %secret, caller = %actor, change, result = failed_word(failed),
            "a change of {} was not made", noun(secret)
        ),
    }
}

fn failed_word(failed: &ChangeFailed) -> &'static str {
    match failed {
        ChangeFailed::BadValue(_) => "bad_value",
        ChangeFailed::Refused(_) => "refused",
        ChangeFailed::Unwritten => "unwritten",
        ChangeFailed::Unknown => "unknown",
        ChangeFailed::Lost => "lost",
        ChangeFailed::Stopping => "stopping",
        ChangeFailed::Expired => "expired",
        ChangeFailed::Pending(_) => "pending",
        ChangeFailed::Busy => "busy",
        ChangeFailed::LockMissing => "lock_missing",
    }
}

/// Whether the client secret of the book is the one of the provider that `sign_in` names. A secret that was set
/// for no provider is of none, also where the settings name none.
fn client_secret(book: &Book, sign_in: &settings::sign_in::SignIn) -> ClientSecretState {
    let entry = book.entry(SharedSecret::OidcClientSecret);
    match &entry.held {
        Held::Unset => ClientSecretState::Absent,
        Held::Unreadable(_) => ClientSecretState::Unreadable,
        Held::Set { .. } => match (&entry.binding, super::binding_of(sign_in)) {
            (Some(set_for), Some(runs)) if *set_for == runs => ClientSecretState::Ready,
            _ => ClientSecretState::OtherProvider,
        },
    }
}

/// What each name of the book holds, with no value.
fn listing(book: &Book) -> Vec<SecretListing> {
    NodeSecret::ALL
        .into_iter()
        .map(|secret| {
            let state = match &book.entry(secret).held {
                Held::Unset => SecretState::Unset,
                Held::Set { changed_at, .. } => SecretState::Set {
                    changed_at: changed_at.and_then(list::seconds),
                },
                Held::Unreadable(fault) => SecretState::Unreadable(*fault),
            };
            SecretListing { secret, state }
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
