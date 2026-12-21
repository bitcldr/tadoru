//! The task that hands the asks of the routes of the TSIG keys to the secret task.
//!
//! The API holds one end of a channel, `api::tsig_keys::TsigControl`, and this task the other, as
//! for the routes of the secrets of the node. A list is answered at once from what the file holds
//! now, never behind a change. A change runs as a task of its own in a [`JoinSet`], which awaits
//! the secret task, writes the one log line of the change with its actor, drops the permit and the
//! charge of the body, and answers. So the line is written also where the client went away, and no
//! second change starts before the first is logged.
//!
//! A remove that can have taken a key out of the served set reads the revision in force after it,
//! in the task of the change, which runs to its end whatever the caller does. Where that revision
//! names the key, it logs the warning of a revision that names a key that the server does not hold.
//!
//! The stop closes the intake, answers each ask that waits, a list from what the file holds and a
//! change with `Stopping`, and joins each change that it took, so none ends unlogged at the stop of
//! the runtime.
//!
//! A made secret goes from the secret task to the answer by moves alone: no line, no `Debug` and no
//! error of this module holds it.

use std::sync::Arc;

use api::tsig_keys::{
    AddSecret, AddedKey, KeyAnswer, KeyAsk, KeyChange, KeyDone, KeyFailed, KeyList, KeyListing,
    ShownSecret, TsigAsk,
};
use dns_proto::Name;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinError, JoinSet};

use super::{Held, KeyAdded, KeyFailure, KeyRemoved, KeySecret, NewKey, TsigServed};
use crate::secrets::Secrets;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::secrets::tsig::routes";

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
            tracing::error!(target: TARGET, error = %crate::ended(&error), "the task of the routes of the TSIG keys did not stop cleanly");
        }
    }
}

/// Start the task over the handle of the secret task, what it serves of the keys, the revision in
/// force, and the binary's end of the channel.
pub fn spawn(
    runtime: &tokio::runtime::Handle,
    secrets: Secrets,
    served: TsigServed,
    live: Arc<settings::Live>,
    asks: mpsc::Receiver<TsigAsk>,
) -> Forwarder {
    let (stop, stopped) = oneshot::channel();
    let task = runtime.spawn(run(secrets, served, live, asks, stopped));
    Forwarder { stop, task }
}

async fn run(
    secrets: Secrets,
    served: TsigServed,
    live: Arc<settings::Live>,
    mut asks: mpsc::Receiver<TsigAsk>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut changes = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(joined) = changes.join_next() => ended(joined),
            ask = asks.recv() => match ask {
                Some(TsigAsk::List(reply)) => {
                    let _ = reply.send(listing(&served.held()));
                }
                Some(TsigAsk::Change(ask)) => {
                    changes.spawn(change(secrets.clone(), Arc::clone(&live), ask));
                }
                None => break,
            },
        }
    }
    asks.close();
    while let Ok(ask) = asks.try_recv() {
        match ask {
            TsigAsk::List(reply) => {
                let _ = reply.send(listing(&served.held()));
            }
            TsigAsk::Change(ask) => {
                let KeyAsk {
                    change,
                    actor,
                    reply,
                    permit,
                    keep,
                } = ask;
                let (kind, name) = Kind::of(&change);
                // The secret of an add that never starts drops here, and is wiped.
                drop(change);
                let answer: KeyAnswer = Err(KeyFailed::Stopping);
                logged(kind, &name, &actor, &answer);
                drop((permit, keep));
                let _ = reply.send(answer);
            }
        }
    }
    while let Some(joined) = changes.join_next().await {
        ended(joined);
    }
}

/// A change that ended without its answer. Its permit went with it, and its reply too, which the
/// route reads as 503 `tsig-keys-uncertain`.
fn ended(joined: Result<(), JoinError>) {
    if let Err(error) = joined {
        tracing::error!(target: TARGET, error = %crate::ended(&error), "a change of a TSIG key ended before it was logged");
    }
}

/// Which change, for the log line.
#[derive(Clone, Copy)]
enum Kind {
    Add,
    Remove,
}

impl Kind {
    /// The kind of `change`, and the name of its key in the form that the list shows.
    fn of(change: &KeyChange) -> (Self, String) {
        match change {
            KeyChange::Add { name, .. } => (Self::Add, shown(name)),
            KeyChange::Remove { name } => (Self::Remove, shown(name)),
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }
}

/// The name in lower case, in presentation form without its last dot, as the list shows it.
fn shown(name: &Name<'_>) -> String {
    let mut text = name.to_string().to_ascii_lowercase();
    if text.len() > 1 {
        text.pop();
    }
    text
}

/// One change, to its end: the secret task, the log line, the permit and the charge, the answer.
async fn change(secrets: Secrets, live: Arc<settings::Live>, ask: KeyAsk) {
    let KeyAsk {
        change,
        actor,
        reply,
        permit,
        keep,
    } = ask;
    let mut reply = reply;
    let (kind, name) = Kind::of(&change);
    let removing = match &change {
        KeyChange::Remove { name } => Some(name.clone()),
        KeyChange::Add { .. } => None,
    };
    let mut work = std::pin::pin!(async {
        match change {
            KeyChange::Add {
                name,
                algorithm,
                secret,
            } => {
                let secret = match secret {
                    AddSecret::Given(octets) => KeySecret::Given(octets),
                    AddSecret::Make => KeySecret::Make,
                };
                let key = NewKey {
                    name,
                    algorithm,
                    secret,
                };
                added(secrets.add_key(key).await)
            }
            KeyChange::Remove { name } => removed(secrets.remove_key(name).await),
        }
    });
    // A caller that goes away does not stop the change: the line says so, and the work goes on.
    let answer = tokio::select! {
        answer = &mut work => answer,
        () = reply.closed() => {
            tracing::debug!(target: TARGET, key = %name, change = kind.word(), "the caller of a change of a TSIG key went away, and the change goes on");
            work.await
        }
    };
    logged(kind, &name, &actor, &answer);
    if let Some(removed) = &removing
        && may_be_gone(&answer)
    {
        named_after_remove(&live, removed);
    }
    // The permit goes before the answer, so a caller who asks again the moment it is answered is
    // not refused as though this change still ran. The charge of the body goes with it, once the
    // secret of the body is gone.
    drop((permit, keep));
    // An error is a caller that stopped waiting, and a made secret in the answer is wiped as it
    // drops. The line above already says what happened.
    let _ = reply.send(answer);
}

/// Whether a remove that answered `answer` can have taken its key out of the served set: it is
/// gone, durable or not, or the result is not known. `Lost` proves only that the reply of the
/// secret task closed with no answer, not that the key stayed or that the server stops.
fn may_be_gone(answer: &KeyAnswer) -> bool {
    matches!(
        answer,
        Ok(KeyDone::Removed { .. }) | Err(KeyFailed::Unknown | KeyFailed::Lost)
    )
}

/// Warn of each file of the revision in force that still names `name`, after a remove of it.
///
/// The secret task publishes the set without the key before it answers, and this reads the revision
/// after that answer. The warnings of a revision read the set after its store. Each `ArcSwap`
/// keeps one order of its loads and stores under its default strategy, so of a revision that lands
/// while the key goes, either this read sees the revision or the revision sees the set without the
/// key, and a revision that names a removed key always warns.
///
/// A setting of `[member]` or of a `[[group]]` of a secondary catalog zone warns once, each rule at
/// its own index, in the words of the warning of a revision, after the files.
///
/// A file warns once for its rules, once for the key of its NOTIFY and once for the key of its
/// primaries, each in the words of the warning of a revision, so the words of a NOTIFY and of the
/// primaries say what stops. A rule of `[[update.forward]]` with `from` gives no warning here:
/// without the key in the set, it forwards the updates of the name as those of a key that the
/// server does not hold. A rule of `key` alone then forwards nobody, so it warns as any rule does.
fn named_after_remove(live: &settings::Live, name: &Name<'static>) {
    use config::tsig_uses::KeyRole;
    let snapshot = live.snapshot();
    let uses = config::tsig_uses::KeyUses::of(&snapshot);
    let mut files: Vec<(Option<&zone::ZoneId>, KeyRole)> = Vec::new();
    let mut profiles: Vec<(&zone::ZoneId, String)> = Vec::new();
    for place in uses.of_key(name) {
        // A place of `[member]` or of a `[[group]]` warns in the words of the revision, once for
        // each setting, each rule at its own index.
        if let (true, Some(zone)) = (place.profile(), place.zone.as_ref()) {
            let setting = place.setting.clone();
            if !profiles.contains(&(zone, setting.clone())) {
                profiles.push((zone, setting));
            }
            continue;
        }
        // A rule of `[[update.forward]]` of `key` alone warns in the words of a rule, once with
        // the other rules of its file, and one with `from` does not warn.
        let role = match place.role(&snapshot) {
            KeyRole::Forward { from: true } => continue,
            KeyRole::Forward { from: false } => KeyRole::Rule,
            role => role,
        };
        let file = (place.zone.as_ref(), role);
        if !files.contains(&file) {
            files.push(file);
        }
    }
    for (zone, role) in files {
        let words = match (role, zone) {
            (KeyRole::Notify, _) => settings::transfer::unheld_notify(zone, name),
            (KeyRole::Primaries, Some(id)) => settings::transfer::unheld_primary(id, name),
            (KeyRole::Rule | KeyRole::Forward { .. } | KeyRole::Primaries, _) => {
                settings::transfer::unheld(zone, name)
            }
        };
        tracing::warn!(target: TARGET, key = %shown(name), "{words}");
    }
    for (catalog, setting) in profiles {
        let words = settings::transfer::unheld_member(catalog, &setting, name);
        tracing::warn!(target: TARGET, key = %shown(name), "{words}");
    }
}

/// What the secret task answered an add, in the words of the API.
fn added(answered: Result<KeyAdded, KeyFailure>) -> KeyAnswer {
    let KeyAdded {
        name,
        algorithm,
        secret_octets,
        made,
        created_at,
        secret,
        durable,
    } = answered.map_err(failed)?;
    Ok(KeyDone::Added(AddedKey {
        name,
        algorithm,
        secret_octets,
        made,
        created_at,
        durable,
        secret: secret.map(|secret| ShownSecret::new(secret.into_text())),
    }))
}

/// What the secret task answered a remove, in the words of the API.
fn removed(answered: Result<KeyRemoved, KeyFailure>) -> KeyAnswer {
    let KeyRemoved { durable } = answered.map_err(failed)?;
    Ok(KeyDone::Removed { durable })
}

fn failed(failure: KeyFailure) -> KeyFailed {
    match failure {
        KeyFailure::Key(problem) => KeyFailed::Key(problem),
        KeyFailure::Old(algorithm) => KeyFailed::Old(algorithm),
        KeyFailure::Exists => KeyFailed::Exists,
        KeyFailure::Full => KeyFailed::Full,
        KeyFailure::NotHeld => KeyFailed::NotHeld,
        KeyFailure::Unreadable(fault) => KeyFailed::Unreadable(fault),
        // The secret task wrote the line of the step that failed.
        KeyFailure::Unwritten(_) => KeyFailed::Unwritten,
        KeyFailure::Unknown(_) => KeyFailed::Unknown,
        KeyFailure::Lost => KeyFailed::Lost,
        KeyFailure::Stopping => KeyFailed::Stopping,
    }
}

/// The one line of a change: the key, the actor, and the result in words. Never the secret.
fn logged(kind: Kind, key: &str, actor: &str, answer: &KeyAnswer) {
    let change = kind.word();
    match (kind, answer) {
        (
            Kind::Add,
            Ok(KeyDone::Added(AddedKey {
                algorithm,
                made,
                durable: true,
                ..
            })),
        ) => tracing::info!(
            target: TARGET,
            key = %key, algorithm = algorithm.name(), made, caller = %actor,
            "added a TSIG key"
        ),
        (Kind::Remove, Ok(KeyDone::Removed { durable: true })) => tracing::info!(
            target: TARGET,
            key = %key, caller = %actor,
            "removed a TSIG key"
        ),
        (_, Ok(KeyDone::Added(AddedKey { durable: false, .. })))
        | (_, Ok(KeyDone::Removed { durable: false })) => tracing::warn!(
            target: TARGET,
            key = %key, caller = %actor, change, result = "uncertain",
            "a change of a TSIG key is in place, and a crash can still undo it"
        ),
        // An answer of another kind than the ask cannot come. The route answers it as uncertain.
        (_, Ok(_)) => tracing::warn!(
            target: TARGET,
            key = %key, caller = %actor, change, result = "unknown",
            "a change of a TSIG key is not certain"
        ),
        // Unknown and lost: the change may be in place. Every other failure left the keys of
        // before.
        (_, Err(failed @ (KeyFailed::Unknown | KeyFailed::Lost))) => tracing::warn!(
            target: TARGET,
            key = %key, caller = %actor, change, result = failed_word(*failed),
            "a change of a TSIG key is not certain"
        ),
        (_, Err(failed)) => tracing::warn!(
            target: TARGET,
            key = %key, caller = %actor, change, result = failed_word(*failed),
            "a change of a TSIG key was not made"
        ),
    }
}

fn failed_word(failed: KeyFailed) -> &'static str {
    match failed {
        KeyFailed::Key(_) => "bad_key",
        KeyFailed::Old(_) => "old_algorithm",
        KeyFailed::Exists => "exists",
        KeyFailed::Full => "full",
        KeyFailed::NotHeld => "not_held",
        KeyFailed::Unreadable(_) => "unreadable",
        KeyFailed::Unwritten => "unwritten",
        KeyFailed::Unknown => "unknown",
        KeyFailed::Lost => "lost",
        KeyFailed::Stopping => "stopping",
    }
}

/// What the file holds now, with no octet of a secret.
fn listing(held: &Held) -> KeyList {
    match held {
        Held::Unset => KeyList::Keys(Vec::new()),
        Held::Set(file) => KeyList::Keys(
            file.iter()
                .map(|key| KeyListing {
                    name: key.name().clone(),
                    algorithm: key.algorithm(),
                    secret_octets: key.secret_octets(),
                    made: key.made(),
                    created_at: key.created_at(),
                })
                .collect(),
        ),
        Held::Unreadable(fault) => KeyList::Unreadable(*fault),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
