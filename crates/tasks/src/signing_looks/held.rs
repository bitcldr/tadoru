//! One look at the parent of a name that is held with the word of this node. What the parent shows
//! can end the hold, with no person.

use std::sync::Arc;
use std::time::Duration;

use config::OverrideError;
use dns_proto::Name;
use resolver::look::{LOOK_SENDS, LookBudget};
use signer::{ParentEvidence, ParentSeen};
use tokio::sync::mpsc;
use zone::ZoneId;
use zone_store::zone_clock::SharedClock;

use super::look::{LOOK_TIME, PARENT_REPLIES, halves};
use super::rows::wait_look;
use super::{DAY, HOUR, Network, Store};
use crate::evidence::parent_shown;

/// The target of the log events of this module: its path in the crate `tadoru`.
const TARGET: &str = "tadoru::signing_looks::held";

/// Ask the parent of the held name of a zone, and end the hold where each server of it answers with the same DS set
/// and the store admits that. Gives how long the next look at this name waits: a day after an end that
/// failed, because each try writes an audit row, and else an hour.
pub(super) async fn look<N: Network, S: Store>(
    network: Arc<N>,
    store: Arc<S>,
    clock: Arc<SharedClock>,
    (zone, apex): (ZoneId, Name<'static>),
    writes: mpsc::Sender<()>,
) -> Duration {
    let network = network.pin();
    // Before the first question, so the age of the look is never less than the true one. A read of
    // the clock can wait for a write, so it runs on the blocking pool.
    let read = tokio::task::spawn_blocking(move || wait_look(&clock));
    let Ok(Some(at)) = read.await else {
        return HOUR;
    };
    let (sender, mut reader) = mpsc::channel(PARENT_REPLIES);
    let deadline = std::time::Instant::now() + LOOK_TIME;
    let budget = LookBudget::new(LOOK_SENDS);
    let mut asking = std::pin::pin!(network.parent(apex.clone(), budget, deadline, sender));
    let mut replies = Vec::new();
    let mut asked = None;
    loop {
        tokio::select! {
            biased;
            reply = reader.recv() => {
                let Some(reply) = reply else { break };
                replies.push(reply);
            }
            done = &mut asking, if asked.is_none() => asked = Some(done),
        }
    }
    let asked = match asked {
        Some(asked) => asked,
        None => asking.await,
    };
    let (is_listed, is_ended) = halves(&asked);
    let Ok(asked) = asked else {
        return HOUR;
    };
    let shown = parent_shown(&replies, is_listed, is_ended).with_unasked(&asked.servers);
    // One server that is silent, or that says another thing, leaves the parent with no word.
    let seen = ParentSeen {
        now: shown.servers,
        largest_ttl: shown.largest_ttl,
        is_ttl_unknown: shown.ttl_unknown,
    }
    .evidence();
    if !matches!(seen, ParentEvidence::Names(_)) {
        return HOUR;
    }
    let done = tokio::task::spawn_blocking(move || {
        // The stop waits for the write.
        let _writes = writes;
        match store.end_hold(&apex, &seen, at) {
            Ok(true) => {
                tracing::info!(
                    target: TARGET,
                    zone = zone.as_str(),
                    "the hold of the zone ended, because its parent shows the keys of this node"
                );
                HOUR
            }
            Ok(false) => HOUR,
            Err(error) => {
                let next = match error {
                    OverrideError::Failed { .. } => DAY,
                    _ => HOUR,
                };
                tracing::warn!(
                    target: TARGET,
                    zone = zone.as_str(),
                    error = &error as &(dyn std::error::Error + 'static),
                    hours = next.as_secs() / HOUR.as_secs(),
                    "the hold of the zone was not ended by what its parent shows, and the next try \
                     waits"
                );
                next
            }
        }
    })
    .await;
    done.unwrap_or_else(|error| {
        tracing::error!(
            target: TARGET,
            error = &crate::ended(&error) as &(dyn std::error::Error + 'static),
            "the end of a hold by what its parent shows panicked"
        );
        HOUR
    })
}
