//! The ask of the API for the key that seals a new second factor, handed to the secret task.

use api::node_secrets::{NoSealingKey, SealingAsk};

use super::super::{Secrets, seal_key};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

/// Answer `ask`. The reason of a refusal stays here, because it names a fault of a file. The secret task
/// logs it.
pub(super) async fn answer(secrets: Secrets, ask: SealingAsk) {
    let SealingAsk { reply, permit } = ask;
    let answer = secrets
        .sealing_key()
        .await
        .map_err(|refused| match refused {
            seal_key::NoSealingKey::Stopping => NoSealingKey::Stopping,
            // This end can have no line of the secret task, so the API writes one.
            seal_key::NoSealingKey::Lost => NoSealingKey::NoAnswer,
            _ => NoSealingKey::Refused,
        });
    // Before the answer, so a caller that asks again at once finds the place free.
    drop(permit);
    // An error is a caller that stopped waiting. The next ask gets the same key.
    let _ = reply.send(answer);
}

/// Answer an ask that waits at the stop.
pub(super) fn refuse(ask: SealingAsk) {
    let _ = ask.reply.send(Err(NoSealingKey::Stopping));
}
