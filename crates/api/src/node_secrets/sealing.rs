//! The ask for the key that seals a new second factor.
//!
//! The secret task owns the file of the key and makes it at the first ask. An ask holds no value of a request, so
//! no request chooses the file. The key comes back as a [`SealingKey`], which can seal and shows nothing of itself.
//!
//! A refusal has no reason here. The secret task writes the reason to the log, and an answer of the API can only
//! say that no factor can be made now.

use std::sync::Arc;

use state::SealingKey;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use super::{Asked, SecretAsk, SecretControl};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

/// The target of each event of this file.
const TARGET: &str = "tadoru::api::sealing";

/// One ask for the key, for the task of the binary that answers it.
#[derive(Debug)]
pub struct SealingAsk {
    pub reply: oneshot::Sender<Result<SealingKey, NoSealingKey>>,
    /// The one place of an ask. It goes with the ask until the answer, so asks to a disk that hangs do not pile up.
    pub permit: OwnedSemaphorePermit,
}

/// Why no key came. Nothing may be sealed then. It holds no reason and no path, so an answer cannot repeat one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoSealingKey {
    /// The secret task has no key to seal with. Its line in the log says why.
    #[error("the server has no key to seal a second factor with")]
    Refused,
    #[error("the server stops")]
    Stopping,
    /// No answer came: the wait passed, or the task that makes the key ended with no word. The key can still be there,
    /// and the next ask then gets it.
    #[error("no answer came for the key that seals a second factor")]
    NoAnswer,
}

impl SecretControl {
    /// The key to seal a new second factor with, after its file reached the disk. The first ask of a server makes the
    /// file. One ask runs at a time, and each one ends within the wait of the control and at `until`, so the caller
    /// keeps the time after that for its write.
    ///
    /// # Errors
    ///
    /// Where there is no such key, or no answer came. The log has a line for each.
    pub async fn sealing_key(
        &self,
        until: tokio::time::Instant,
    ) -> Result<SealingKey, NoSealingKey> {
        let deadline = until.min(tokio::time::Instant::now() + self.wait);
        let place = Arc::clone(&self.sealing).acquire_owned();
        let answered = match tokio::time::timeout_at(deadline, place).await {
            Ok(Ok(permit)) => {
                let (reply, answer) = oneshot::channel();
                let ask = SecretAsk::Sealing(SealingAsk { reply, permit });
                match self.ask_until(deadline, ask, answer).await {
                    Asked::Answered(answered) => answered,
                    Asked::Closed => Err(NoSealingKey::Stopping),
                    Asked::Full | Asked::Unanswered => Err(NoSealingKey::NoAnswer),
                }
            }
            // Nothing closes the semaphore, so only the wait ends here.
            Ok(Err(_)) | Err(_) => Err(NoSealingKey::NoAnswer),
        };
        // The secret task has its own line for a refusal, with the reason.
        if let Err(unanswered @ (NoSealingKey::Stopping | NoSealingKey::NoAnswer)) = &answered {
            tracing::warn!(target: TARGET, "no second factor can be sealed now: {unanswered}");
        }
        answered
    }
}
