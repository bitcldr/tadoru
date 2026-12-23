//! The wake of the client identity in the refresh task: a zone whose try failed for want of a key
//! on its channel of now tries again at once after the next show of a key, and no other zone does.

use super::attempt::{Tried, Why};
use super::{CopyOutcome, Followed, Task};

impl Task {
    /// The value of the wake of the client identity now, 0 where the task has none.
    pub(super) fn identity_shown(&self) -> u64 {
        self.identity.as_ref().map_or(0, |wake| *wake.borrow())
    }

    /// A show of a key moved the wake of the identity to `shown`: each zone that waits for a key
    /// since an earlier value is due at once.
    pub(super) fn identity_moved(&mut self, shown: u64) {
        for followed in self.followed.values_mut() {
            if followed.identity_wait.is_some_and(|wait| wait < shown) {
                followed.identity_wait = None;
                followed.identity_due = true;
            }
        }
    }
}

/// The reason of a link of a zone that shows the client identity, where no key was in force.
const NO_IDENTITY: &str = "tls-no-identity";

/// Where the try that `followed` started loaded nothing because no key of the client identity was
/// in force, on the channel that the zone has now: due at once where a key was shown since the try
/// started (`shown` is the value of the wake now), else waiting for the next show. Each primary of
/// the try must have failed for want of a key, so no link went out. A try where one did, such as
/// to a later entry after a key was shown meanwhile, a try of an older channel, and one that
/// failed for other reasons arm nothing.
pub(super) fn waits_for_identity(followed: &mut Followed, tried: &Tried, shown: u64) {
    let Some((started, turn)) = followed.identity_started.take() else {
        return;
    };
    let mut links = tried
        .failures
        .iter()
        .filter(|failure| failure.primary.is_some())
        .peekable();
    let wanted = tried.outcome == CopyOutcome::Failed
        && turn == followed.channel.turn
        && links.peek().is_some()
        && links
            .all(|failure| matches!(failure.why, Why::Tls { reason, .. } if reason == NO_IDENTITY));
    if !wanted {
        return;
    }
    match shown == started {
        true => followed.identity_wait = Some(started),
        false => followed.identity_due = true,
    }
}

/// The next value of the wake of the client identity, or `None` once its sender is gone.
pub(super) async fn shown(wake: Option<&mut tokio::sync::watch::Receiver<u64>>) -> Option<u64> {
    match wake {
        Some(wake) => match wake.changed().await {
            Ok(()) => Some(*wake.borrow_and_update()),
            Err(_) => None,
        },
        None => std::future::pending().await,
    }
}
