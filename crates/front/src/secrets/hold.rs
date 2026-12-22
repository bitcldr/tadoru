//! The hold of `prune.lock` by a writer of `tls_pkcs12_password` or of its stage in a running
//! server. A backup holds the lock shared from its first look to its end, so a writer that holds it
//! exclusive changes nothing that a backup copies.

use std::path::Path;
use std::time::{Duration, Instant};

/// How long before the deadline of its route a change stops waiting for `prune.lock`, so its
/// refusal reaches the route in time.
pub(super) const CUTOFF: Duration = Duration::from_secs(2);
/// How long between two tries of `prune.lock`.
const TRY_EVERY: Duration = Duration::from_millis(50);

/// Why `prune.lock` was not taken.
pub(super) enum Unlocked {
    Busy,
    Missing,
    Failed(state::StoreError),
}

/// Take `prune.lock` exclusive by tries with no wait, until `CUTOFF` before `deadline`. A lock
/// file that is missing refuses: the server made it at its start, so somebody removed it, and a
/// backup can still hold the inode of the old one.
pub(super) fn take_prune_lock(
    state_root: &Path,
    deadline: Instant,
) -> Result<state::prune_lock::PruneLock, Unlocked> {
    let until = deadline.checked_sub(CUTOFF).unwrap_or(deadline);
    loop {
        match state::prune_lock::PruneLock::try_take_if_made(state_root) {
            Ok(state::prune_lock::Taken::Held(held)) => return Ok(held),
            Ok(state::prune_lock::Taken::Missing) => return Err(Unlocked::Missing),
            Ok(state::prune_lock::Taken::Busy) => {}
            Err(error) => return Err(Unlocked::Failed(error)),
        }
        let now = Instant::now();
        if now + TRY_EVERY > until {
            return Err(Unlocked::Busy);
        }
        std::thread::sleep(TRY_EVERY);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(super) mod tests;
