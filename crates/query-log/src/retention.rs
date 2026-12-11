//! Retention and room of the segment log: the account of the blocks of the files under `log/`, the
//! holds of the reads, and the prune of the oldest segments.
//!
//! The account lives in the durable layer. Each step that can grow a file of the log asks it first,
//! and a step that does not fit is refused before its first syscall. No write of the log allocates
//! by itself: before a write past the blocks that the file holds, the layer allocates the range of
//! the write with `fallocate`. Each operation takes a charge that bounds the blocks that it can add,
//! data and the blocks of the map of extents, and the charge stays until a sync of the file that
//! worked measures its blocks. A measure past the charge, which only a file system outside the
//! proved configurations gives, refuses every growth until the data is back within its target.
//!
//! A read takes a hold on a file before it opens it, under a gate that keeps every rename and
//! delete of the log out until the read checked its descriptor. The charge of a deleted file then
//! stays until its last descriptor closes.

mod account;
mod charge;
mod prune;

#[cfg(test)]
mod account_tests;
#[cfg(test)]
mod charge_tests;
#[cfg(test)]
mod holds_tests;
#[cfg(test)]
mod prune_tests;

use std::sync::Arc;

pub use account::{Account, Held, Hold, NoRoom, Policy, Usage};
pub use charge::{allocation_blocks, depth, entries_of, split_blocks};
pub use prune::{Ask, Bound, Pruned, carrier, prune};

use crate::durable::{DurableError, Tree};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::retention";

/// What retention did in a run, for the health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retained {
    /// The bound of the last delete.
    pub bound: Bound,
    /// The least time of a row that the segments still hold.
    pub oldest_at: Option<i64>,
}

/// The folder of the tree whose files the account holds.
pub const LOG: &str = "log";

/// The most segment files of the log, the open one included.
pub const MAX_SEGMENTS: u64 = 32_768;

/// Bind an account of `policy` to `tree`: measure each regular file under `log/` by its blocks,
/// never through a link, then charge each later step of growth against it. A tree takes one
/// account, and a second bind gives the first.
///
/// # Errors
///
/// A folder that the layer does not trust, or a list, a stat or an `fstatvfs` that failed.
pub fn bind(tree: &Tree, policy: Policy) -> Result<Arc<Account>, DurableError> {
    if let Some(bound) = tree.account() {
        return Ok(Arc::clone(bound));
    }
    let account = Arc::new(Account::new(policy, tree.block_size()?));
    for (path, stat) in crate::segment::stat_files(tree, LOG)? {
        account.add(&path, identity(&stat), blocks(&stat));
    }
    Ok(tree.bind_room(account))
}

/// Warn where the free room of the file system of `tree`, with what the log and the month files
/// hold, is less than the bound of the log and the bound of the rollups of `stats_days` days. The
/// store then can fill the disk before it reaches its own bounds. Whether it warned.
pub fn warn_room(tree: &Tree, account: &Account, stats_days: u32) -> bool {
    let free = match tree.free_bytes() {
        Ok(free) => free,
        Err(error) => {
            tracing::warn!(target: TARGET, %error, "the free room of the disk of the store is not known");
            return false;
        }
    };
    let months: u64 = crate::segment::stat_files(tree, crate::rollup::MONTH_FOLDER)
        .map(|files| files.iter().map(|(_, stat)| blocks(stat)).sum())
        .unwrap_or(0);
    let held = free
        .saturating_add(account.usage().bytes)
        .saturating_add(months);
    let rollups = u64::from(stats_days).saturating_mul(crate::rollup::DAY_ROLLUP_BYTES as u64);
    let needed = account.policy().limit.saturating_add(rollups);
    if held >= needed {
        return false;
    }
    tracing::warn!(target: TARGET, free, held, needed, "the disk of the store has less room than the bounds of the query log and the rollups");
    true
}

/// The bytes of the blocks of a file, from its stat.
#[must_use]
pub fn blocks(stat: &rustix::fs::Stat) -> u64 {
    u64::try_from(stat.st_blocks)
        .unwrap_or(0)
        .saturating_mul(512)
}

/// The identity of a file: its device and its inode.
#[must_use]
#[allow(
    clippy::useless_conversion,
    clippy::unnecessary_fallible_conversions,
    reason = "the types of the fields differ by platform"
)]
pub fn identity(stat: &rustix::fs::Stat) -> (u64, u64) {
    (
        u64::try_from(stat.st_dev).unwrap_or(0),
        u64::try_from(stat.st_ino).unwrap_or(0),
    )
}

/// Whether `path` names a file that the account holds.
#[must_use]
pub fn in_log(path: &str) -> bool {
    path.split('/').next() == Some(LOG) && path.len() > LOG.len()
}
