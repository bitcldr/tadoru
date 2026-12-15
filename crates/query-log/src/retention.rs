//! Retention and room of the segment log: the account of the blocks of the files under `log/` and
//! `set-aside/`, the holds of the reads, and the prune of the oldest segments. The prune deletes
//! segments alone, so a file of `set-aside/` keeps its charge until a redaction deletes it, or a
//! bind deletes it as one of the oldest past the bound of the folder.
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
mod order_tests;
#[cfg(test)]
mod prune_tests;

use std::sync::Arc;

#[cfg(any(test, feature = "bench-internals"))]
pub use account::Held;
#[cfg(feature = "bench-internals")]
pub use account::Usage;
pub use account::{Account, Hold, NoRoom, Policy};
#[cfg(feature = "bench-internals")]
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

/// The folder of the tree whose files the account holds, with the files of
/// [`crate::segment::SET_ASIDE`].
pub const LOG: &str = "log";

/// The most segment files of the log, the open one included.
pub const MAX_SEGMENTS: u64 = 32_768;

/// The path of the charge of a `set-aside/` whose list failed: no op of the layer names it, as
/// a name that is no UTF-8 is a NUL and hex digits.
pub(crate) const UNLISTED: &str = "set-aside/\0unlisted";

/// What the bind did with `set-aside/` past the charge of each of its names, for the health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AsideRoom {
    /// The list of `set-aside/` failed with `problem`: the account charges `charged` octets for
    /// the folder, the most that it may hold, and the log goes on.
    Unlisted { problem: String, charged: u64 },
    /// `set-aside/` held `held` octets, past its bound of `bound`, as after a lower bound of the
    /// log. The trim deleted `deleted`, its oldest files, until `left` octets stayed. A file whose
    /// delete failed is in `failed`, and the trim went on past it. Where `busy`, a backup held the
    /// lock, or its take failed, so nothing went: the writer tries again while the folder holds
    /// more than the whole bound of the log, and the next start tries again.
    Trimmed {
        held: u64,
        left: u64,
        bound: u64,
        deleted: Vec<String>,
        failed: Vec<String>,
        busy: bool,
    },
}

impl AsideRoom {
    /// Whether the trim waits for the lock of the backups while the folder holds more than
    /// `limit`, the whole bound of the log.
    #[must_use]
    pub const fn trim_waits(&self, limit: u64) -> bool {
        matches!(self, Self::Trimmed { busy: true, left, .. } if *left > limit)
    }
}

/// Bind an account of `policy` to `tree`: measure each regular file under `log/` and `set-aside/`
/// by its blocks, never through a link, then charge each later step of growth against it. Each
/// name takes its charge, as after a link: a set aside keeps one name of each inode in
/// `set-aside/`, so each file there is charged once. A tree takes one account, and a second bind
/// gives the first.
///
/// `set-aside/` holds an eighth of the bytes of the log at most. Where its list fails in any way but
/// a stopped tree, the account charges that eighth, and the log goes on. Where it holds more, as
/// after a lower bound of the log, the bind deletes its oldest files down to the eighth. Each
/// case warns once, and [`Account::aside_room`] says what it did.
///
/// # Errors
///
/// A folder of `log/` that the layer does not trust, a list, a stat or an `fstatvfs` that failed,
/// or a stopped tree.
pub fn bind(tree: &Tree, policy: Policy) -> Result<Arc<Account>, DurableError> {
    if let Some(bound) = tree.account() {
        return Ok(Arc::clone(bound));
    }
    let account = Arc::new(Account::new(policy, tree.block_size()?));
    let mut files = crate::segment::stat_files(tree, LOG)?;
    let bound = crate::segment::set_aside_bytes(policy.limit);
    match crate::segment::stat_files(tree, crate::segment::SET_ASIDE) {
        Ok(aside) => {
            let held: u64 = aside.iter().map(|(_, stat)| blocks(stat)).sum();
            if held <= bound {
                files.extend(aside);
            } else {
                // Before the bind, a delete takes no charge back: the files that stay take theirs.
                let hold = tree.backups_out().map_err(|error| error.to_string());
                let out = hold.as_ref().map(Option::as_ref).map_err(Clone::clone);
                let (kept, room) = trimmed(tree, aside, bound, out)?;
                files.extend(kept);
                account.note_aside(room);
            }
        }
        Err(error @ DurableError::Stopped { .. }) => return Err(error),
        Err(error) => {
            let problem = error.to_string();
            tracing::warn!(target: TARGET, %problem, charged = bound, "set-aside/ did not list: the account charges the most that it may hold");
            account.add(UNLISTED, (0, 0), bound);
            account.note_aside(AsideRoom::Unlisted {
                problem,
                charged: bound,
            });
        }
    }
    for (path, stat) in files {
        account.add(&path, identity(&stat), blocks(&stat));
    }
    Ok(tree.bind_room(account))
}

/// Trim `set-aside/` of the tree of `account` again, under `out`, the hold of the backups, as the
/// writer does at a turn of the prune while [`AsideRoom::trim_waits`]. Each delete gives its charge
/// back. What it did, or `None` where the folder no longer lists or holds no more than its bound.
///
/// # Errors
///
/// A stopped tree.
pub(crate) fn trim_aside(
    tree: &Tree,
    out: &crate::durable::BackupsOut,
    account: &Account,
) -> Result<Option<AsideRoom>, DurableError> {
    let bound = crate::segment::set_aside_bytes(account.policy().limit);
    let aside = match crate::segment::stat_files(tree, crate::segment::SET_ASIDE) {
        Ok(aside) => aside,
        Err(error @ DurableError::Stopped { .. }) => return Err(error),
        Err(_) => return Ok(None),
    };
    if aside.iter().map(|(_, stat)| blocks(stat)).sum::<u64>() <= bound {
        return Ok(None);
    }
    let (_, room) = trimmed(tree, aside, bound, Ok(Some(out)))?;
    account.note_aside(room.clone());
    Ok(Some(room))
}

/// The files of `aside`, the list of `set-aside/`, past `bound`: the oldest by the change of
/// their inode, the time of their set aside, go first under `out`, until the rest fit. A delete
/// that fails keeps its file, and the trim goes on to the next. With no hold, nothing goes. Each
/// case warns. The files that stay, and what the trim did.
fn trimmed(
    tree: &Tree,
    mut aside: Vec<(String, rustix::fs::Stat)>,
    bound: u64,
    out: Result<Option<&crate::durable::BackupsOut>, String>,
) -> Result<(Vec<(String, rustix::fs::Stat)>, AsideRoom), DurableError> {
    let held: u64 = aside.iter().map(|(_, stat)| blocks(stat)).sum();
    aside.sort_by(|(one, a), (two, b)| {
        (a.st_ctime, a.st_ctime_nsec, one).cmp(&(b.st_ctime, b.st_ctime_nsec, two))
    });
    let (mut deleted, mut failed, mut left) = (Vec::new(), Vec::new(), held);
    let out = match out {
        Ok(Some(out)) => out,
        Ok(None) => {
            tracing::warn!(target: TARGET, held, bound, "set-aside/ holds more than its bound, and a backup holds the lock, so no file of it goes now");
            let room = AsideRoom::Trimmed {
                held,
                left,
                bound,
                deleted,
                failed,
                busy: true,
            };
            return Ok((aside, room));
        }
        Err(problem) => {
            tracing::warn!(target: TARGET, held, bound, %problem, "set-aside/ holds more than its bound, and the hold of the backups failed, so no file of it goes now");
            let room = AsideRoom::Trimmed {
                held,
                left,
                bound,
                deleted,
                failed,
                busy: true,
            };
            return Ok((aside, room));
        }
    };
    let mut kept = Vec::new();
    for (path, stat) in aside {
        if left <= bound {
            kept.push((path, stat));
            continue;
        }
        match tree.remove(out, &path) {
            Ok(()) => {
                left = left.saturating_sub(blocks(&stat));
                deleted.push(path);
            }
            Err(error @ DurableError::Stopped { .. }) => return Err(error),
            Err(error) => {
                tracing::warn!(target: TARGET, file = %path, %error, "a file of set-aside/ past its bound did not go, and the trim goes on to the next");
                failed.push(path.clone());
                kept.push((path, stat));
            }
        }
    }
    tracing::warn!(target: TARGET, held, left, bound, deleted = deleted.len(), failed = failed.len(), "set-aside/ held more than its bound: its oldest files went");
    let room = AsideRoom::Trimmed {
        held,
        left,
        bound,
        deleted,
        failed,
        busy: false,
    };
    Ok((kept, room))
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

/// Whether `path` names a file that the account holds: a file under `log/` or `set-aside/`.
#[must_use]
pub fn in_log(path: &str) -> bool {
    let top = path.split('/').next();
    [LOG, crate::segment::SET_ASIDE]
        .iter()
        .any(|folder| top == Some(*folder) && path.len() > folder.len())
}
